// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package state

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	toolscache "k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/klog/v2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"
)

// EventSource implements source.TypedSource[reconcile.Request].
// It delivers reconcile requests directly to controller workqueues without dropping events.
// If requests arrive before a controller starts, they are buffered as pending and flushed upon Start.
type EventSource struct {
	mu      sync.Mutex
	queues  []workqueue.TypedRateLimitingInterface[reconcile.Request]
	pending map[reconcile.Request]struct{}
}

func NewEventSource() *EventSource {
	return &EventSource{
		pending: make(map[reconcile.Request]struct{}),
	}
}

// Start is called by controller-runtime when starting a controller.
func (s *EventSource) Start(ctx context.Context, q workqueue.TypedRateLimitingInterface[reconcile.Request]) error {
	s.mu.Lock()
	s.queues = append(s.queues, q)
	// Flush any pending requests that arrived before Start was called
	for req := range s.pending {
		q.Add(req)
	}
	s.pending = make(map[reconcile.Request]struct{})
	s.mu.Unlock()

	go func() {
		<-ctx.Done()
		s.mu.Lock()
		defer s.mu.Unlock()
		for i, existing := range s.queues {
			if existing == q {
				s.queues = append(s.queues[:i], s.queues[i+1:]...)
				break
			}
		}
	}()

	return nil
}

// Enqueue adds a reconcile.Request to all active controller workqueues,
// or buffers it if no workqueues are active yet.
func (s *EventSource) Enqueue(req reconcile.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.queues) == 0 {
		s.pending[req] = struct{}{}
		return
	}
	for _, q := range s.queues {
		q.Add(req)
	}
}

var _ source.TypedSource[reconcile.Request] = (*EventSource)(nil)

const (
	// dataplaneRetryBaseDelay is the initial backoff delay for retrying failed data-plane publishes.
	dataplaneRetryBaseDelay = 5 * time.Millisecond
	// dataplaneRetryMaxDelay caps the exponential backoff to bound the worst-case delay
	// before a recovered data plane receives its updated configuration (e.g. after a temporary outage).
	dataplaneRetryMaxDelay = 30 * time.Second
	// dataplaneWaitAppliedLimit is the maximum time the controller waits for data planes
	// to report what they did with a published configuration before continuing the reconcile pass.
	dataplaneWaitAppliedLimit = 1 * time.Second
)

func newDataplaneQueue() workqueue.TypedRateLimitingInterface[types.NamespacedName] {
	return workqueue.NewTypedRateLimitingQueue[types.NamespacedName](
		workqueue.NewTypedItemExponentialFailureRateLimiter[types.NamespacedName](
			dataplaneRetryBaseDelay,
			dataplaneRetryMaxDelay,
		),
	)
}

// gatewayDataplaneState holds the data-plane state for a single Gateway.
type gatewayDataplaneState struct {
	// acceptedConfig is the last config that the Gateway's data plane accepted.
	acceptedConfig []byte
	// acceptedRevision is the revision of acceptedConfig.
	acceptedRevision string
}

// gatewayProvisioningErrors holds per-Gateway provisioning errors from different sources.
type gatewayProvisioningErrors struct {
	// addressProvider holds the provisioning error reported by the address provider
	// or Gateway reconciler, set by SetGatewayProvisioningErrors.
	addressProvider error

	// publish holds the error from the most recent data-plane publish attempt,
	// set by recordPublishError.
	publish error

	// notServing holds the not-serving error reported by the address provider,
	// set by SetGatewayProvisioningErrors.
	notServing *ConditionError
}

// provisioningError returns the error for the Gateway's Programmed condition.
// The address provider's error is shown first, then the publish error.
func (e gatewayProvisioningErrors) provisioningError() error {
	if e.addressProvider != nil {
		return e.addressProvider
	}
	return e.publish
}

type State struct {
	mu sync.RWMutex // guards inputs, outputs, listeners, routes, and dataplaneState

	recomputeMu sync.Mutex // serializes Recompute executions

	revision   uint64
	recomputes uint64

	gatewayClasses                map[types.NamespacedName]*gatewayv1.GatewayClass
	gateways                      map[types.NamespacedName]*GatewayState
	supportedAddressTypes         []gatewayv1.AddressType
	supportedAddressRoutabilities []gatewayv1.GatewayAddressRoutabilityType
	listenerSets                  map[types.NamespacedName]*ListenerSetState
	httpRoutes                    map[types.NamespacedName]*HTTPRouteState
	tlsRoutes                     map[types.NamespacedName]*TLSRouteState
	grpcRoutes                    map[types.NamespacedName]*GRPCRouteState
	tcpRoutes                     map[types.NamespacedName]*TCPRouteState
	udpRoutes                     map[types.NamespacedName]*UDPRouteState
	backendTLSPolicies            map[types.NamespacedName]*gatewayv1.BackendTLSPolicy
	services                      map[types.NamespacedName]*corev1.Service
	configMaps                    map[types.NamespacedName]*CompiledConfigMap
	clusterTrustBundles           map[string]string
	secrets                       map[types.NamespacedName]*CompiledSecret
	referenceGrants               map[types.NamespacedName]*gatewayv1beta1.ReferenceGrant
	namespaces                    map[string]*corev1.Namespace

	certificateSources            map[string]CertificateSource
	clusterTrustBundleUnavailable bool

	controllerName          string
	gatewayCRDBundleVersion *string
	extProcServices         map[schema.GroupKind]string
	disabledRouteKinds      map[gatewayv1.Kind]bool
	onGatewaysUpdate        func([]*gatewayv1.Gateway)
	gatewayFilter           func(gw *gatewayv1.Gateway) bool
	listenerValidator       ListenerValidator

	dataplanePublisher DataplanePublisher
	dataplaneQueue     workqueue.TypedRateLimitingInterface[types.NamespacedName]
	// dataplaneState holds the data-plane state for each Gateway; guarded by mu.
	// It remains a map on State rather than a field on GatewayState because it must
	// outlive Gateway deletion: when a Gateway is deleted from State, the background
	// worker needs the acceptedConfig to publish deletion to data planes and handle retries.
	// In contrast, addresses and provisioningErrors live on GatewayState,
	// and UpsertGateway carries those two fields over on a spec update.
	dataplaneState map[types.NamespacedName]gatewayDataplaneState

	previousOutputs *Outputs

	gatewaySource          *EventSource
	httpRouteSource        *EventSource
	tlsRouteSource         *EventSource
	grpcRouteSource        *EventSource
	tcpRouteSource         *EventSource
	udpRouteSource         *EventSource
	listenerSetSource      *EventSource
	backendTLSPolicySource *EventSource
	gatewayClassSource     *EventSource

	registrations []toolscache.ResourceEventHandlerRegistration
	notifyCh      chan struct{}
	synced        bool
	running       bool
	dirty         bool
}

func NewState() *State {
	return &State{
		gatewayClasses:         make(map[types.NamespacedName]*gatewayv1.GatewayClass),
		gateways:               make(map[types.NamespacedName]*GatewayState),
		listenerSets:           make(map[types.NamespacedName]*ListenerSetState),
		httpRoutes:             make(map[types.NamespacedName]*HTTPRouteState),
		tlsRoutes:              make(map[types.NamespacedName]*TLSRouteState),
		grpcRoutes:             make(map[types.NamespacedName]*GRPCRouteState),
		tcpRoutes:              make(map[types.NamespacedName]*TCPRouteState),
		udpRoutes:              make(map[types.NamespacedName]*UDPRouteState),
		backendTLSPolicies:     make(map[types.NamespacedName]*gatewayv1.BackendTLSPolicy),
		services:               make(map[types.NamespacedName]*corev1.Service),
		configMaps:             make(map[types.NamespacedName]*CompiledConfigMap),
		clusterTrustBundles:    make(map[string]string),
		secrets:                make(map[types.NamespacedName]*CompiledSecret),
		referenceGrants:        make(map[types.NamespacedName]*gatewayv1beta1.ReferenceGrant),
		namespaces:             make(map[string]*corev1.Namespace),
		extProcServices:        make(map[schema.GroupKind]string),
		gatewaySource:          NewEventSource(),
		httpRouteSource:        NewEventSource(),
		tlsRouteSource:         NewEventSource(),
		grpcRouteSource:        NewEventSource(),
		tcpRouteSource:         NewEventSource(),
		udpRouteSource:         NewEventSource(),
		listenerSetSource:      NewEventSource(),
		backendTLSPolicySource: NewEventSource(),
		gatewayClassSource:     NewEventSource(),
		dataplaneQueue:         newDataplaneQueue(),
		dataplaneState:         make(map[types.NamespacedName]gatewayDataplaneState),
		notifyCh:               make(chan struct{}, 1),
		synced:                 true,
		running:                false,
	}
}

func (s *State) SetControllerName(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.controllerName = name
}

func (s *State) SetGatewayCRDBundleVersion(v *string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if (s.gatewayCRDBundleVersion == nil && v == nil) ||
		(s.gatewayCRDBundleVersion != nil && v != nil && *s.gatewayCRDBundleVersion == *v) {
		return
	}
	if v == nil {
		s.gatewayCRDBundleVersion = nil
	} else {
		val := *v
		s.gatewayCRDBundleVersion = &val
	}
	s.revision++
	s.markDirtyLocked()
}

func (s *State) GatewayCRDBundleVersion() *string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.gatewayCRDBundleVersion == nil {
		return nil
	}
	val := *s.gatewayCRDBundleVersion
	return &val
}

// SetExtProcService records or updates the ext-proc-service annotation value for a CRD GroupKind
// and schedules state recomputation if the value changed.
func (s *State) SetExtProcService(groupKind schema.GroupKind, service string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.extProcServices[groupKind]; ok && existing == service {
		return
	}
	s.extProcServices[groupKind] = service
	s.revision++
	s.markDirtyLocked()
}

// DeleteExtProcService removes the ext-proc-service annotation entry for a CRD GroupKind
// and schedules state recomputation if an entry existed.
func (s *State) DeleteExtProcService(groupKind schema.GroupKind) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.extProcServices[groupKind]; !ok {
		return
	}
	delete(s.extProcServices, groupKind)
	s.revision++
	s.markDirtyLocked()
}

// GetExtProcServices returns a snapshot copy of discovered CRD ext-proc-service annotations.
func (s *State) GetExtProcServices() map[schema.GroupKind]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.extProcServices) == 0 {
		return nil
	}
	out := make(map[schema.GroupKind]string, len(s.extProcServices))
	for k, v := range s.extProcServices {
		out[k] = v
	}
	return out
}

func (s *State) SetDisabledRouteKinds(kinds map[gatewayv1.Kind]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if kinds == nil {
		s.disabledRouteKinds = nil
	} else {
		s.disabledRouteKinds = make(map[gatewayv1.Kind]bool, len(kinds))
		for k, v := range kinds {
			s.disabledRouteKinds[k] = v
		}
	}
	s.revision++
	s.markDirtyLocked()
}

func (s *State) DisabledRouteKinds() map[gatewayv1.Kind]bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.disabledRouteKinds == nil {
		return nil
	}
	res := make(map[gatewayv1.Kind]bool, len(s.disabledRouteKinds))
	for k, v := range s.disabledRouteKinds {
		res[k] = v
	}
	return res
}

func (s *State) SetProxy(p ProxyConfigUpdater) {
	if p == nil {
		s.SetDataplanePublisher(nil)
		return
	}
	s.SetDataplanePublisher(NewInProcessDataplanePublisher(p))
}

func (s *State) SetOnGatewaysUpdate(fn func([]*gatewayv1.Gateway)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onGatewaysUpdate = fn
}

func (s *State) SetGatewayFilter(fn func(gw *gatewayv1.Gateway) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gatewayFilter = fn
}

// SetListenerValidator configures an optional validator function for listeners.
func (s *State) SetListenerValidator(v ListenerValidator) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listenerValidator = v
	s.revision++
	s.markDirtyLocked()
}

func (s *State) SetDataplanePublisher(p DataplanePublisher) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dataplanePublisher == p {
		return
	}
	s.dataplanePublisher = p
	s.dataplaneState = make(map[types.NamespacedName]gatewayDataplaneState)
	if p != nil && s.dataplaneQueue != nil && s.previousOutputs != nil && s.previousOutputs.DataplaneConfigs != nil {
		for gwKey := range s.previousOutputs.DataplaneConfigs {
			s.dataplaneQueue.Forget(gwKey)
			s.dataplaneQueue.Add(gwKey)
		}
	}
}

func (s *State) GetDataplaneConfig(key types.NamespacedName) *DataplaneConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.previousOutputs != nil && s.previousOutputs.DataplaneConfigs != nil {
		return s.previousOutputs.DataplaneConfigs[key]
	}
	return nil
}

func (s *State) AddRegistration(reg toolscache.ResourceEventHandlerRegistration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.registrations = append(s.registrations, reg)
}

func (s *State) SetSynced(synced bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.synced = synced
}

// Synced reports whether the state has finished its initial sync.
func (s *State) Synced() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.synced
}

func (s *State) IsDirty() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dirty
}

func (s *State) Revision() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.revision
}

func (s *State) GatewaySource() *EventSource {
	return s.gatewaySource
}

// EnqueueGateway requests a reconcile of the given Gateway in the Gateway controller.
func (s *State) EnqueueGateway(req types.NamespacedName) {
	s.gatewaySource.Enqueue(ctrl.Request{NamespacedName: req})
}

func (s *State) HTTPRouteSource() *EventSource {
	return s.httpRouteSource
}

func (s *State) TLSRouteSource() *EventSource {
	return s.tlsRouteSource
}

func (s *State) GRPCRouteSource() *EventSource {
	return s.grpcRouteSource
}

func (s *State) TCPRouteSource() *EventSource {
	return s.tcpRouteSource
}

func (s *State) UDPRouteSource() *EventSource {
	return s.udpRouteSource
}

func (s *State) ListenerSetSource() *EventSource {
	return s.listenerSetSource
}

func (s *State) BackendTLSPolicySource() *EventSource {
	return s.backendTLSPolicySource
}

func (s *State) GatewayClassSource() *EventSource {
	return s.gatewayClassSource
}

func (s *State) markDirtyLocked() {
	s.dirty = true
	if !s.synced || !s.running {
		return
	}
	select {
	case s.notifyCh <- struct{}{}:
	default:
	}
}

// Start runs the background coalescing loop and recomputes outputs when inputs change.
func (s *State) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.dataplaneQueue == nil || s.dataplaneQueue.ShuttingDown() {
		s.dataplaneQueue = newDataplaneQueue()
	}
	s.running = true
	s.mu.Unlock()

	defer func() {
		s.dataplaneQueue.ShutDown()
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()

	go s.dataplaneWorker(ctx)

	// Wait for all informer event handler registrations to be fully synced.
	for _, reg := range s.registrations {
		if !toolscache.WaitForCacheSync(ctx.Done(), reg.HasSynced) {
			return nil
		}
	}

	// Mark state as synced and perform the initial full recomputation.
	s.SetSynced(true)
	s.Recompute()

	const coalesceDelay = 10 * time.Millisecond
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-s.notifyCh:
			timer := time.NewTimer(coalesceDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}

			// Drain any extra notification
			select {
			case <-s.notifyCh:
			default:
			}

			s.Recompute()
		}
	}
}

// dataplaneWorker runs the background worker loop that pulls keys from dataplaneQueue,
// reconciles each key against the data-plane publisher, and schedules rate-limited retries on failure.
func (s *State) dataplaneWorker(ctx context.Context) {
	for {
		key, shutdown := s.dataplaneQueue.Get()
		if shutdown {
			return
		}

		err := s.reconcileDataplaneKey(ctx, key)
		if err != nil {
			s.dataplaneQueue.AddRateLimited(key)
		} else {
			s.dataplaneQueue.Forget(key)
		}
		s.dataplaneQueue.Done(key)
	}
}

// Recompute synchronously computes all outputs from recorded inputs, diffs against previous outputs,
// sends events for changed objects, and enqueues changed data-plane keys for asynchronous publishing.
func (s *State) Recompute() *Outputs {
	s.recomputeMu.Lock()
	defer s.recomputeMu.Unlock()

	s.mu.Lock()
	if !s.synced {
		s.mu.Unlock()
		return nil
	}

	s.recomputes++
	s.dirty = false
	start := time.Now()
	inputs := s.snapshotInputsLocked()
	outputs := ComputeOutputs(inputs)
	outputs.Revision = inputs.Revision

	duration := time.Since(start)
	klog.V(2).Infof("Recomputed state outputs in %v (revision: %d, gateways: %d, httpRoutes: %d)",
		duration, outputs.Revision, len(inputs.Gateways), len(inputs.HTTPRoutes))

	s.diffAndEmitLocked(outputs)

	prev := s.previousOutputs
	gatewaysChanged := prev == nil || !reflectGatewaysEqual(outputs.ResolvedGateways, prev.ResolvedGateways)
	if !gatewaysChanged {
		gatewaysChanged = len(outputs.CompiledGateways) != len(prev.CompiledGateways)
	}
	if !gatewaysChanged {
		for key, compiledGateway := range outputs.CompiledGateways {
			var currentListeners, previousListeners []*EffectiveListener
			if compiledGateway != nil {
				currentListeners = compiledGateway.EffectiveListeners
			}
			if previousGateway := prev.CompiledGateways[key]; previousGateway != nil {
				previousListeners = previousGateway.EffectiveListeners
			}
			if !effectiveListenersEqual(currentListeners, previousListeners) {
				gatewaysChanged = true
				break
			}
		}
	}

	onGatewaysUpdate := s.onGatewaysUpdate

	s.previousOutputs = outputs
	s.enqueueChangedDataplaneConfigsLocked(prev, outputs)
	s.mu.Unlock()

	// Run callbacks outside the lock to prevent deadlocks and avoid blocking state mutations.
	if gatewaysChanged && onGatewaysUpdate != nil {
		onGatewaysUpdate(outputs.ResolvedGateways)
	}

	return outputs
}

// OwnershipConflictError indicates that an existing resource in the cluster is not owned by the Gateway being reconciled.
type OwnershipConflictError struct {
	Message string
}

func (e *OwnershipConflictError) Error() string {
	return e.Message
}

// RejectedError indicates that one or more data planes rejected the configuration.
// Its list of rejections is sorted by data plane and then reason.
type RejectedError struct {
	// Rejections holds the data-plane rejections, sorted by data plane and then reason.
	Rejections []DataPlaneRejection
}

// NewRejectedError creates a RejectedError with rejections sorted by data plane and then reason.
func NewRejectedError(rejections []DataPlaneRejection) *RejectedError {
	sorted := slices.Clone(rejections)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].DataPlane != sorted[j].DataPlane {
			return sorted[i].DataPlane < sorted[j].DataPlane
		}
		return sorted[i].Reason < sorted[j].Reason
	})
	return &RejectedError{
		Rejections: sorted,
	}
}

func (rejected *RejectedError) Error() string {
	if rejected == nil {
		return ""
	}
	var reasons []string
	for _, rejection := range rejected.Rejections {
		reasons = append(reasons, fmt.Sprintf("%s: %s", rejection.DataPlane, rejection.Reason))
	}
	return strings.Join(reasons, "; ")
}

// NotAnsweredError indicates that one or more data planes have not answered for the configuration.
type NotAnsweredError struct {
	// NotAnswered is the number of data planes that have not answered.
	NotAnswered int
}

// NewNotAnsweredError creates a NotAnsweredError with the count of data planes that have not answered.
func NewNotAnsweredError(notAnswered int) *NotAnsweredError {
	return &NotAnsweredError{
		NotAnswered: notAnswered,
	}
}

func (e *NotAnsweredError) Error() string {
	if e.NotAnswered == 1 {
		return "1 data plane has not applied the revision"
	}
	return fmt.Sprintf("%d data planes have not applied the revision", e.NotAnswered)
}

// reconcileDataplaneKey reconciles the desired data-plane configuration for a single Gateway.
// The worker updates the cache only after the publisher accepts the config.
// For the in-process publisher, this means one proxy update for each changed Gateway
// (rather than a single batch update across all Gateways), so the proxy can briefly serve
// a mix of old and new Gateway configs.
func (s *State) reconcileDataplaneKey(ctx context.Context, gwKey types.NamespacedName) error {
	s.mu.RLock()
	var (
		dpConfig *DataplaneConfig
		gw       *gatewayv1.Gateway
	)
	if s.previousOutputs != nil && s.previousOutputs.DataplaneConfigs != nil {
		dpConfig = s.previousOutputs.DataplaneConfigs[gwKey]
		if cg := s.previousOutputs.CompiledGateways[gwKey]; cg != nil && cg.Gateway != nil {
			if s.gatewayFilter == nil || s.gatewayFilter(cg.Gateway) {
				gw = cg.Gateway
			} else {
				dpConfig = nil
			}
		} else {
			dpConfig = nil
		}
	}
	cachedData := s.dataplaneState[gwKey].acceptedConfig
	hasPublishErr := s.gateways[gwKey] != nil && s.gateways[gwKey].provisioningErrors.publish != nil
	publisher := s.dataplanePublisher
	s.mu.RUnlock()

	if publisher == nil {
		return nil
	}

	if dpConfig == nil || gw == nil {
		s.mu.Lock()
		s.clearPublishErrorLocked(gwKey)
		if cachedData == nil {
			delete(s.dataplaneState, gwKey)
			s.mu.Unlock()
			return nil
		}
		s.mu.Unlock()

		deleteGW := &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: gwKey.Namespace,
				Name:      gwKey.Name,
			},
		}
		if err := publisher.PublishDataplaneConfig(ctx, deleteGW, nil); err != nil {
			klog.Errorf("failed to publish deletion of dataplane config for %s: %v", gwKey, err)
			return err
		}

		s.mu.Lock()
		delete(s.dataplaneState, gwKey)
		s.clearPublishErrorLocked(gwKey)
		s.mu.Unlock()
		return nil
	}

	data, err := json.Marshal(dpConfig)
	if err != nil {
		klog.Errorf("failed to marshal dataplane config for %s: %v", gwKey, err)
		return err
	}

	if bytes.Equal(data, cachedData) && !hasPublishErr {
		return nil
	}

	if err := publisher.PublishDataplaneConfig(ctx, gw, dpConfig); err != nil {
		klog.Errorf("failed to publish dataplane config for %s (revision %s): %v", gwKey, dpConfig.Revision, err)
		s.recordPublishError(gwKey, err)
		return err
	}

	waitCtx, cancel := context.WithTimeout(ctx, dataplaneWaitAppliedLimit)
	defer cancel()

	result, err := publisher.WaitApplied(waitCtx, gw, dpConfig.Revision)
	if err != nil {
		klog.Errorf("failed waiting for dataplane config to be applied for %s (revision %s): %v", gwKey, dpConfig.Revision, err)
		s.recordPublishError(gwKey, err)
		return err
	}

	if len(result.Rejections) > 0 {
		rejectionErr := NewRejectedError(result.Rejections)
		s.recordPublishError(gwKey, rejectionErr)
		return rejectionErr
	}

	// Beyond the Gateway API specification: the specification leaves the Gateway
	// Programmed condition open when data planes have not yet applied the published
	// configuration revision. This implementation reports Programmed=False with
	// reason Pending until every known data plane has applied the revision.
	if result.NotAnswered > 0 {
		notAnsweredErr := NewNotAnsweredError(result.NotAnswered)
		s.recordPublishError(gwKey, notAnsweredErr)
		return notAnsweredErr
	}

	s.mu.Lock()
	s.dataplaneState[gwKey] = gatewayDataplaneState{
		acceptedConfig:   data,
		acceptedRevision: dpConfig.Revision,
	}
	s.clearPublishErrorLocked(gwKey)
	s.mu.Unlock()

	return nil
}

// AppliedRevisions returns a map of Gateway keys to their last accepted
// data-plane configuration revision.
func (s *State) AppliedRevisions() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	revisions := make(map[string]string, len(s.dataplaneState))
	for key, gatewayState := range s.dataplaneState {
		if gatewayState.acceptedRevision != "" {
			revisions[key.String()] = gatewayState.acceptedRevision
		}
	}
	return revisions
}

// clearPublishErrorLocked clears the data-plane publish error for a Gateway.
// It must be called with s.mu held.
func (s *State) clearPublishErrorLocked(gwKey types.NamespacedName) {
	if gw, ok := s.gateways[gwKey]; ok && gw.provisioningErrors.publish != nil {
		gw.provisioningErrors.publish = nil
		s.revision++
		s.markDirtyLocked()
	}
}

func conditionErrorsEqual(first, second *ConditionError) bool {
	if first == nil || second == nil {
		return first == second
	}
	return *first == *second
}

// provisioningErrorsEqual reports whether two provisioning errors are equivalent.
// If both errors wrap RejectedError, their rejections are compared rather than their error messages.
// If both errors wrap ConditionError, their fields are compared.
// If only one error wraps either type, they are not equal.
// For other error types, the error messages are compared.
func provisioningErrorsEqual(firstError, secondError error) bool {
	if firstError == nil || secondError == nil {
		return firstError == secondError
	}
	var firstRejected, secondRejected *RejectedError
	if errors.As(firstError, &firstRejected) && errors.As(secondError, &secondRejected) {
		if firstRejected == nil || secondRejected == nil {
			return firstRejected == secondRejected
		}
		return slices.Equal(firstRejected.Rejections, secondRejected.Rejections)
	}
	if errors.As(firstError, &firstRejected) || errors.As(secondError, &secondRejected) {
		return false
	}
	var firstCondition, secondCondition *ConditionError
	if errors.As(firstError, &firstCondition) && errors.As(secondError, &secondCondition) {
		return conditionErrorsEqual(firstCondition, secondCondition)
	}
	if errors.As(firstError, &firstCondition) || errors.As(secondError, &secondCondition) {
		return false
	}
	return firstError.Error() == secondError.Error()
}

// recordPublishError records the error from a failed data-plane publish attempt on the Gateway's
// provisioning errors.
func (s *State) recordPublishError(gwKey types.NamespacedName, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	gw, ok := s.gateways[gwKey]
	if !ok || provisioningErrorsEqual(gw.provisioningErrors.publish, err) {
		return
	}
	gw.provisioningErrors.publish = err
	s.revision++
	s.markDirtyLocked()
}

// enqueueChangedDataplaneConfigsLocked enqueues data-plane keys whose desired configuration changed.
// Publishing is asynchronous: a worker goroutine started by Start pulls keys from
// dataplaneQueue and applies them to the publisher.
func (s *State) enqueueChangedDataplaneConfigsLocked(prev, cur *Outputs) {
	if s.dataplaneQueue == nil {
		return
	}
	if prev == nil || prev.DataplaneConfigs == nil {
		for gwKey := range cur.DataplaneConfigs {
			s.dataplaneQueue.Forget(gwKey)
			s.dataplaneQueue.Add(gwKey)
		}
		return
	}

	for gwKey, curCfg := range cur.DataplaneConfigs {
		prevCfg := prev.DataplaneConfigs[gwKey]
		if prevCfg == nil || prevCfg.Revision != curCfg.Revision {
			s.dataplaneQueue.Forget(gwKey)
			s.dataplaneQueue.Add(gwKey)
		}
	}
	for gwKey := range prev.DataplaneConfigs {
		if _, ok := cur.DataplaneConfigs[gwKey]; !ok {
			s.dataplaneQueue.Forget(gwKey)
			s.dataplaneQueue.Add(gwKey)
		}
	}
}

func (s *State) snapshotInputsLocked() ModelInputs {
	var gws []*gatewayv1.Gateway
	for _, gwState := range s.gateways {
		if gwState != nil && gwState.Gateway != nil {
			gws = append(gws, gwState.Gateway)
		}
	}
	sort.Slice(gws, func(i, j int) bool {
		if !gws[i].CreationTimestamp.Equal(&gws[j].CreationTimestamp) {
			return gws[i].CreationTimestamp.Before(&gws[j].CreationTimestamp)
		}
		if gws[i].Namespace != gws[j].Namespace {
			return gws[i].Namespace < gws[j].Namespace
		}
		return gws[i].Name < gws[j].Name
	})

	var gcs []*gatewayv1.GatewayClass
	for _, gc := range s.gatewayClasses {
		if gc != nil {
			gcs = append(gcs, gc)
		}
	}
	sort.Slice(gcs, func(i, j int) bool {
		return gcs[i].Name < gcs[j].Name
	})

	gwAddrs := make(map[types.NamespacedName][]gatewayv1.GatewayStatusAddress)
	gwProvErrs := make(map[types.NamespacedName]gatewayProvisioningErrors)
	for k, gwState := range s.gateways {
		if gwState != nil {
			if len(gwState.addresses) > 0 {
				gwAddrs[k] = slices.Clone(gwState.addresses)
			}
			if gwState.provisioningErrors.provisioningError() != nil || gwState.provisioningErrors.notServing != nil {
				gwProvErrs[k] = gwState.provisioningErrors
			}
		}
	}

	var listenerSets []*gatewayv1.ListenerSet
	for _, lsState := range s.listenerSets {
		if lsState != nil && lsState.ListenerSet != nil {
			listenerSets = append(listenerSets, lsState.ListenerSet)
		}
	}
	// Precedence order:
	// 1. Creation time (oldest first)
	// 2. Alphabetically by "{namespace}/{name}"
	sort.Slice(listenerSets, func(i, j int) bool {
		if !listenerSets[i].CreationTimestamp.Equal(&listenerSets[j].CreationTimestamp) {
			return listenerSets[i].CreationTimestamp.Before(&listenerSets[j].CreationTimestamp)
		}
		if listenerSets[i].Namespace != listenerSets[j].Namespace {
			return listenerSets[i].Namespace < listenerSets[j].Namespace
		}
		return listenerSets[i].Name < listenerSets[j].Name
	})

	var routes []*gatewayv1.HTTPRoute
	for _, rState := range s.httpRoutes {
		if rState != nil && rState.HTTPRoute != nil {
			routes = append(routes, rState.HTTPRoute)
		}
	}
	// Precedence order:
	// 1. Creation time (oldest first)
	// 2. Alphabetically by "{namespace}/{name}"
	sort.Slice(routes, func(i, j int) bool {
		if !routes[i].CreationTimestamp.Equal(&routes[j].CreationTimestamp) {
			return routes[i].CreationTimestamp.Before(&routes[j].CreationTimestamp)
		}
		if routes[i].Namespace != routes[j].Namespace {
			return routes[i].Namespace < routes[j].Namespace
		}
		return routes[i].Name < routes[j].Name
	})

	var tlsRoutes []*gatewayv1.TLSRoute
	for _, rState := range s.tlsRoutes {
		if rState != nil && rState.TLSRoute != nil {
			tlsRoutes = append(tlsRoutes, rState.TLSRoute)
		}
	}
	// Precedence order:
	// 1. Creation time (oldest first)
	// 2. Alphabetically by "{namespace}/{name}"
	sort.Slice(tlsRoutes, func(i, j int) bool {
		if !tlsRoutes[i].CreationTimestamp.Equal(&tlsRoutes[j].CreationTimestamp) {
			return tlsRoutes[i].CreationTimestamp.Before(&tlsRoutes[j].CreationTimestamp)
		}
		if tlsRoutes[i].Namespace != tlsRoutes[j].Namespace {
			return tlsRoutes[i].Namespace < tlsRoutes[j].Namespace
		}
		return tlsRoutes[i].Name < tlsRoutes[j].Name
	})

	var grpcRoutes []*gatewayv1.GRPCRoute
	for _, rState := range s.grpcRoutes {
		if rState != nil && rState.GRPCRoute != nil {
			grpcRoutes = append(grpcRoutes, rState.GRPCRoute)
		}
	}
	// Precedence order:
	// 1. Creation time (oldest first)
	// 2. Alphabetically by "{namespace}/{name}"
	sort.Slice(grpcRoutes, func(i, j int) bool {
		if !grpcRoutes[i].CreationTimestamp.Equal(&grpcRoutes[j].CreationTimestamp) {
			return grpcRoutes[i].CreationTimestamp.Before(&grpcRoutes[j].CreationTimestamp)
		}
		if grpcRoutes[i].Namespace != grpcRoutes[j].Namespace {
			return grpcRoutes[i].Namespace < grpcRoutes[j].Namespace
		}
		return grpcRoutes[i].Name < grpcRoutes[j].Name
	})

	var tcpRoutes []*gatewayv1.TCPRoute
	for _, rState := range s.tcpRoutes {
		if rState != nil && rState.TCPRoute != nil {
			tcpRoutes = append(tcpRoutes, rState.TCPRoute)
		}
	}
	// Precedence order:
	// 1. Creation time (oldest first)
	// 2. Alphabetically by "{namespace}/{name}"
	sort.Slice(tcpRoutes, func(i, j int) bool {
		if !tcpRoutes[i].CreationTimestamp.Equal(&tcpRoutes[j].CreationTimestamp) {
			return tcpRoutes[i].CreationTimestamp.Before(&tcpRoutes[j].CreationTimestamp)
		}
		if tcpRoutes[i].Namespace != tcpRoutes[j].Namespace {
			return tcpRoutes[i].Namespace < tcpRoutes[j].Namespace
		}
		return tcpRoutes[i].Name < tcpRoutes[j].Name
	})

	var udpRoutes []*gatewayv1.UDPRoute
	for _, rState := range s.udpRoutes {
		if rState != nil && rState.UDPRoute != nil {
			udpRoutes = append(udpRoutes, rState.UDPRoute)
		}
	}
	// Precedence order:
	// 1. Creation time (oldest first)
	// 2. Alphabetically by "{namespace}/{name}"
	sort.Slice(udpRoutes, func(i, j int) bool {
		if !udpRoutes[i].CreationTimestamp.Equal(&udpRoutes[j].CreationTimestamp) {
			return udpRoutes[i].CreationTimestamp.Before(&udpRoutes[j].CreationTimestamp)
		}
		if udpRoutes[i].Namespace != udpRoutes[j].Namespace {
			return udpRoutes[i].Namespace < udpRoutes[j].Namespace
		}
		return udpRoutes[i].Name < udpRoutes[j].Name
	})

	var backendTLSPolicies []*gatewayv1.BackendTLSPolicy
	for _, b := range s.backendTLSPolicies {
		if b != nil {
			backendTLSPolicies = append(backendTLSPolicies, b)
		}
	}
	sort.Slice(backendTLSPolicies, func(i, j int) bool {
		if !backendTLSPolicies[i].CreationTimestamp.Equal(&backendTLSPolicies[j].CreationTimestamp) {
			return backendTLSPolicies[i].CreationTimestamp.Before(&backendTLSPolicies[j].CreationTimestamp)
		}
		if backendTLSPolicies[i].Namespace != backendTLSPolicies[j].Namespace {
			return backendTLSPolicies[i].Namespace < backendTLSPolicies[j].Namespace
		}
		return backendTLSPolicies[i].Name < backendTLSPolicies[j].Name
	})

	services := make(map[types.NamespacedName]*corev1.Service)
	for k, v := range s.services {
		services[k] = v
	}

	configMaps := make(map[types.NamespacedName]*CompiledConfigMap, len(s.configMaps))
	for k, v := range s.configMaps {
		configMaps[k] = v
	}

	var clusterTrustBundles map[string]string
	if len(s.clusterTrustBundles) > 0 {
		clusterTrustBundles = make(map[string]string, len(s.clusterTrustBundles))
		for k, v := range s.clusterTrustBundles {
			clusterTrustBundles[k] = v
		}
	}

	secrets := make(map[types.NamespacedName]*CompiledSecret, len(s.secrets))
	for k, v := range s.secrets {
		secrets[k] = v
	}

	namespaces := make(map[string]*corev1.Namespace)
	for k, v := range s.namespaces {
		namespaces[k] = v
	}

	referenceGrants := make(map[types.NamespacedName]*gatewayv1beta1.ReferenceGrant)
	for k, v := range s.referenceGrants {
		referenceGrants[k] = v
	}

	var suppAddrs []gatewayv1.AddressType
	if s.supportedAddressTypes != nil {
		suppAddrs = make([]gatewayv1.AddressType, len(s.supportedAddressTypes))
		copy(suppAddrs, s.supportedAddressTypes)
	}

	var supportedRoutabilities []gatewayv1.GatewayAddressRoutabilityType
	if s.supportedAddressRoutabilities != nil {
		supportedRoutabilities = make([]gatewayv1.GatewayAddressRoutabilityType, len(s.supportedAddressRoutabilities))
		copy(supportedRoutabilities, s.supportedAddressRoutabilities)
	}

	allInOne := false
	if s.dataplanePublisher == nil {
		allInOne = true
	} else if _, ok := s.dataplanePublisher.(*InProcessDataplanePublisher); ok {
		allInOne = true
	}

	var disabledRouteKinds map[gatewayv1.Kind]bool
	if len(s.disabledRouteKinds) > 0 {
		disabledRouteKinds = make(map[gatewayv1.Kind]bool, len(s.disabledRouteKinds))
		for k, v := range s.disabledRouteKinds {
			disabledRouteKinds[k] = v
		}
	}

	var certSources map[string]CertificateSource
	if len(s.certificateSources) > 0 {
		certSources = make(map[string]CertificateSource, len(s.certificateSources))
		for k, v := range s.certificateSources {
			certSources[k] = v
		}
	}

	var extProcServices map[schema.GroupKind]string
	if len(s.extProcServices) > 0 {
		extProcServices = make(map[schema.GroupKind]string, len(s.extProcServices))
		for k, v := range s.extProcServices {
			extProcServices[k] = v
		}
	}

	return ModelInputs{
		Revision:                      s.revision,
		Gateways:                      gws,
		GatewayClasses:                gcs,
		GatewayAddresses:              gwAddrs,
		ProvisioningErrors:            gwProvErrs,
		SupportedAddressTypes:         suppAddrs,
		SupportedAddressRoutabilities: supportedRoutabilities,
		ListenerSets:                  listenerSets,
		HTTPRoutes:                    routes,
		TLSRoutes:                     tlsRoutes,
		GRPCRoutes:                    grpcRoutes,
		TCPRoutes:                     tcpRoutes,
		UDPRoutes:                     udpRoutes,
		Services:                      services,
		BackendTLSPolicies:            backendTLSPolicies,
		ConfigMaps:                    configMaps,
		ClusterTrustBundles:           clusterTrustBundles,
		ClusterTrustBundleUnavailable: s.clusterTrustBundleUnavailable,
		Secrets:                       secrets,
		Namespaces:                    namespaces,
		ReferenceGrants:               referenceGrants,
		RefValidator:                  mapReferenceValidator{referenceGrants: referenceGrants},
		ControllerName:                s.controllerName,
		AllInOneMode:                  allInOne,
		GatewayCRDBundleVersion:       s.gatewayCRDBundleVersion,
		ExtProcServices:               extProcServices,
		DisabledRouteKinds:            disabledRouteKinds,
		CertificateSources:            certSources,
		ListenerValidator:             s.listenerValidator,
	}
}

func (s *State) diffAndEmitLocked(outputs *Outputs) {
	prev := s.previousOutputs

	// 1. Gateway diff
	var prevGWStatuses map[types.NamespacedName]gatewayv1.GatewayStatus
	if prev != nil {
		prevGWStatuses = prev.GatewayStatuses
	}
	allGWKeys := make(map[types.NamespacedName]bool)
	for k := range outputs.GatewayStatuses {
		allGWKeys[k] = true
	}
	if prevGWStatuses != nil {
		for k := range prevGWStatuses {
			allGWKeys[k] = true
		}
	}
	for k := range allGWKeys {
		cur, curOk := outputs.GatewayStatuses[k]
		old, oldOk := prevGWStatuses[k]
		curP := outputs.GatewayParameters[k]
		var oldP *Parameters
		if prev != nil && prev.GatewayParameters != nil {
			oldP = prev.GatewayParameters[k]
		}
		curErr := outputs.GatewayParametersErrors[k]
		var oldErr error
		if prev != nil && prev.GatewayParametersErrors != nil {
			oldErr = prev.GatewayParametersErrors[k]
		}
		errChanged := (curErr == nil) != (oldErr == nil) || (curErr != nil && oldErr != nil && curErr.Error() != oldErr.Error())
		paramsChanged := !ParametersEqual(curP, oldP) || errChanged
		var currentListeners, previousListeners []*EffectiveListener
		if compiledGateway := outputs.CompiledGateways[k]; compiledGateway != nil {
			currentListeners = compiledGateway.EffectiveListeners
		}
		if prev != nil && prev.CompiledGateways != nil {
			if compiledGateway := prev.CompiledGateways[k]; compiledGateway != nil {
				previousListeners = compiledGateway.EffectiveListeners
			}
		}
		listenersChanged := !effectiveListenersEqual(currentListeners, previousListeners)
		if curOk != oldOk || (curOk && !GatewayStatusesEqual(cur, old)) || paramsChanged || listenersChanged {
			s.gatewaySource.Enqueue(ctrl.Request{NamespacedName: k})
		}
	}

	// 2. HTTPRoute diff
	var prevRouteStatuses map[types.NamespacedName]gatewayv1.HTTPRouteStatus
	if prev != nil {
		prevRouteStatuses = prev.HTTPRouteStatuses
	}
	allRouteKeys := make(map[types.NamespacedName]bool)
	for k := range outputs.HTTPRouteStatuses {
		allRouteKeys[k] = true
	}
	if prevRouteStatuses != nil {
		for k := range prevRouteStatuses {
			allRouteKeys[k] = true
		}
	}
	for k := range allRouteKeys {
		cur, curOk := outputs.HTTPRouteStatuses[k]
		old, oldOk := prevRouteStatuses[k]
		if curOk != oldOk || (curOk && !HTTPRouteStatusesEqual(cur, old)) {
			s.httpRouteSource.Enqueue(ctrl.Request{NamespacedName: k})
		}
	}

	// 2b. TLSRoute diff
	var prevTLSRouteStatuses map[types.NamespacedName]gatewayv1.TLSRouteStatus
	if prev != nil {
		prevTLSRouteStatuses = prev.TLSRouteStatuses
	}
	allTLSRouteKeys := make(map[types.NamespacedName]bool)
	for k := range outputs.TLSRouteStatuses {
		allTLSRouteKeys[k] = true
	}
	if prevTLSRouteStatuses != nil {
		for k := range prevTLSRouteStatuses {
			allTLSRouteKeys[k] = true
		}
	}
	for k := range allTLSRouteKeys {
		cur, curOk := outputs.TLSRouteStatuses[k]
		old, oldOk := prevTLSRouteStatuses[k]
		if curOk != oldOk || (curOk && !TLSRouteStatusesEqual(cur, old)) {
			s.tlsRouteSource.Enqueue(ctrl.Request{NamespacedName: k})
		}
	}

	// 2c. GRPCRoute diff
	var prevGRPCRouteStatuses map[types.NamespacedName]gatewayv1.GRPCRouteStatus
	if prev != nil {
		prevGRPCRouteStatuses = prev.GRPCRouteStatuses
	}
	allGRPCRouteKeys := make(map[types.NamespacedName]bool)
	for k := range outputs.GRPCRouteStatuses {
		allGRPCRouteKeys[k] = true
	}
	if prevGRPCRouteStatuses != nil {
		for k := range prevGRPCRouteStatuses {
			allGRPCRouteKeys[k] = true
		}
	}
	for k := range allGRPCRouteKeys {
		cur, curOk := outputs.GRPCRouteStatuses[k]
		old, oldOk := prevGRPCRouteStatuses[k]
		if curOk != oldOk || (curOk && !GRPCRouteStatusesEqual(cur, old)) {
			s.grpcRouteSource.Enqueue(ctrl.Request{NamespacedName: k})
		}
	}

	// 2d. TCPRoute diff
	var prevTCPRouteStatuses map[types.NamespacedName]gatewayv1.TCPRouteStatus
	if prev != nil {
		prevTCPRouteStatuses = prev.TCPRouteStatuses
	}
	allTCPRouteKeys := make(map[types.NamespacedName]bool)
	for k := range outputs.TCPRouteStatuses {
		allTCPRouteKeys[k] = true
	}
	if prevTCPRouteStatuses != nil {
		for k := range prevTCPRouteStatuses {
			allTCPRouteKeys[k] = true
		}
	}
	for k := range allTCPRouteKeys {
		cur, curOk := outputs.TCPRouteStatuses[k]
		old, oldOk := prevTCPRouteStatuses[k]
		if curOk != oldOk || (curOk && !TCPRouteStatusesEqual(cur, old)) {
			s.tcpRouteSource.Enqueue(ctrl.Request{NamespacedName: k})
		}
	}

	// 2e. UDPRoute diff
	var prevUDPRouteStatuses map[types.NamespacedName]gatewayv1.UDPRouteStatus
	if prev != nil {
		prevUDPRouteStatuses = prev.UDPRouteStatuses
	}
	allUDPRouteKeys := make(map[types.NamespacedName]bool)
	for k := range outputs.UDPRouteStatuses {
		allUDPRouteKeys[k] = true
	}
	if prevUDPRouteStatuses != nil {
		for k := range prevUDPRouteStatuses {
			allUDPRouteKeys[k] = true
		}
	}
	for k := range allUDPRouteKeys {
		cur, curOk := outputs.UDPRouteStatuses[k]
		old, oldOk := prevUDPRouteStatuses[k]
		if curOk != oldOk || (curOk && !UDPRouteStatusesEqual(cur, old)) {
			s.udpRouteSource.Enqueue(ctrl.Request{NamespacedName: k})
		}
	}

	// 3. ListenerSet diff
	var prevLSStatuses map[types.NamespacedName]gatewayv1.ListenerSetStatus
	if prev != nil {
		prevLSStatuses = prev.ListenerSetStatuses
	}
	allLSKeys := make(map[types.NamespacedName]bool)
	for k := range outputs.ListenerSetStatuses {
		allLSKeys[k] = true
	}
	if prevLSStatuses != nil {
		for k := range prevLSStatuses {
			allLSKeys[k] = true
		}
	}
	for k := range allLSKeys {
		cur, curOk := outputs.ListenerSetStatuses[k]
		old, oldOk := prevLSStatuses[k]
		if curOk != oldOk || (curOk && !ListenerSetStatusesEqual(cur, old)) {
			s.listenerSetSource.Enqueue(ctrl.Request{NamespacedName: k})
		}
	}

	// 4. BackendTLSPolicy diff
	var prevPolicyStatuses map[types.NamespacedName]gatewayv1.PolicyStatus
	if prev != nil {
		prevPolicyStatuses = prev.BackendTLSPolicyStatuses
	}
	allPolicyKeys := make(map[types.NamespacedName]bool)
	for k := range outputs.BackendTLSPolicyStatuses {
		allPolicyKeys[k] = true
	}
	if prevPolicyStatuses != nil {
		for k := range prevPolicyStatuses {
			allPolicyKeys[k] = true
		}
	}
	for k := range allPolicyKeys {
		cur, curOk := outputs.BackendTLSPolicyStatuses[k]
		old, oldOk := prevPolicyStatuses[k]
		if curOk != oldOk || (curOk && !PolicyStatusesEqual(cur, old)) {
			s.backendTLSPolicySource.Enqueue(ctrl.Request{NamespacedName: k})
		}
	}

	// 5. GatewayClass diff
	var prevGCStatuses map[types.NamespacedName]gatewayv1.GatewayClassStatus
	if prev != nil {
		prevGCStatuses = prev.GatewayClassStatuses
	}
	allGCKeys := make(map[types.NamespacedName]bool)
	for k := range outputs.GatewayClassStatuses {
		allGCKeys[k] = true
	}
	if prevGCStatuses != nil {
		for k := range prevGCStatuses {
			allGCKeys[k] = true
		}
	}
	for k := range allGCKeys {
		cur, curOk := outputs.GatewayClassStatuses[k]
		old, oldOk := prevGCStatuses[k]
		if curOk != oldOk || (curOk && !GatewayClassStatusesEqual(cur, old)) {
			s.gatewayClassSource.Enqueue(ctrl.Request{NamespacedName: k})
		}
	}
}

func reflectGatewaysEqual(a, b []*gatewayv1.Gateway) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Namespace != b[i].Namespace || a[i].Name != b[i].Name || a[i].Generation != b[i].Generation {
			return false
		}
	}
	return true
}

// effectiveListenersEqual reports whether two effective listener slices have the
// same length and matching owner, name, port, protocol, hostname, and Accepted,
// Conflicted, and Programmed condition statuses at each position.
func effectiveListenersEqual(a, b []*EffectiveListener) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		listenerA := a[i]
		listenerB := b[i]
		if (listenerA == nil) != (listenerB == nil) {
			return false
		}
		if listenerA == nil {
			continue
		}
		if listenerA.Owner != listenerB.Owner ||
			listenerA.Name != listenerB.Name ||
			listenerA.Port != listenerB.Port ||
			listenerA.Protocol != listenerB.Protocol ||
			ValueOf(listenerA.Hostname) != ValueOf(listenerB.Hostname) ||
			listenerA.IsAccepted() != listenerB.IsAccepted() ||
			listenerA.IsConflicted() != listenerB.IsConflicted() ||
			listenerA.IsProgrammed() != listenerB.IsProgrammed() {
			return false
		}
	}
	return true
}

func (s *State) GetDesiredGatewayStatus(key types.NamespacedName) (gatewayv1.GatewayStatus, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.previousOutputs == nil {
		return gatewayv1.GatewayStatus{}, false
	}
	st, ok := s.previousOutputs.GatewayStatuses[key]
	return st, ok
}

// GetGatewayParameters returns the resolved Parameters for a Gateway.
// - params: the resolved parameters.
// - found: true if State has compiled outputs for this Gateway; false if not yet computed.
// - err: non-nil if parameter resolution failed for this Gateway or its GatewayClass.
func (s *State) GetGatewayParameters(key types.NamespacedName) (*Parameters, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.previousOutputs == nil {
		return nil, false, nil
	}
	if pErr, ok := s.previousOutputs.GatewayParametersErrors[key]; ok && pErr != nil {
		return nil, true, pErr
	}
	p, ok := s.previousOutputs.GatewayParameters[key]
	if !ok {
		return nil, false, nil
	}
	return p, true, nil
}

func (s *State) GetDesiredHTTPRouteStatus(key types.NamespacedName) (gatewayv1.HTTPRouteStatus, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.previousOutputs == nil {
		return gatewayv1.HTTPRouteStatus{}, false
	}
	st, ok := s.previousOutputs.HTTPRouteStatuses[key]
	return st, ok
}

func (s *State) GetDesiredTLSRouteStatus(key types.NamespacedName) (gatewayv1.TLSRouteStatus, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.previousOutputs == nil {
		return gatewayv1.TLSRouteStatus{}, false
	}
	st, ok := s.previousOutputs.TLSRouteStatuses[key]
	return st, ok
}

func (s *State) GetDesiredGRPCRouteStatus(key types.NamespacedName) (gatewayv1.GRPCRouteStatus, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.previousOutputs == nil {
		return gatewayv1.GRPCRouteStatus{}, false
	}
	st, ok := s.previousOutputs.GRPCRouteStatuses[key]
	return st, ok
}

func (s *State) GetDesiredTCPRouteStatus(key types.NamespacedName) (gatewayv1.TCPRouteStatus, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.previousOutputs == nil {
		return gatewayv1.TCPRouteStatus{}, false
	}
	st, ok := s.previousOutputs.TCPRouteStatuses[key]
	return st, ok
}

func (s *State) GetDesiredUDPRouteStatus(key types.NamespacedName) (gatewayv1.UDPRouteStatus, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.previousOutputs == nil {
		return gatewayv1.UDPRouteStatus{}, false
	}
	st, ok := s.previousOutputs.UDPRouteStatuses[key]
	return st, ok
}

func (s *State) GetDesiredListenerSetStatus(key types.NamespacedName) (gatewayv1.ListenerSetStatus, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.previousOutputs == nil {
		return gatewayv1.ListenerSetStatus{}, false
	}
	st, ok := s.previousOutputs.ListenerSetStatuses[key]
	return st, ok
}

func (s *State) GetDesiredBackendTLSPolicyStatus(key types.NamespacedName) (gatewayv1.PolicyStatus, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.previousOutputs == nil {
		return gatewayv1.PolicyStatus{}, false
	}
	st, ok := s.previousOutputs.BackendTLSPolicyStatuses[key]
	return st, ok
}

func (s *State) GetDesiredGatewayClassStatus(key types.NamespacedName) (gatewayv1.GatewayClassStatus, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.previousOutputs == nil {
		return gatewayv1.GatewayClassStatus{}, false
	}
	st, ok := s.previousOutputs.GatewayClassStatuses[key]
	return st, ok
}

// Input mutation methods

func (s *State) UpsertGatewayClass(gc *gatewayv1.GatewayClass) {
	if gc == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := types.NamespacedName{Name: gc.Name}
	old := s.gatewayClasses[key]
	if old != nil && reflect.DeepEqual(old.Spec, gc.Spec) && reflect.DeepEqual(old.Labels, gc.Labels) && old.Generation == gc.Generation {
		return
	}

	s.gatewayClasses[key] = gc.DeepCopy()
	s.revision++
	s.markDirtyLocked()
}

func (s *State) DeleteGatewayClass(name types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := types.NamespacedName{Name: name.Name}
	if _, ok := s.gatewayClasses[key]; ok {
		delete(s.gatewayClasses, key)
		s.revision++
		s.markDirtyLocked()
	}
}

func (s *State) GetGatewayClass(name string) (*gatewayv1.GatewayClass, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	gc, ok := s.gatewayClasses[types.NamespacedName{Name: name}]
	return gc, ok
}

func (s *State) GetGatewayClasses() map[types.NamespacedName]*gatewayv1.GatewayClass {
	s.mu.RLock()
	defer s.mu.RUnlock()

	gcs := make(map[types.NamespacedName]*gatewayv1.GatewayClass)
	for k, v := range s.gatewayClasses {
		gcs[k] = v
	}
	return gcs
}

func (s *State) UpsertGateway(gw *gatewayv1.Gateway) {
	if gw == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name}

	if s.gatewayFilter != nil && !s.gatewayFilter(gw) {
		if _, ok := s.gateways[key]; ok {
			delete(s.gateways, key)
			s.revision++
			s.markDirtyLocked()
		}
		return
	}

	old := s.gateways[key]
	if old != nil && old.Gateway != nil && reflect.DeepEqual(old.Spec, gw.Spec) && reflect.DeepEqual(old.Labels, gw.Labels) && old.Generation == gw.Generation {
		return
	}

	if old != nil {
		old.Gateway = gw.DeepCopy()
	} else {
		s.gateways[key] = &GatewayState{Gateway: gw.DeepCopy()}
	}
	s.revision++
	s.markDirtyLocked()
}

func (s *State) DeleteGateway(name types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.gateways[name]; ok {
		delete(s.gateways, name)
		s.revision++
		s.markDirtyLocked()
	}
}

// RegisterCertificateSources registers named CertificateSource implementations and provides them with
// a trigger callback to request a State recompute when their caches change.
func (s *State) RegisterCertificateSources(sources map[string]CertificateSource) {
	s.mu.Lock()
	if len(sources) == 0 {
		s.certificateSources = nil
		s.revision++
		s.markDirtyLocked()
		s.mu.Unlock()
		return
	}
	s.certificateSources = make(map[string]CertificateSource, len(sources))
	var triggerables []TriggerableCertificateSource
	for name, src := range sources {
		s.certificateSources[name] = src
		if t, ok := src.(TriggerableCertificateSource); ok {
			triggerables = append(triggerables, t)
		}
	}
	s.revision++
	s.markDirtyLocked()
	s.mu.Unlock()

	// Set triggers outside the lock so that any synchronous actions in SetRecomputeTrigger cannot deadlock.
	for _, t := range triggerables {
		t.SetRecomputeTrigger(s.TriggerRecompute)
	}
}

// TriggerRecompute requests a State recompute, notifying watchers when complete.
func (s *State) TriggerRecompute() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revision++
	s.markDirtyLocked()
}

func (s *State) SetGatewayAddresses(key types.NamespacedName, addrs []gatewayv1.GatewayStatusAddress) {
	s.mu.Lock()
	defer s.mu.Unlock()

	gw, ok := s.gateways[key]
	if !ok || reflectAddressesEqual(gw.addresses, addrs) {
		return
	}

	if len(addrs) == 0 {
		gw.addresses = nil
	} else {
		gw.addresses = slices.Clone(addrs)
	}
	s.revision++
	s.markDirtyLocked()
}

func (s *State) DeleteGatewayAddresses(key types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if gw, ok := s.gateways[key]; ok && gw.addresses != nil {
		gw.addresses = nil
		s.revision++
		s.markDirtyLocked()
	}
}

func (s *State) GetGatewayAddresses() map[types.NamespacedName][]gatewayv1.GatewayStatusAddress {
	s.mu.RLock()
	defer s.mu.RUnlock()

	gwAddrs := make(map[types.NamespacedName][]gatewayv1.GatewayStatusAddress)
	for k, gw := range s.gateways {
		if gw != nil && len(gw.addresses) > 0 {
			gwAddrs[k] = slices.Clone(gw.addresses)
		}
	}
	return gwAddrs
}

// SetGatewayProvisioningErrors sets the address provider's failure and not-serving error for a Gateway.
func (s *State) SetGatewayProvisioningErrors(key types.NamespacedName, addressProviderError error, notServingError *ConditionError) {
	s.mu.Lock()
	defer s.mu.Unlock()

	gw, ok := s.gateways[key]
	if !ok {
		return
	}

	errs := gw.provisioningErrors
	if provisioningErrorsEqual(errs.addressProvider, addressProviderError) && conditionErrorsEqual(errs.notServing, notServingError) {
		return
	}

	errs.addressProvider = addressProviderError
	errs.notServing = notServingError
	gw.provisioningErrors = errs
	s.revision++
	s.markDirtyLocked()
}

// SetSupportedAddressTypes sets the address types supported by the active provider.
func (s *State) SetSupportedAddressTypes(types []gatewayv1.AddressType) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.supportedAddressTypes = make([]gatewayv1.AddressType, len(types))
	copy(s.supportedAddressTypes, types)
	s.revision++
	s.markDirtyLocked()
}

// GetSupportedAddressTypes returns the address types supported by the active provider.
func (s *State) GetSupportedAddressTypes() []gatewayv1.AddressType {
	s.mu.RLock()
	defer s.mu.RUnlock()

	res := make([]gatewayv1.AddressType, len(s.supportedAddressTypes))
	copy(res, s.supportedAddressTypes)
	return res
}

// SetSupportedAddressRoutabilities sets the non-empty address routability values supported by the active provider.
func (s *State) SetSupportedAddressRoutabilities(routabilities []gatewayv1.GatewayAddressRoutabilityType) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.supportedAddressRoutabilities = make([]gatewayv1.GatewayAddressRoutabilityType, len(routabilities))
	copy(s.supportedAddressRoutabilities, routabilities)
	s.revision++
	s.markDirtyLocked()
}

// GetSupportedAddressRoutabilities returns the non-empty address routability values supported by the active provider.
func (s *State) GetSupportedAddressRoutabilities() []gatewayv1.GatewayAddressRoutabilityType {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make([]gatewayv1.GatewayAddressRoutabilityType, len(s.supportedAddressRoutabilities))
	copy(result, s.supportedAddressRoutabilities)
	return result
}

func (s *State) GetEffectiveListeners(key types.NamespacedName) []*EffectiveListener {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.previousOutputs == nil || s.previousOutputs.CompiledGateways == nil {
		return nil
	}
	cg := s.previousOutputs.CompiledGateways[key]
	if cg == nil {
		return nil
	}
	return cg.EffectiveListeners
}

func (s *State) UpsertNamespace(ns *corev1.Namespace) {
	if ns == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	old := s.namespaces[ns.Name]
	if old != nil && reflect.DeepEqual(old.Labels, ns.Labels) {
		return
	}

	s.namespaces[ns.Name] = ns.DeepCopy()
	s.revision++
	s.markDirtyLocked()
}

func (s *State) DeleteNamespace(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.namespaces[name]; ok {
		delete(s.namespaces, name)
		s.revision++
		s.markDirtyLocked()
	}
}

func (s *State) GetNamespaces() map[string]*corev1.Namespace {
	s.mu.RLock()
	defer s.mu.RUnlock()

	namespaces := make(map[string]*corev1.Namespace)
	for k, v := range s.namespaces {
		namespaces[k] = v
	}
	return namespaces
}

func (s *State) UpsertReferenceGrant(rg *gatewayv1beta1.ReferenceGrant) {
	if rg == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := types.NamespacedName{Namespace: rg.Namespace, Name: rg.Name}
	old := s.referenceGrants[key]
	if old != nil && reflect.DeepEqual(old.Spec, rg.Spec) && reflect.DeepEqual(old.Labels, rg.Labels) && old.Generation == rg.Generation {
		return
	}

	s.referenceGrants[key] = rg.DeepCopy()
	s.revision++
	s.markDirtyLocked()
}

func (s *State) DeleteReferenceGrant(name types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.referenceGrants[name]; ok {
		delete(s.referenceGrants, name)
		s.revision++
		s.markDirtyLocked()
	}
}

func (s *State) UpsertSecret(secret *corev1.Secret) {
	if secret == nil {
		return
	}
	compiled := CompileSecret(secret)

	s.mu.Lock()
	defer s.mu.Unlock()

	old := s.secrets[compiled.Key]
	if old != nil && old.equalContent(compiled) {
		if old.ResourceVersion != compiled.ResourceVersion {
			s.secrets[compiled.Key] = compiled
		}
		return
	}

	s.secrets[compiled.Key] = compiled
	s.revision++
	s.markDirtyLocked()
}

func (s *State) DeleteSecret(name types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.secrets[name]; ok {
		delete(s.secrets, name)
		s.revision++
		s.markDirtyLocked()
	}
}

func (s *State) GetSecrets() map[types.NamespacedName]*CompiledSecret {
	s.mu.RLock()
	defer s.mu.RUnlock()

	secrets := make(map[types.NamespacedName]*CompiledSecret, len(s.secrets))
	for key, compiled := range s.secrets {
		secrets[key] = compiled
	}
	return secrets
}

func (s *State) UpsertConfigMap(configMap *corev1.ConfigMap) {
	if configMap == nil {
		return
	}
	compiled := CompileConfigMap(configMap)

	s.mu.Lock()
	defer s.mu.Unlock()

	old := s.configMaps[compiled.Key]
	if old != nil && old.equalContent(compiled) {
		if old.ResourceVersion != compiled.ResourceVersion ||
			old.UnknownDataKey != compiled.UnknownDataKey ||
			old.UnknownBinaryDataKey != compiled.UnknownBinaryDataKey {
			s.configMaps[compiled.Key] = compiled
		}
		return
	}

	s.configMaps[compiled.Key] = compiled
	s.revision++
	s.markDirtyLocked()
}

func (s *State) DeleteConfigMap(name types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.configMaps[name]; ok {
		delete(s.configMaps, name)
		s.revision++
		s.markDirtyLocked()
	}
}

func (s *State) GetConfigMaps() map[types.NamespacedName]*CompiledConfigMap {
	s.mu.RLock()
	defer s.mu.RUnlock()

	configMaps := make(map[types.NamespacedName]*CompiledConfigMap, len(s.configMaps))
	for key, compiled := range s.configMaps {
		configMaps[key] = compiled
	}
	return configMaps
}

// UpsertClusterTrustBundle stores or updates a ClusterTrustBundle's PEM trustBundle by name.
func (s *State) UpsertClusterTrustBundle(name, trustBundle string) {
	if name == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if old, ok := s.clusterTrustBundles[name]; ok && old == trustBundle {
		return
	}
	s.clusterTrustBundles[name] = trustBundle
	s.revision++
	s.markDirtyLocked()
}

// DeleteClusterTrustBundle removes a ClusterTrustBundle by name.
func (s *State) DeleteClusterTrustBundle(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.clusterTrustBundles[name]; ok {
		delete(s.clusterTrustBundles, name)
		s.revision++
		s.markDirtyLocked()
	}
}

// GetClusterTrustBundles returns a copy of stored ClusterTrustBundles keyed by name.
func (s *State) GetClusterTrustBundles() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	bundles := make(map[string]string, len(s.clusterTrustBundles))
	for k, v := range s.clusterTrustBundles {
		bundles[k] = v
	}
	return bundles
}

// SetClusterTrustBundleUnavailable records whether the ClusterTrustBundle API is unavailable on the cluster.
func (s *State) SetClusterTrustBundleUnavailable(unavailable bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.clusterTrustBundleUnavailable == unavailable {
		return
	}
	s.clusterTrustBundleUnavailable = unavailable
	s.revision++
	s.markDirtyLocked()
}

// ClusterTrustBundleUnavailable reports whether the ClusterTrustBundle API is unavailable on the cluster.
func (s *State) ClusterTrustBundleUnavailable() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.clusterTrustBundleUnavailable
}

func (s *State) UpsertService(svc *corev1.Service) {
	if svc == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := types.NamespacedName{Namespace: svc.Namespace, Name: svc.Name}
	old := s.services[key]
	if old != nil && reflect.DeepEqual(old.Spec.Ports, svc.Spec.Ports) && old.Spec.ClusterIP == svc.Spec.ClusterIP && reflect.DeepEqual(old.Labels, svc.Labels) && reflect.DeepEqual(old.Annotations, svc.Annotations) {
		return
	}

	s.services[key] = svc.DeepCopy()
	s.revision++
	s.markDirtyLocked()
}

func (s *State) DeleteService(name types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.services[name]; ok {
		delete(s.services, name)
		s.revision++
		s.markDirtyLocked()
	}
}

func (s *State) GetService(name types.NamespacedName) *corev1.Service {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.services[name]
}

func (s *State) UpsertHTTPRoute(route *gatewayv1.HTTPRoute) {
	if route == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := types.NamespacedName{Namespace: route.Namespace, Name: route.Name}
	old := s.httpRoutes[key]
	if old != nil && old.HTTPRoute != nil && reflect.DeepEqual(old.Spec, route.Spec) && reflect.DeepEqual(old.Labels, route.Labels) && old.Generation == route.Generation {
		return
	}

	s.httpRoutes[key] = &HTTPRouteState{
		HTTPRoute: route.DeepCopy(),
	}
	s.revision++
	s.markDirtyLocked()
}

func (s *State) GetHTTPRoute(name types.NamespacedName) *HTTPRouteState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.httpRoutes[name]
}

func (s *State) DeleteHTTPRoute(name types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.httpRoutes[name]; ok {
		delete(s.httpRoutes, name)
		s.revision++
		s.markDirtyLocked()
	}
}

func (s *State) UpsertTLSRoute(route *gatewayv1.TLSRoute) {
	if route == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := types.NamespacedName{Namespace: route.Namespace, Name: route.Name}
	old := s.tlsRoutes[key]
	if old != nil && old.TLSRoute != nil && reflect.DeepEqual(old.Spec, route.Spec) && reflect.DeepEqual(old.Labels, route.Labels) && old.Generation == route.Generation {
		return
	}

	s.tlsRoutes[key] = &TLSRouteState{
		TLSRoute: route.DeepCopy(),
	}
	s.revision++
	s.markDirtyLocked()
}

func (s *State) GetTLSRoute(name types.NamespacedName) *TLSRouteState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.tlsRoutes[name]
}

func (s *State) DeleteTLSRoute(name types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.tlsRoutes[name]; ok {
		delete(s.tlsRoutes, name)
		s.revision++
		s.markDirtyLocked()
	}
}

func (s *State) UpsertGRPCRoute(route *gatewayv1.GRPCRoute) {
	if route == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := types.NamespacedName{Namespace: route.Namespace, Name: route.Name}
	old := s.grpcRoutes[key]
	if old != nil && old.GRPCRoute != nil && reflect.DeepEqual(old.Spec, route.Spec) && reflect.DeepEqual(old.Labels, route.Labels) && old.Generation == route.Generation {
		return
	}

	s.grpcRoutes[key] = &GRPCRouteState{
		GRPCRoute: route.DeepCopy(),
	}
	s.revision++
	s.markDirtyLocked()
}

func (s *State) GetGRPCRoute(name types.NamespacedName) *GRPCRouteState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.grpcRoutes[name]
}

func (s *State) DeleteGRPCRoute(name types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.grpcRoutes[name]; ok {
		delete(s.grpcRoutes, name)
		s.revision++
		s.markDirtyLocked()
	}
}

func (s *State) UpsertTCPRoute(route *gatewayv1.TCPRoute) {
	if route == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := types.NamespacedName{Namespace: route.Namespace, Name: route.Name}
	old := s.tcpRoutes[key]
	if old != nil && old.TCPRoute != nil && reflect.DeepEqual(old.Spec, route.Spec) && reflect.DeepEqual(old.Labels, route.Labels) && old.Generation == route.Generation {
		return
	}

	s.tcpRoutes[key] = &TCPRouteState{
		TCPRoute: route.DeepCopy(),
	}
	s.revision++
	s.markDirtyLocked()
}

func (s *State) GetTCPRoute(name types.NamespacedName) *TCPRouteState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.tcpRoutes[name]
}

func (s *State) DeleteTCPRoute(name types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.tcpRoutes[name]; ok {
		delete(s.tcpRoutes, name)
		s.revision++
		s.markDirtyLocked()
	}
}

func (s *State) UpsertUDPRoute(route *gatewayv1.UDPRoute) {
	if route == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := types.NamespacedName{Namespace: route.Namespace, Name: route.Name}
	old := s.udpRoutes[key]
	if old != nil && old.UDPRoute != nil && reflect.DeepEqual(old.Spec, route.Spec) && reflect.DeepEqual(old.Labels, route.Labels) && old.Generation == route.Generation {
		return
	}

	s.udpRoutes[key] = &UDPRouteState{
		UDPRoute: route.DeepCopy(),
	}
	s.revision++
	s.markDirtyLocked()
}

func (s *State) GetUDPRoute(name types.NamespacedName) *UDPRouteState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.udpRoutes[name]
}

func (s *State) DeleteUDPRoute(name types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.udpRoutes[name]; ok {
		delete(s.udpRoutes, name)
		s.revision++
		s.markDirtyLocked()
	}
}

func (s *State) UpsertBackendTLSPolicy(policy *gatewayv1.BackendTLSPolicy) {
	if policy == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := types.NamespacedName{Namespace: policy.Namespace, Name: policy.Name}
	old := s.backendTLSPolicies[key]
	if old != nil && reflect.DeepEqual(old.Spec, policy.Spec) && reflect.DeepEqual(old.Labels, policy.Labels) && old.Generation == policy.Generation {
		return
	}

	s.backendTLSPolicies[key] = policy.DeepCopy()
	s.revision++
	s.markDirtyLocked()
}

func (s *State) DeleteBackendTLSPolicy(name types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.backendTLSPolicies[name]; ok {
		delete(s.backendTLSPolicies, name)
		s.revision++
		s.markDirtyLocked()
	}
}

func (s *State) GetGateways() []*GatewayState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var gateways []*GatewayState
	for _, gw := range s.gateways {
		gateways = append(gateways, gw)
	}
	return gateways
}

func (s *State) GetHTTPRoutes() []*HTTPRouteState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var routes []*HTTPRouteState
	for _, route := range s.httpRoutes {
		routes = append(routes, route)
	}

	// Precedence order:
	// 1. Creation time (oldest first)
	// 2. Alphabetically by "{namespace}/{name}"
	sort.Slice(routes, func(i, j int) bool {
		if !routes[i].CreationTimestamp.Equal(&routes[j].CreationTimestamp) {
			return routes[i].CreationTimestamp.Before(&routes[j].CreationTimestamp)
		}
		if routes[i].Namespace != routes[j].Namespace {
			return routes[i].Namespace < routes[j].Namespace
		}
		return routes[i].Name < routes[j].Name
	})

	return routes
}

func (s *State) GetTLSRoutes() []*TLSRouteState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var routes []*TLSRouteState
	for _, route := range s.tlsRoutes {
		routes = append(routes, route)
	}

	// Precedence order:
	// 1. Creation time (oldest first)
	// 2. Alphabetically by "{namespace}/{name}"
	sort.Slice(routes, func(i, j int) bool {
		if !routes[i].CreationTimestamp.Equal(&routes[j].CreationTimestamp) {
			return routes[i].CreationTimestamp.Before(&routes[j].CreationTimestamp)
		}
		if routes[i].Namespace != routes[j].Namespace {
			return routes[i].Namespace < routes[j].Namespace
		}
		return routes[i].Name < routes[j].Name
	})

	return routes
}

func (s *State) GetGRPCRoutes() []*GRPCRouteState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var routes []*GRPCRouteState
	for _, route := range s.grpcRoutes {
		routes = append(routes, route)
	}

	// Precedence order:
	// 1. Creation time (oldest first)
	// 2. Alphabetically by "{namespace}/{name}"
	sort.Slice(routes, func(i, j int) bool {
		if !routes[i].CreationTimestamp.Equal(&routes[j].CreationTimestamp) {
			return routes[i].CreationTimestamp.Before(&routes[j].CreationTimestamp)
		}
		if routes[i].Namespace != routes[j].Namespace {
			return routes[i].Namespace < routes[j].Namespace
		}
		return routes[i].Name < routes[j].Name
	})

	return routes
}

func (s *State) GetTCPRoutes() []*TCPRouteState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var routes []*TCPRouteState
	for _, route := range s.tcpRoutes {
		routes = append(routes, route)
	}

	// Precedence order:
	// 1. Creation time (oldest first)
	// 2. Alphabetically by "{namespace}/{name}"
	sort.Slice(routes, func(i, j int) bool {
		if !routes[i].CreationTimestamp.Equal(&routes[j].CreationTimestamp) {
			return routes[i].CreationTimestamp.Before(&routes[j].CreationTimestamp)
		}
		if routes[i].Namespace != routes[j].Namespace {
			return routes[i].Namespace < routes[j].Namespace
		}
		return routes[i].Name < routes[j].Name
	})

	return routes
}

func (s *State) GetUDPRoutes() []*UDPRouteState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var routes []*UDPRouteState
	for _, route := range s.udpRoutes {
		routes = append(routes, route)
	}

	// Precedence order:
	// 1. Creation time (oldest first)
	// 2. Alphabetically by "{namespace}/{name}"
	sort.Slice(routes, func(i, j int) bool {
		if !routes[i].CreationTimestamp.Equal(&routes[j].CreationTimestamp) {
			return routes[i].CreationTimestamp.Before(&routes[j].CreationTimestamp)
		}
		if routes[i].Namespace != routes[j].Namespace {
			return routes[i].Namespace < routes[j].Namespace
		}
		return routes[i].Name < routes[j].Name
	})

	return routes
}

func (s *State) GetBackendTLSPolicies() []*gatewayv1.BackendTLSPolicy {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var policies []*gatewayv1.BackendTLSPolicy
	for _, policy := range s.backendTLSPolicies {
		policies = append(policies, policy)
	}
	return policies
}

func (s *State) UpsertListenerSet(ls *gatewayv1.ListenerSet) {
	if ls == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := types.NamespacedName{Namespace: ls.Namespace, Name: ls.Name}
	old := s.listenerSets[key]
	if old != nil && old.ListenerSet != nil && reflect.DeepEqual(old.Spec, ls.Spec) && reflect.DeepEqual(old.Labels, ls.Labels) && old.Generation == ls.Generation {
		return
	}

	s.listenerSets[key] = &ListenerSetState{
		ListenerSet: ls.DeepCopy(),
	}
	s.revision++
	s.markDirtyLocked()
}

func (s *State) DeleteListenerSet(name types.NamespacedName) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.listenerSets[name]; ok {
		delete(s.listenerSets, name)
		s.revision++
		s.markDirtyLocked()
	}
}

func (s *State) GetListenerSet(name types.NamespacedName) *ListenerSetState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.listenerSets[name]
}

func (s *State) GetListenerSets() []*ListenerSetState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var sets []*ListenerSetState
	for _, ls := range s.listenerSets {
		sets = append(sets, ls)
	}

	// Precedence order:
	// 1. Creation time (oldest first)
	// 2. Alphabetically by "{namespace}/{name}"
	sort.Slice(sets, func(i, j int) bool {
		if !sets[i].CreationTimestamp.Equal(&sets[j].CreationTimestamp) {
			return sets[i].CreationTimestamp.Before(&sets[j].CreationTimestamp)
		}
		if sets[i].Namespace != sets[j].Namespace {
			return sets[i].Namespace < sets[j].Namespace
		}
		return sets[i].Name < sets[j].Name
	})

	return sets
}

func (s *State) GetServices() map[types.NamespacedName]*corev1.Service {
	s.mu.RLock()
	defer s.mu.RUnlock()

	services := make(map[types.NamespacedName]*corev1.Service)
	for k, v := range s.services {
		services[k] = v
	}
	return services
}
