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

package controller

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gke-labs/gateway-api-reference-implementation/pkg/state"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/version"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	toolscache "k8s.io/client-go/tools/cache"
	ctrl "sigs.k8s.io/controller-runtime"
	ctrlcache "sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"
	gatewayconsts "sigs.k8s.io/gateway-api/pkg/consts"

	"github.com/gke-labs/gateway-api-reference-implementation/pkg/testenv"
)

func makeTestCRD(name string, bundleVersion string) *metav1.PartialObjectMetadata {
	m := &metav1.PartialObjectMetadata{
		TypeMeta: metav1.TypeMeta{
			APIVersion: CustomResourceDefinitionGVK.GroupVersion().String(),
			Kind:       CustomResourceDefinitionGVK.Kind,
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:            name,
			ResourceVersion: "1",
		},
	}
	if bundleVersion != "" {
		m.Annotations = map[string]string{
			gatewayconsts.BundleVersionAnnotation: bundleVersion,
		}
	}
	return m
}

func requiredGatewayAPICRDs(bundleVersion string) []*metav1.PartialObjectMetadata {
	return []*metav1.PartialObjectMetadata{
		makeTestCRD(GatewayClassCRDName, ""),
		makeTestCRD(GatewayCRDName, bundleVersion),
		makeTestCRD(HTTPRouteCRDName, ""),
	}
}

func newTestSchemeWithApiextensions() *runtime.Scheme {
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = apiextensionsv1.AddToScheme(s)
	_ = gatewayv1.AddToScheme(s)
	_ = gatewayv1beta1.AddToScheme(s)
	return s
}

// TestSnapshotFromRESTMapper_CRDExistsWithDifferentVersion tests that when a CRD exists
// on the cluster but only serves a different version than GARI uses (e.g. TLSRoute at v1alpha2
// instead of v1), it is correctly identified as not served.
func TestSnapshotFromRESTMapper_CRDExistsWithDifferentVersion(t *testing.T) {
	scheme := newTestSchemeWithApiextensions()

	// Cluster serves required CRDs at v1, but TLSRoute only at v1alpha2
	mapper := newTestRESTMapper(
		gwV1.WithKind("GatewayClass"),
		gwV1.WithKind("Gateway"),
		gwV1.WithKind("HTTPRoute"),
		schema.GroupVersion{Group: gatewayv1.GroupName, Version: "v1alpha2"}.WithKind("TLSRoute"),
	)

	servedKinds, err := SnapshotFromRESTMapper(mapper, scheme)
	if err != nil {
		t.Fatalf("unexpected SnapshotFromRESTMapper error: %v", err)
	}

	snapshot := CRDSnapshot{ServedKinds: servedKinds}
	if snapshot.IsKindServed(schema.GroupKind{Group: gatewayv1.GroupName, Kind: "TLSRoute"}) {
		t.Errorf("expected TLSRoute NOT to be served because cluster only serves v1alpha2, but GARI requires v1")
	}

	disabled := snapshot.DisabledKinds()
	foundTLSRoute := false
	for _, k := range disabled {
		if k == "TLSRoute" {
			foundTLSRoute = true
			break
		}
	}
	if !foundTLSRoute {
		t.Errorf("expected TLSRoute to be in disabled kinds, got %v", disabled)
	}
}

// TestCRDSnapshot_Comparable tests that CRDSnapshot values can be compared directly using ==.
func TestCRDSnapshot_Comparable(t *testing.T) {
	s1 := CRDSnapshot{
		ServedKinds: ServedKinds{
			GatewayClass: true,
			Gateway:      true,
			HTTPRoute:    true,
		},
		BundleVersion: gatewayconsts.BundleVersion,
	}

	s2 := CRDSnapshot{
		ServedKinds: ServedKinds{
			GatewayClass: true,
			Gateway:      true,
			HTTPRoute:    true,
		},
		BundleVersion: gatewayconsts.BundleVersion,
	}

	s3 := CRDSnapshot{
		ServedKinds: ServedKinds{
			GatewayClass: true,
			Gateway:      true,
			HTTPRoute:    true,
			TLSRoute:     true,
		},
		BundleVersion: gatewayconsts.BundleVersion,
	}

	s4 := CRDSnapshot{
		ServedKinds: ServedKinds{
			GatewayClass: true,
			Gateway:      true,
			HTTPRoute:    true,
		},
		BundleVersion: gatewayconsts.BundleVersion + "-different",
	}

	if s1 != s2 {
		t.Errorf("expected s1 == s2")
	}
	if s1 == s3 {
		t.Errorf("expected s1 != s3 (different served kinds)")
	}
	if s1 == s4 {
		t.Errorf("expected s1 != s4 (different bundle version)")
	}
}

// TestCRDView_UpgradingBundleVersionUpdatesSupportedVersion tests that upgrading the
// bundle-version annotation updates the snapshot and notifies State without restart.
func TestCRDView_UpgradingBundleVersionUpdatesSupportedVersion(t *testing.T) {
	ctx := t.Context()
	scheme := newTestSchemeWithApiextensions()

	parsedV, err := version.ParseSemantic(gatewayconsts.BundleVersion)
	if err != nil {
		t.Fatalf("failed to parse bundle version %q: %v", gatewayconsts.BundleVersion, err)
	}
	initialBV := fmt.Sprintf("v%d.%d.%d", parsedV.Major(), parsedV.Minor(), parsedV.Patch()+1)
	upgradedBV := fmt.Sprintf("v%d.%d.%d", parsedV.Major(), parsedV.Minor(), parsedV.Patch()+2)

	initCRDs := requiredGatewayAPICRDs(initialBV)
	var initObjs []runtime.Object
	for _, c := range initCRDs {
		initObjs = append(initObjs, c)
	}

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "test-gc",
			Generation: 1,
		},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: "test-controller",
		},
	}
	initObjs = append(initObjs, gc)

	cl := fake.NewClientBuilder().
		WithScheme(scheme).
		WithRuntimeObjects(initObjs...).
		WithStatusSubresource(gc).
		Build()

	mapper := newTestRESTMapper(
		gwV1.WithKind("GatewayClass"),
		gwV1.WithKind("Gateway"),
		gwV1.WithKind("HTTPRoute"),
	)

	crdView, err := NewCRDView(ctx, mapper, scheme, cl)
	if err != nil {
		t.Fatalf("unexpected NewCRDView error: %v", err)
	}

	if crdView.Snapshot().BundleVersion != initialBV {
		t.Fatalf("expected initial bundle version %s, got %q", initialBV, crdView.Snapshot().BundleVersion)
	}

	st := state.NewState()
	st.SetControllerName("test-controller")
	initBVVal := crdView.Snapshot().BundleVersion
	st.SetGatewayCRDBundleVersion(&initBVVal)
	st.UpsertGatewayClass(gc)
	st.Recompute()

	// Hook crdView to state
	crdView.SetOnBundleVersionChanged(func(newVersion string) {
		st.SetGatewayCRDBundleVersion(&newVersion)
	})

	r := &GatewayClassReconciler{
		Client:         cl,
		Scheme:         scheme,
		State:          st,
		ControllerName: "test-controller",
		CRDView:        crdView,
	}

	// Reconcile initial GatewayClass
	_, err = r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "test-gc"}})
	if err != nil {
		t.Fatalf("reconcile error: %v", err)
	}

	var resGC gatewayv1.GatewayClass
	if err := cl.Get(ctx, types.NamespacedName{Name: "test-gc"}, &resGC); err != nil {
		t.Fatalf("failed to get GatewayClass: %v", err)
	}
	cond := findCondition(resGC.Status.Conditions, string(gatewayv1.GatewayClassConditionStatusSupportedVersion))
	if cond == nil {
		t.Fatalf("expected SupportedVersion condition, got nil")
	}
	expectedInitialMsg := fmt.Sprintf("%q is supported", initialBV)
	if !strings.Contains(cond.Message, expectedInitialMsg) {
		t.Errorf("expected initial message to contain %s, got: %s", expectedInitialMsg, cond.Message)
	}

	// Upgrade bundle version annotation
	oldGatewayCRD := makeTestCRD(GatewayCRDName, initialBV)
	newGatewayCRD := makeTestCRD(GatewayCRDName, upgradedBV)
	newGatewayCRD.ResourceVersion = "2"

	crdView.HandleUpdate(oldGatewayCRD, newGatewayCRD)

	if crdView.Snapshot().BundleVersion != upgradedBV {
		t.Errorf("expected snapshot bundle version to be %s, got %q", upgradedBV, crdView.Snapshot().BundleVersion)
	}

	// State was updated via callback; recompute outputs
	st.Recompute()

	// Reconcile GatewayClass again
	_, err = r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: "test-gc"}})
	if err != nil {
		t.Fatalf("reconcile error: %v", err)
	}

	if err := cl.Get(ctx, types.NamespacedName{Name: "test-gc"}, &resGC); err != nil {
		t.Fatalf("failed to get GatewayClass: %v", err)
	}
	cond = findCondition(resGC.Status.Conditions, string(gatewayv1.GatewayClassConditionStatusSupportedVersion))
	if cond == nil {
		t.Fatalf("expected SupportedVersion condition, got nil")
	}
	expectedUpgradedMsg := fmt.Sprintf("%q is supported", upgradedBV)
	if !strings.Contains(cond.Message, expectedUpgradedMsg) {
		t.Errorf("expected updated message to contain %s, got: %s", expectedUpgradedMsg, cond.Message)
	}
}

// TestCRDView_InitialSyncReplayDoesNotLogOrIncrementCounter tests that replaying an
// initial list of already-served CRDs during startup is silent and does not increment crdChanges.
func TestCRDView_InitialSyncReplayDoesNotLogOrIncrementCounter(t *testing.T) {
	snapshot := CRDSnapshot{
		ServedKinds: ServedKinds{
			GatewayClass: true,
			Gateway:      true,
			HTTPRoute:    true,
		},
		BundleVersion: gatewayconsts.BundleVersion,
	}
	crdView := NewCRDViewFromSnapshot(snapshot)

	if crdView.CRDChangeCount() != 0 {
		t.Fatalf("expected initial change count 0, got %d", crdView.CRDChangeCount())
	}

	// Replay initial-sync Add events for all already-served CRDs
	crdView.HandleAdd(makeTestCRD(GatewayClassCRDName, ""), true)
	crdView.HandleAdd(makeTestCRD(GatewayCRDName, gatewayconsts.BundleVersion), true)
	crdView.HandleAdd(makeTestCRD(HTTPRouteCRDName, ""), true)

	if crdView.CRDChangeCount() != 0 {
		t.Errorf("expected change count still 0 after initial sync of served CRDs, got %d", crdView.CRDChangeCount())
	}

	// Unrelated update to already-served CRD (e.g. metadata/status bump with same bundle version)
	updatedHTTPRoute := makeTestCRD(HTTPRouteCRDName, "")
	updatedHTTPRoute.ResourceVersion = "2"
	crdView.HandleUpdate(makeTestCRD(HTTPRouteCRDName, ""), updatedHTTPRoute)

	if crdView.CRDChangeCount() != 0 {
		t.Errorf("expected change count still 0 after non-meaningful update, got %d", crdView.CRDChangeCount())
	}
}

// TestCRDView_InitialListAddForUnservedKindDoesNotLogOrCount tests that when a CRD exists
// on the cluster but its version isn't served by GARI (e.g. older bundle with TLSRoute at v1alpha2),
// the informer's initial list delivers an Add event (isInInitialList=true) which must NOT log
// a restart or increment the counter, but must still record the resourceVersion.
func TestCRDView_InitialListAddForUnservedKindDoesNotLogOrCount(t *testing.T) {
	snapshot := CRDSnapshot{
		ServedKinds: ServedKinds{
			GatewayClass: true,
			Gateway:      true,
			HTTPRoute:    true,
			TLSRoute:     false, // Unserved kind (e.g. older cluster bundle only serves v1alpha2)
		},
		BundleVersion: gatewayconsts.BundleVersion,
	}
	crdView := NewCRDViewFromSnapshot(snapshot)

	if crdView.CRDChangeCount() != 0 {
		t.Fatalf("expected initial change count 0, got %d", crdView.CRDChangeCount())
	}

	// CRD exists on cluster, but comes from initial list (isInInitialList = true)
	tlsCRD := makeTestCRD(TLSRouteCRDName, gatewayconsts.BundleVersion)
	tlsCRD.ResourceVersion = "42"
	crdView.HandleAdd(tlsCRD, true)

	// Should not be counted or log restart
	if crdView.CRDChangeCount() != 0 {
		t.Errorf("expected change count 0 for initial-list add of unserved kind, got %d", crdView.CRDChangeCount())
	}

	// Should still record the resourceVersion in private tracking
	crdView.mu.RLock()
	record, exists := crdView.crds[TLSRouteCRDName]
	crdView.mu.RUnlock()
	if !exists {
		t.Fatalf("expected TLSRoute to be recorded in crds map")
	}
	if record.ResourceVersion != "42" {
		t.Errorf("expected recorded ResourceVersion 42, got %q", record.ResourceVersion)
	}

	// Now deliver a runtime add (isInInitialList = false) for a different unserved kind -> should count!
	grpcCRD := makeTestCRD(GRPCRouteCRDName, gatewayconsts.BundleVersion)
	crdView.HandleAdd(grpcCRD, false)
	if crdView.CRDChangeCount() != 1 {
		t.Errorf("expected change count 1 after runtime add of unserved kind, got %d", crdView.CRDChangeCount())
	}
}

// TestNewCRDView_RequiresMapperAndScheme tests that NewCRDView returns an error when
// mapper or scheme is nil.
func TestNewCRDView_RequiresMapperAndScheme(t *testing.T) {
	ctx := t.Context()
	scheme := newTestSchemeWithApiextensions()
	mapper := newTestRESTMapper(gwV1.WithKind("GatewayClass"))

	if _, err := NewCRDView(ctx, nil, scheme, nil); err == nil {
		t.Errorf("expected error when mapper is nil, got nil")
	}
	if _, err := NewCRDView(ctx, mapper, nil, nil); err == nil {
		t.Errorf("expected error when scheme is nil, got nil")
	}
}

type errorReader struct {
	client.Reader
	err error
}

func (r *errorReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return r.err
}

// TestNewCRDView_ReaderGetError verifies that unexpected reader errors fail NewCRDView,
// while NotFound errors are safely tolerated with an empty bundle version.
func TestNewCRDView_ReaderGetError(t *testing.T) {
	ctx := t.Context()
	scheme := newTestSchemeWithApiextensions()
	mapper := newTestRESTMapper(allGatewayAPIGVKs()...)

	// Unexpected error (e.g. apiserver failure) must fail NewCRDView
	errReader := &errorReader{err: fmt.Errorf("connection refused")}
	if _, err := NewCRDView(ctx, mapper, scheme, errReader); err == nil {
		t.Errorf("expected error when reader.Get fails unexpectedly, got nil")
	} else if !strings.Contains(err.Error(), "failed to get Gateway CRD metadata") {
		t.Errorf("expected error message to mention Gateway CRD metadata, got: %v", err)
	}

	// NotFound error must succeed with an empty bundle version
	notFoundReader := &errorReader{
		err: apierrors.NewNotFound(schema.GroupResource{Resource: "customresourcedefinitions"}, GatewayCRDName),
	}
	v, err := NewCRDView(ctx, mapper, scheme, notFoundReader)
	if err != nil {
		t.Fatalf("unexpected error on NotFound reader: %v", err)
	}
	if v.Snapshot().BundleVersion != "" {
		t.Errorf("expected empty bundle version on NotFound, got %q", v.Snapshot().BundleVersion)
	}
}

// TestCRDView_RuntimeCRDChangesIncrementCounter tests that runtime CRD additions, updates,
// and deletions increment the change counter only for meaningful changes.
func TestCRDView_RuntimeCRDChangesIncrementCounter(t *testing.T) {
	snapshot := CRDSnapshot{
		ServedKinds: ServedKinds{
			GatewayClass: true,
			Gateway:      true,
			HTTPRoute:    true,
		},
		BundleVersion: gatewayconsts.BundleVersion,
	}
	crdView := NewCRDViewFromSnapshot(snapshot)

	if crdView.CRDChangeCount() != 0 {
		t.Fatalf("expected initial change count 0, got %d", crdView.CRDChangeCount())
	}

	// Add an unserved optional CRD at runtime -> meaningful change!
	tlsCRD := makeTestCRD(TLSRouteCRDName, gatewayconsts.BundleVersion)
	tlsCRD.ResourceVersion = "1"
	crdView.HandleAdd(tlsCRD, false)

	if crdView.CRDChangeCount() != 1 {
		t.Errorf("expected change count 1 after add of unserved kind, got %d", crdView.CRDChangeCount())
	}

	// Resync with same ResourceVersion should be ignored
	crdView.HandleAdd(tlsCRD, false)
	if crdView.CRDChangeCount() != 1 {
		t.Errorf("expected change count still 1 after resync, got %d", crdView.CRDChangeCount())
	}

	// Update unserved CRD without bundle version change -> not a change to served kinds
	tlsCRDUpdated := makeTestCRD(TLSRouteCRDName, gatewayconsts.BundleVersion)
	tlsCRDUpdated.ResourceVersion = "2"
	crdView.HandleUpdate(tlsCRD, tlsCRDUpdated)

	if crdView.CRDChangeCount() != 1 {
		t.Errorf("expected change count still 1 after update to non-bundle CRD, got %d", crdView.CRDChangeCount())
	}

	// Delete a served CRD -> meaningful change!
	httpRouteCRD := makeTestCRD(HTTPRouteCRDName, "")
	crdView.HandleDelete(httpRouteCRD)
	if crdView.CRDChangeCount() != 2 {
		t.Errorf("expected change count 2 after deleting served kind, got %d", crdView.CRDChangeCount())
	}

	// Bundle version change on Gateway CRD -> meaningful change!
	gatewayUpdated := makeTestCRD(GatewayCRDName, gatewayconsts.BundleVersion+"-different")
	gatewayUpdated.ResourceVersion = "2"
	crdView.HandleUpdate(makeTestCRD(GatewayCRDName, gatewayconsts.BundleVersion), gatewayUpdated)
	if crdView.CRDChangeCount() != 3 {
		t.Errorf("expected change count 3 after bundle version change, got %d", crdView.CRDChangeCount())
	}

	// Unrelated CRD should be ignored
	unrelatedCRD := makeTestCRD("certificates.cert-manager.io", "v1.0.0")
	crdView.HandleAdd(unrelatedCRD, false)
	if crdView.CRDChangeCount() != 3 {
		t.Errorf("expected change count still 3 after unrelated CRD, got %d", crdView.CRDChangeCount())
	}
}

// TestCRDMetadataTransform_DropsManagedFieldsAndAnnotations tests that CRDMetadataTransform
// clears managedFields and drops all annotations except the Gateway API bundle-version annotation.
func TestCRDMetadataTransform_DropsManagedFieldsAndAnnotations(t *testing.T) {
	crd := &metav1.PartialObjectMetadata{
		TypeMeta: metav1.TypeMeta{
			APIVersion: CustomResourceDefinitionGVK.GroupVersion().String(),
			Kind:       CustomResourceDefinitionGVK.Kind,
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:            GatewayCRDName,
			ResourceVersion: "100",
			ManagedFields: []metav1.ManagedFieldsEntry{
				{
					Manager:    "kubectl",
					Operation:  metav1.ManagedFieldsOperationApply,
					APIVersion: "apiextensions.k8s.io/v1",
				},
			},
			Annotations: map[string]string{
				"kubectl.kubernetes.io/last-applied-configuration": `{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition"}`,
				"kubectl.kubernetes.io/client-side-filter":         "true",
				gatewayconsts.BundleVersionAnnotation:              gatewayconsts.BundleVersion,
				"custom.company.org/team":                          "networking",
			},
		},
	}

	transformed, err := CRDMetadataTransform(crd)
	if err != nil {
		t.Fatalf("unexpected CRDMetadataTransform error: %v", err)
	}

	metaObj := transformed.(*metav1.PartialObjectMetadata)
	if metaObj.ManagedFields != nil {
		t.Errorf("expected ManagedFields to be nil, got: %v", metaObj.ManagedFields)
	}
	if _, hasLastApplied := metaObj.Annotations["kubectl.kubernetes.io/last-applied-configuration"]; hasLastApplied {
		t.Errorf("expected kubectl.kubernetes.io/last-applied-configuration to be dropped")
	}
	if _, hasCustom := metaObj.Annotations["custom.company.org/team"]; hasCustom {
		t.Errorf("expected custom annotation to be dropped")
	}
	if bv, ok := metaObj.Annotations[gatewayconsts.BundleVersionAnnotation]; !ok || bv != gatewayconsts.BundleVersion {
		t.Errorf("expected bundle version annotation %s, got %q", gatewayconsts.BundleVersion, bv)
	}
}

// TestCRDInformer_CacheTransformInspectStore tests that an informer configured with
// CRDMetadataTransform stores only stripped metadata in its cache store.
func TestCRDInformer_CacheTransformInspectStore(t *testing.T) {
	crd := &metav1.PartialObjectMetadata{
		TypeMeta: metav1.TypeMeta{
			APIVersion: CustomResourceDefinitionGVK.GroupVersion().String(),
			Kind:       CustomResourceDefinitionGVK.Kind,
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:            GatewayCRDName,
			ResourceVersion: "1",
			ManagedFields: []metav1.ManagedFieldsEntry{
				{
					Manager:   "kubectl",
					Operation: metav1.ManagedFieldsOperationApply,
				},
			},
			Annotations: map[string]string{
				"kubectl.kubernetes.io/last-applied-configuration": `{"apiVersion":"apiextensions.k8s.io/v1"}`,
				gatewayconsts.BundleVersionAnnotation:              gatewayconsts.BundleVersion,
			},
		},
	}

	indexer := toolscache.NewIndexer(toolscache.MetaNamespaceKeyFunc, toolscache.Indexers{})
	fifo := toolscache.NewDeltaFIFOWithOptions(toolscache.DeltaFIFOOptions{
		KnownObjects: indexer,
		Transformer:  toolscache.TransformFunc(CRDMetadataTransform),
	})

	if err := fifo.Add(crd); err != nil {
		t.Fatalf("failed to add to fifo: %v", err)
	}

	_, err := fifo.Pop(func(obj any, isInInitialList bool) error {
		deltas := obj.(toolscache.Deltas)
		for _, d := range deltas {
			if err := indexer.Add(d.Object); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("failed to pop from fifo: %v", err)
	}

	items := indexer.List()
	if len(items) != 1 {
		t.Fatalf("expected 1 item in store, got %d", len(items))
	}

	storedObj, ok := items[0].(*metav1.PartialObjectMetadata)
	if !ok {
		t.Fatalf("expected *metav1.PartialObjectMetadata in store, got %T", items[0])
	}

	if storedObj.ManagedFields != nil {
		t.Errorf("expected informer cache to store nil ManagedFields, got: %v", storedObj.ManagedFields)
	}
	if _, exists := storedObj.Annotations["kubectl.kubernetes.io/last-applied-configuration"]; exists {
		t.Errorf("expected informer cache to not contain last-applied-configuration")
	}
	if bv := storedObj.Annotations[gatewayconsts.BundleVersionAnnotation]; bv != gatewayconsts.BundleVersion {
		t.Errorf("expected informer cache to retain bundle version %s, got %q", gatewayconsts.BundleVersion, bv)
	}
}

// Acceptance criteria: The cache holds no CRD specs (metadata only), if the watch approach is chosen.
func TestCRDView_RegistersMetadataOnlyInformer(t *testing.T) {
	env := testenv.Start(t)

	var cacheCalled bool
	fakeCache := &informerCaptureCache{
		scheme: env.Scheme,
		onGetInformer: func(obj any) {
			cacheCalled = true
		},
	}

	mgr := &mockManager{
		scheme: env.Scheme,
		config: env.Config,
		cache:  fakeCache,
	}

	crdView := NewCRDViewFromSnapshot(CRDSnapshot{})
	if err := crdView.RegisterWithManager(mgr); err != nil {
		t.Fatalf("unexpected RegisterWithManager error: %v", err)
	}

	// Controller-runtime manager cache must NOT be used for CRDs (cluster-wide list is forbidden).
	if cacheCalled {
		t.Errorf("expected controller-runtime cache not to be called for CRD informers")
	}

	// CRDView must be registered as a Runnable with the manager.
	if len(mgr.runnables) != 1 {
		t.Fatalf("expected 1 runnable registered with manager, got %d", len(mgr.runnables))
	}
	if mgr.runnables[0] != crdView {
		t.Errorf("expected CRDView to be registered as runnable with manager")
	}
	if crdView.NeedLeaderElection() {
		t.Errorf("expected NeedLeaderElection to be false so informers run immediately")
	}
}

type nilConfigManager struct {
	ctrl.Manager
}

func (m *nilConfigManager) GetConfig() *rest.Config {
	return nil
}

func TestCRDView_RegisterWithManager_NilConfigReturnsError(t *testing.T) {
	crdView := NewCRDViewFromSnapshot(CRDSnapshot{})
	if err := crdView.RegisterWithManager(nil); err == nil {
		t.Errorf("expected error when mgr is nil, got nil")
	}

	if err := crdView.RegisterWithManager(&nilConfigManager{}); err == nil {
		t.Errorf("expected error when mgr.GetConfig() is nil, got nil")
	}
}

type informerCaptureCache struct {
	fakeCache
	scheme        *runtime.Scheme
	onGetInformer func(obj any)
}

func (c *informerCaptureCache) GetInformer(ctx context.Context, obj client.Object, opts ...ctrlcache.InformerGetOption) (ctrlcache.Informer, error) {
	if c.onGetInformer != nil {
		c.onGetInformer(obj)
	}
	return &fakeInformer{}, nil
}

func TestCRDMetadataTransform_RetainsExtProcAnnotationAndStripsMetadata(t *testing.T) {
	crd := &metav1.PartialObjectMetadata{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "vanityredirects.redirect.k8s.io",
			ResourceVersion: "12",
			Labels:          map[string]string{"app": "redirect"},
			Finalizers:      []string{"customresourcecleanup.apiextensions.k8s.io"},
			OwnerReferences: []metav1.OwnerReference{{Name: "owner"}},
			ManagedFields:   []metav1.ManagedFieldsEntry{{Manager: "kubectl"}},
			Annotations: map[string]string{
				state.ExtProcServiceAnnotation:                     "redirect-system/k8s-redirect-extproc:9001",
				"kubectl.kubernetes.io/last-applied-configuration": `{"huge":"blob"}`,
			},
		},
	}

	transformed, err := CRDMetadataTransform(crd)
	if err != nil {
		t.Fatalf("unexpected CRDMetadataTransform error: %v", err)
	}
	metaObj := transformed.(*metav1.PartialObjectMetadata)
	if metaObj.ManagedFields != nil || metaObj.Labels != nil || metaObj.OwnerReferences != nil || metaObj.Finalizers != nil {
		t.Errorf("expected ManagedFields/Labels/OwnerReferences/Finalizers to be stripped, got %+v", metaObj.ObjectMeta)
	}
	if len(metaObj.Annotations) != 1 || metaObj.Annotations[state.ExtProcServiceAnnotation] != "redirect-system/k8s-redirect-extproc:9001" {
		t.Errorf("expected only ext-proc-service annotation to remain, got %v", metaObj.Annotations)
	}

	// Explicit empty ext-proc-service annotation must still be retained so empty values report InvalidExtensionRef.
	emptyCRD := &metav1.PartialObjectMetadata{
		ObjectMeta: metav1.ObjectMeta{
			Name: "empty.redirect.k8s.io",
			Annotations: map[string]string{
				state.ExtProcServiceAnnotation: "",
				"other":                        "drop-me",
			},
		},
	}
	emptyTransformed, err := CRDMetadataTransform(emptyCRD)
	if err != nil {
		t.Fatalf("unexpected CRDMetadataTransform error for empty annotation: %v", err)
	}
	emptyMeta := emptyTransformed.(*metav1.PartialObjectMetadata)
	if val, ok := emptyMeta.Annotations[state.ExtProcServiceAnnotation]; !ok || val != "" || len(emptyMeta.Annotations) != 1 {
		t.Errorf("expected explicit empty ext-proc-service annotation to be retained, got %v", emptyMeta.Annotations)
	}
}

func TestCRDView_ExtProcAnnotationLifecycleAndStateRecompute(t *testing.T) {
	vanityV1Alpha1 := schema.GroupVersion{Group: "redirect.k8s.io", Version: "v1alpha1"}.WithKind("VanityRedirect")
	vanityV1 := schema.GroupVersion{Group: "redirect.k8s.io", Version: "v1"}.WithKind("VanityRedirect")
	vanityGK := vanityV1.GroupKind()

	// Multi-version CRD in RESTMapper verifies KindsFor handles multiple versions without ambiguity.
	mapper := newTestRESTMapper(vanityV1Alpha1, vanityV1)
	crdView := NewCRDViewFromSnapshot(CRDSnapshot{})
	crdView.SetRESTMapper(mapper)

	st := state.NewState()
	st.SetControllerName(DefaultControllerName)
	st.UpsertGatewayClass(&gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "test-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: DefaultControllerName},
	})
	st.UpsertGateway(&gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "test-class",
			Listeners:        []gatewayv1.Listener{{Name: "http", Protocol: gatewayv1.HTTPProtocolType, Port: 80}},
		},
	})
	st.UpsertService(&corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "redirect-system", Name: "extproc"},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 9001}, {Port: 9002}}},
	})
	routeKey := types.NamespacedName{Namespace: "default", Name: "ext-route"}
	st.UpsertHTTPRoute(&gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: routeKey.Namespace, Name: routeKey.Name},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{
				ParentRefs: []gatewayv1.ParentReference{{Name: "gw"}},
			},
			Rules: []gatewayv1.HTTPRouteRule{
				{
					Filters: []gatewayv1.HTTPRouteFilter{
						{
							Type: gatewayv1.HTTPRouteFilterExtensionRef,
							ExtensionRef: &gatewayv1.LocalObjectReference{
								Group: "redirect.k8s.io",
								Kind:  "VanityRedirect",
								Name:  "demo",
							},
						},
					},
				},
			},
		},
	})

	var callbackCount int
	crdView.SetOnExtProcServiceChanged(func(gk schema.GroupKind, service string, present bool) {
		callbackCount++
		if present {
			st.SetExtProcService(gk, service)
		} else {
			st.DeleteExtProcService(gk)
		}
	})

	assertResolvedRefs := func(wantStatus metav1.ConditionStatus, wantReason string) {
		t.Helper()
		st.Recompute()
		status, ok := st.GetDesiredHTTPRouteStatus(routeKey)
		if !ok || len(status.Parents) != 1 {
			t.Fatalf("expected desired HTTPRoute status with 1 parent, got ok=%v status=%+v", ok, status)
		}
		for _, c := range status.Parents[0].Conditions {
			if c.Type == string(gatewayv1.RouteConditionResolvedRefs) {
				if c.Status != wantStatus || c.Reason != wantReason {
					t.Fatalf("ResolvedRefs = (%s, %s, %q), want (%s, %s)", c.Status, c.Reason, c.Message, wantStatus, wantReason)
				}
				return
			}
		}
		t.Fatalf("ResolvedRefs condition missing in %+v", status.Parents[0].Conditions)
	}

	// Initially missing CRD -> InvalidKind.
	assertResolvedRefs(metav1.ConditionFalse, string(gatewayv1.RouteReasonInvalidKind))

	// 1. Add annotated extension CRD.
	crdV1 := &metav1.PartialObjectMetadata{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "vanityredirects.redirect.k8s.io",
			ResourceVersion: "1",
			Annotations: map[string]string{
				state.ExtProcServiceAnnotation: "redirect-system/extproc:9001",
			},
		},
	}
	crdView.HandleAdd(crdV1, false)
	if crdView.CRDChangeCount() != 0 {
		t.Errorf("expected non-Gateway-API extension CRD add not to increment CRDChangeCount, got %d", crdView.CRDChangeCount())
	}
	if callbackCount != 1 {
		t.Fatalf("expected 1 callback after add, got %d", callbackCount)
	}
	if got := crdView.ExtProcServices()[vanityGK]; got != "redirect-system/extproc:9001" {
		t.Errorf("ExtProcServices()[%v] = %q, want redirect-system/extproc:9001", vanityGK, got)
	}
	assertResolvedRefs(metav1.ConditionTrue, string(gatewayv1.RouteReasonResolvedRefs))

	// 2. No-op update with identical annotation must not fire callback.
	crdV2Same := crdV1.DeepCopy()
	crdV2Same.ResourceVersion = "2"
	crdView.HandleUpdate(crdV1, crdV2Same)
	if callbackCount != 1 {
		t.Errorf("expected no callback on unchanged annotation update, got %d", callbackCount)
	}

	// 3. Update annotation to a malformed value -> triggers State recompute to InvalidExtensionRef.
	crdV3Bad := crdV1.DeepCopy()
	crdV3Bad.ResourceVersion = "3"
	crdV3Bad.Annotations[state.ExtProcServiceAnnotation] = "not-valid"
	crdView.HandleUpdate(crdV2Same, crdV3Bad)
	if callbackCount != 2 {
		t.Fatalf("expected 2 callbacks after annotation update, got %d", callbackCount)
	}
	assertResolvedRefs(metav1.ConditionFalse, state.RouteReasonInvalidExtensionRef)

	// 4. Update annotation to another valid port -> ResolvedRefs=True.
	crdV4Good := crdV1.DeepCopy()
	crdV4Good.ResourceVersion = "4"
	crdV4Good.Annotations[state.ExtProcServiceAnnotation] = "redirect-system/extproc:9002"
	crdView.HandleUpdate(crdV3Bad, crdV4Good)
	assertResolvedRefs(metav1.ConditionTrue, string(gatewayv1.RouteReasonResolvedRefs))

	// 5. Remove annotation via update -> InvalidKind.
	crdV5Removed := &metav1.PartialObjectMetadata{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "vanityredirects.redirect.k8s.io",
			ResourceVersion: "5",
		},
	}
	crdView.HandleUpdate(crdV4Good, crdV5Removed)
	if len(crdView.ExtProcServices()) != 0 {
		t.Errorf("expected ExtProcServices to be empty after annotation removal, got %v", crdView.ExtProcServices())
	}
	assertResolvedRefs(metav1.ConditionFalse, string(gatewayv1.RouteReasonInvalidKind))

	// 6. Re-add annotation, then delete via DeletedFinalStateUnknown tombstone -> InvalidKind.
	crdView.HandleUpdate(crdV5Removed, crdV4Good)
	assertResolvedRefs(metav1.ConditionTrue, string(gatewayv1.RouteReasonResolvedRefs))
	crdView.HandleDelete(toolscache.DeletedFinalStateUnknown{Key: crdV4Good.Name, Obj: crdV4Good})
	if len(crdView.ExtProcServices()) != 0 {
		t.Errorf("expected ExtProcServices to be empty after tombstone delete, got %v", crdView.ExtProcServices())
	}
	assertResolvedRefs(metav1.ConditionFalse, string(gatewayv1.RouteReasonInvalidKind))
}

func TestCRDView_ExtProcDelayedDiscoveryRetryOnUpdate(t *testing.T) {
	// Initially RESTMapper does not know about the newly created CRD.
	crdView := NewCRDViewFromSnapshot(CRDSnapshot{})
	crdView.SetRESTMapper(newTestRESTMapper())

	var gotGK schema.GroupKind
	var gotSvc string
	crdView.SetOnExtProcServiceChanged(func(gk schema.GroupKind, service string, present bool) {
		if present {
			gotGK = gk
			gotSvc = service
		}
	})

	crd := &metav1.PartialObjectMetadata{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "vanityredirects.redirect.k8s.io",
			ResourceVersion: "1",
			Annotations: map[string]string{
				state.ExtProcServiceAnnotation: "redirect-system/extproc:9001",
			},
		},
	}

	// Add arrives before discovery has the CRD -> not resolved yet.
	crdView.HandleAdd(crd, false)
	if len(crdView.ExtProcServices()) != 0 {
		t.Fatalf("expected 0 resolved ext-proc services before discovery catches up, got %v", crdView.ExtProcServices())
	}

	// Discovery catches up (CRD becomes Established) and status update arrives.
	vanityGVK := schema.GroupVersion{Group: "redirect.k8s.io", Version: "v1"}.WithKind("VanityRedirect")
	crdView.SetRESTMapper(newTestRESTMapper(vanityGVK))
	crdUpdated := crd.DeepCopy()
	crdUpdated.ResourceVersion = "2"
	crdView.HandleUpdate(crd, crdUpdated)

	if gotGK != vanityGVK.GroupKind() || gotSvc != "redirect-system/extproc:9001" {
		t.Errorf("expected delayed retry to resolve (%v, redirect-system/extproc:9001), got (%v, %q)",
			vanityGVK.GroupKind(), gotGK, gotSvc)
	}
}

type switchableRESTMapper struct {
	meta.RESTMapper
	mu         sync.Mutex
	delegate   meta.RESTMapper
	onKindsFor func(resource schema.GroupVersionResource)
}

func (m *switchableRESTMapper) KindsFor(resource schema.GroupVersionResource) ([]schema.GroupVersionKind, error) {
	m.mu.Lock()
	hook := m.onKindsFor
	m.mu.Unlock()
	if hook != nil {
		hook(resource)
	}
	m.mu.Lock()
	delegate := m.delegate
	m.mu.Unlock()
	return delegate.KindsFor(resource)
}

func (m *switchableRESTMapper) setDelegate(delegate meta.RESTMapper) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.delegate = delegate
}

type extProcCallbackEvent struct {
	groupKind schema.GroupKind
	service   string
	present   bool
}

func startCRDViewForTest(t *testing.T, crdView *CRDView) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- crdView.Start(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("CRDView.Start returned unexpected error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("timed out waiting for CRDView.Start to shut down")
		}
	})
	return cancel
}

func TestCRDViewExtProcRetryOnDelayedDiscovery(t *testing.T) {
	vanityGVK := schema.GroupVersion{Group: "redirect.k8s.io", Version: "v1"}.WithKind("VanityRedirect")
	vanityGK := vanityGVK.GroupKind()

	t.Run("resolves_without_further_crd_watch_events", func(t *testing.T) {
		var attempts atomic.Int32
		mapper := &switchableRESTMapper{
			delegate: newTestRESTMapper(),
		}
		mapper.onKindsFor = func(resource schema.GroupVersionResource) {
			if resource.Resource != "vanityredirects" {
				return
			}
			// Fail initial HandleAdd (1) and first retry (2), then succeed on second retry (3).
			if attempts.Add(1) == 3 {
				mapper.setDelegate(newTestRESTMapper(vanityGVK))
			}
		}

		crdView := NewCRDViewFromSnapshot(CRDSnapshot{})
		crdView.SetRESTMapper(mapper)

		events := make(chan extProcCallbackEvent, 4)
		crdView.SetOnExtProcServiceChanged(func(groupKind schema.GroupKind, service string, present bool) {
			events <- extProcCallbackEvent{
				groupKind: groupKind,
				service:   service,
				present:   present,
			}
		})

		startCRDViewForTest(t, crdView)

		crd := &metav1.PartialObjectMetadata{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "vanityredirects.redirect.k8s.io",
				ResourceVersion: "1",
				Annotations: map[string]string{
					state.ExtProcServiceAnnotation: "redirect-system/extproc:9001",
				},
			},
		}
		crdView.HandleAdd(crd, false)
		if len(crdView.ExtProcServices()) != 0 {
			t.Fatalf("expected 0 resolved ext-proc services before discovery catches up, got %v", crdView.ExtProcServices())
		}

		select {
		case event := <-events:
			if event.groupKind != vanityGK || event.service != "redirect-system/extproc:9001" || !event.present {
				t.Fatalf("unexpected callback event: got %+v, want (%v, redirect-system/extproc:9001, true)", event, vanityGK)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for delayed ext-proc resolution callback (attempts=%d)", attempts.Load())
		}

		if got := crdView.ExtProcServices()[vanityGK]; got != "redirect-system/extproc:9001" {
			t.Errorf("ExtProcServices()[%v] = %q, want redirect-system/extproc:9001", vanityGK, got)
		}
	})

	t.Run("applies_latest_service_value_updated_while_pending", func(t *testing.T) {
		mapper := &switchableRESTMapper{
			delegate: newTestRESTMapper(),
		}
		crdView := NewCRDViewFromSnapshot(CRDSnapshot{})
		crdView.SetRESTMapper(mapper)

		events := make(chan extProcCallbackEvent, 4)
		crdView.SetOnExtProcServiceChanged(func(groupKind schema.GroupKind, service string, present bool) {
			events <- extProcCallbackEvent{
				groupKind: groupKind,
				service:   service,
				present:   present,
			}
		})

		startCRDViewForTest(t, crdView)

		crdV1 := &metav1.PartialObjectMetadata{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "vanityredirects.redirect.k8s.io",
				ResourceVersion: "1",
				Annotations: map[string]string{
					state.ExtProcServiceAnnotation: "redirect-system/extproc:9001",
				},
			},
		}
		crdView.HandleAdd(crdV1, false)

		crdV2 := crdV1.DeepCopy()
		crdV2.ResourceVersion = "2"
		crdV2.Annotations[state.ExtProcServiceAnnotation] = "redirect-system/extproc:9002"
		crdView.HandleUpdate(crdV1, crdV2)

		mapper.setDelegate(newTestRESTMapper(vanityGVK))

		select {
		case event := <-events:
			if event.groupKind != vanityGK || event.service != "redirect-system/extproc:9002" || !event.present {
				t.Fatalf("unexpected callback event: got %+v, want (%v, redirect-system/extproc:9002, true)", event, vanityGK)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for updated ext-proc service callback")
		}

		if got := crdView.ExtProcServices()[vanityGK]; got != "redirect-system/extproc:9002" {
			t.Errorf("ExtProcServices()[%v] = %q, want redirect-system/extproc:9002", vanityGK, got)
		}
	})
}

func TestCRDViewExtProcRetryCancelledOnDelete(t *testing.T) {
	vanityGVK := schema.GroupVersion{Group: "redirect.k8s.io", Version: "v1"}.WithKind("VanityRedirect")
	goGetGVK := schema.GroupVersion{Group: "redirect.k8s.io", Version: "v1"}.WithKind("GoGetResponder")

	tests := []struct {
		name   string
		cancel func(crdView *CRDView, crd *metav1.PartialObjectMetadata)
	}{
		{
			name: "crd_deleted_before_discovery_ready",
			cancel: func(crdView *CRDView, crd *metav1.PartialObjectMetadata) {
				crdView.HandleDelete(crd)
			},
		},
		{
			name: "annotation_removed_before_discovery_ready",
			cancel: func(crdView *CRDView, crd *metav1.PartialObjectMetadata) {
				withoutAnnotation := &metav1.PartialObjectMetadata{
					ObjectMeta: metav1.ObjectMeta{
						Name:            crd.Name,
						ResourceVersion: "2",
					},
				}
				crdView.HandleUpdate(crd, withoutAnnotation)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var vanityAttempts atomic.Int32
			retried := make(chan struct{}, 1)
			mapper := &switchableRESTMapper{
				delegate: newTestRESTMapper(),
				onKindsFor: func(resource schema.GroupVersionResource) {
					if resource.Resource == "vanityredirects" && vanityAttempts.Add(1) == 2 {
						select {
						case retried <- struct{}{}:
						default:
						}
					}
				},
			}

			crdView := NewCRDViewFromSnapshot(CRDSnapshot{})
			crdView.SetRESTMapper(mapper)

			events := make(chan extProcCallbackEvent, 4)
			crdView.SetOnExtProcServiceChanged(func(groupKind schema.GroupKind, service string, present bool) {
				events <- extProcCallbackEvent{
					groupKind: groupKind,
					service:   service,
					present:   present,
				}
			})

			startCRDViewForTest(t, crdView)

			cancelledCRD := &metav1.PartialObjectMetadata{
				ObjectMeta: metav1.ObjectMeta{
					Name:            "vanityredirects.redirect.k8s.io",
					ResourceVersion: "1",
					Annotations: map[string]string{
						state.ExtProcServiceAnnotation: "redirect-system/extproc:9001",
					},
				},
			}
			crdView.HandleAdd(cancelledCRD, false)

			// Wait until the retry loop actively retries the unresolved CRD.
			select {
			case <-retried:
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for retry attempt on unresolved CRD")
			}

			tc.cancel(crdView, cancelledCRD)

			// Add a sentinel CRD while discovery is still empty, then enable discovery
			// for both CRDs so a full retry pass runs after cancellation.
			sentinelCRD := &metav1.PartialObjectMetadata{
				ObjectMeta: metav1.ObjectMeta{
					Name:            "gogetresponders.redirect.k8s.io",
					ResourceVersion: "1",
					Annotations: map[string]string{
						state.ExtProcServiceAnnotation: "redirect-system/extproc:9002",
					},
				},
			}
			crdView.HandleAdd(sentinelCRD, false)
			mapper.setDelegate(newTestRESTMapper(vanityGVK, goGetGVK))

			select {
			case event := <-events:
				if event.groupKind != goGetGVK.GroupKind() || event.service != "redirect-system/extproc:9002" || !event.present {
					t.Fatalf("unexpected callback event: got %+v, want only sentinel (%v, redirect-system/extproc:9002, true)",
						event, goGetGVK.GroupKind())
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for sentinel CRD resolution")
			}

			select {
			case extra := <-events:
				t.Fatalf("unexpected extra callback after cancellation: %+v", extra)
			default:
			}

			services := crdView.ExtProcServices()
			if len(services) != 1 || services[goGetGVK.GroupKind()] != "redirect-system/extproc:9002" {
				t.Errorf("ExtProcServices() = %v, want only %v", services, goGetGVK.GroupKind())
			}
		})
	}

	t.Run("crd_deleted_during_in_flight_resolution", func(t *testing.T) {
		var attempts atomic.Int32
		cancelledCRD := &metav1.PartialObjectMetadata{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "vanityredirects.redirect.k8s.io",
				ResourceVersion: "1",
				Annotations: map[string]string{
					state.ExtProcServiceAnnotation: "redirect-system/extproc:9001",
				},
			},
		}

		crdView := NewCRDViewFromSnapshot(CRDSnapshot{})
		inFlightDone := make(chan struct{}, 1)
		mapper := &switchableRESTMapper{
			delegate: newTestRESTMapper(),
		}
		mapper.onKindsFor = func(resource schema.GroupVersionResource) {
			if resource.Resource != "vanityredirects" {
				return
			}
			// On the retry attempt, delete the CRD before returning the newly ready discovery result.
			if attempts.Add(1) == 2 {
				crdView.HandleDelete(cancelledCRD)
				mapper.setDelegate(newTestRESTMapper(vanityGVK))
				select {
				case inFlightDone <- struct{}{}:
				default:
				}
			}
		}
		crdView.SetRESTMapper(mapper)

		events := make(chan extProcCallbackEvent, 4)
		crdView.SetOnExtProcServiceChanged(func(groupKind schema.GroupKind, service string, present bool) {
			events <- extProcCallbackEvent{
				groupKind: groupKind,
				service:   service,
				present:   present,
			}
		})

		startCRDViewForTest(t, crdView)
		crdView.HandleAdd(cancelledCRD, false)

		select {
		case <-inFlightDone:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for in-flight retry cancellation")
		}

		// Queue a sentinel CRD while only vanityGVK is in discovery, then expose goGetGVK
		// so the sentinel resolves in a subsequent retry pass after the in-flight pass completes.
		sentinelCRD := &metav1.PartialObjectMetadata{
			ObjectMeta: metav1.ObjectMeta{
				Name:            "gogetresponders.redirect.k8s.io",
				ResourceVersion: "1",
				Annotations: map[string]string{
					state.ExtProcServiceAnnotation: "redirect-system/extproc:9002",
				},
			},
		}
		crdView.HandleAdd(sentinelCRD, false)
		mapper.setDelegate(newTestRESTMapper(vanityGVK, goGetGVK))

		select {
		case event := <-events:
			if event.groupKind != goGetGVK.GroupKind() || event.service != "redirect-system/extproc:9002" || !event.present {
				t.Fatalf("unexpected callback event: got %+v, want only sentinel (%v, redirect-system/extproc:9002, true)",
					event, goGetGVK.GroupKind())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for sentinel CRD callback")
		}

		select {
		case extra := <-events:
			t.Fatalf("unexpected extra callback after in-flight delete: %+v", extra)
		default:
		}

		services := crdView.ExtProcServices()
		if len(services) != 1 || services[goGetGVK.GroupKind()] != "redirect-system/extproc:9002" {
			t.Errorf("ExtProcServices() = %v, want only %v", services, goGetGVK.GroupKind())
		}
	})
}
