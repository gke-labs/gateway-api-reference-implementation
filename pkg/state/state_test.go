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
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/version"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"
	gatewayconsts "sigs.k8s.io/gateway-api/pkg/consts"
)

type testQueue struct {
	workqueue.TypedRateLimitingInterface[reconcile.Request]
}

func newTestQueue() *testQueue {
	return &testQueue{
		TypedRateLimitingInterface: workqueue.NewTypedRateLimitingQueue[reconcile.Request](workqueue.DefaultTypedControllerRateLimiter[reconcile.Request]()),
	}
}

func (q *testQueue) drain() []types.NamespacedName {
	var res []types.NamespacedName
	for q.Len() > 0 {
		item, _ := q.Get()
		res = append(res, item.NamespacedName)
		q.Done(item)
	}
	return res
}

func TestComputeOutputs_UnchangedInputsProduceNoEvents(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	qGC := newTestQueue()
	qGW := newTestQueue()
	qRoute := newTestQueue()

	ctx := t.Context()
	_ = st.GatewayClassSource().Start(ctx, qGC)
	_ = st.GatewaySource().Start(ctx, qGW)
	_ = st.HTTPRouteSource().Start(ctx, qRoute)

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}
	route := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-route"},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{
				ParentRefs: []gatewayv1.ParentReference{
					{Name: "my-gw"},
				},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.UpsertHTTPRoute(route)
	st.Recompute()

	// Initial drain
	qGC.drain()
	qGW.drain()
	qRoute.drain()

	// Recompute with unchanged inputs
	st.Recompute()

	gcEvents := qGC.drain()
	gwEvents := qGW.drain()
	routeEvents := qRoute.drain()

	if len(gcEvents) != 0 {
		t.Errorf("expected 0 GatewayClass events for unchanged inputs, got %d", len(gcEvents))
	}
	if len(gwEvents) != 0 {
		t.Errorf("expected 0 Gateway events for unchanged inputs, got %d", len(gwEvents))
	}
	if len(routeEvents) != 0 {
		t.Errorf("expected 0 HTTPRoute events for unchanged inputs, got %d", len(routeEvents))
	}

	// Calling Upsert with identical object should not bump revision
	revBefore := st.Revision()
	st.UpsertGateway(gw)
	st.UpsertHTTPRoute(route)
	if st.Revision() != revBefore {
		t.Errorf("expected revision unchanged on duplicate upsert: before=%d, after=%d", revBefore, st.Revision())
	}
}

func TestComputeOutputs_SingleChangeProducesEventsOnlyForAffectedObjects(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	qGC := newTestQueue()
	qGW := newTestQueue()

	ctx := t.Context()
	_ = st.GatewayClassSource().Start(ctx, qGC)
	_ = st.GatewaySource().Start(ctx, qGW)

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}
	gw2 := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "other-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 8080, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.UpsertGateway(gw2)
	st.Recompute()

	qGW.drain()
	qGC.drain()

	// Change only gw2 addresses
	st.SetGatewayAddresses(types.NamespacedName{Namespace: "default", Name: "other-gw"}, []gatewayv1.GatewayStatusAddress{
		{Value: "10.0.0.2"},
	})
	st.Recompute()

	gwEvents := qGW.drain()
	if len(gwEvents) != 1 {
		t.Fatalf("expected exactly 1 Gateway event for other-gw, got %d (%v)", len(gwEvents), gwEvents)
	}
	if gwEvents[0].Name != "other-gw" {
		t.Errorf("expected event for other-gw, got %s", gwEvents[0].Name)
	}

	gcEvents := qGC.drain()
	if len(gcEvents) != 0 {
		t.Errorf("expected 0 GatewayClass events when Gateway addresses change, got %d", len(gcEvents))
	}
}

func TestEventSource_BuffersEventsBeforeStart(t *testing.T) {
	source := NewEventSource()

	req1 := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "default", Name: "gw-1"}}
	req2 := reconcile.Request{NamespacedName: types.NamespacedName{Namespace: "default", Name: "gw-2"}}

	// Enqueue before Start
	source.Enqueue(req1)
	source.Enqueue(req2)
	source.Enqueue(req1) // duplicate should dedupe in set

	q := newTestQueue()
	ctx := t.Context()
	if err := source.Start(ctx, q); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	items := q.drain()
	if len(items) != 2 {
		t.Fatalf("expected 2 buffered items flushed into workqueue, got %d (%v)", len(items), items)
	}

	// A second Start call should not re-flush old pending requests because pending was cleared
	q2 := newTestQueue()
	if err := source.Start(ctx, q2); err != nil {
		t.Fatalf("second Start failed: %v", err)
	}
	items2 := q2.drain()
	if len(items2) != 0 {
		t.Fatalf("expected 0 items flushed into second workqueue after pending cleared, got %d (%v)", len(items2), items2)
	}
}

func TestState_NotRunningMarksDirtyWithoutAsyncRecompute(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	if st.IsDirty() {
		t.Errorf("expected initial state not dirty")
	}

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}

	// Mutating state when not running should mark state dirty
	st.UpsertGatewayClass(gc)
	if !st.IsDirty() {
		t.Errorf("expected state to be marked dirty after UpsertGatewayClass")
	}

	// Calling Recompute clears dirty flag and produces outputs
	outputs := st.Recompute()
	if outputs == nil {
		t.Fatalf("expected non-nil outputs from Recompute")
	}
	if st.IsDirty() {
		t.Errorf("expected state to not be dirty after explicit Recompute")
	}
}

func TestState_NamespaceLabelChangeDependencyWithoutMapping(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	qRoute := newTestQueue()
	ctx := t.Context()
	_ = st.HTTPRouteSource().Start(ctx, qRoute)

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}

	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra-ns", Name: "prod-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{
					Name:     "http",
					Port:     80,
					Protocol: gatewayv1.HTTPProtocolType,
					AllowedRoutes: &gatewayv1.AllowedRoutes{
						Namespaces: &gatewayv1.RouteNamespaces{
							From: Ptr(gatewayv1.NamespacesFromSelector),
							Selector: &metav1.LabelSelector{
								MatchLabels: map[string]string{"env": "prod"},
							},
						},
					},
				},
			},
		},
	}

	ns := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "app-ns",
			Labels: map[string]string{"env": "dev"},
		},
	}

	route := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "app-ns", Name: "app-route"},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{
				ParentRefs: []gatewayv1.ParentReference{
					{
						Namespace: Ptr(gatewayv1.Namespace("infra-ns")),
						Name:      "prod-gw",
					},
				},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertNamespace(ns)
	st.UpsertGateway(gw)
	st.UpsertHTTPRoute(route)
	st.Recompute()

	// Route should initially be not accepted because namespace label is env: dev
	routeStatus, ok := st.GetDesiredHTTPRouteStatus(types.NamespacedName{Namespace: "app-ns", Name: "app-route"})
	if !ok || len(routeStatus.Parents) != 1 {
		t.Fatalf("expected route status present, got %+v", routeStatus)
	}
	if routeStatus.Parents[0].Conditions[0].Status != metav1.ConditionFalse {
		t.Fatalf("expected route initially Accepted=False, got %v", routeStatus.Parents[0].Conditions[0])
	}

	qRoute.drain()

	// Mutate namespace label to env: prod
	nsUpdated := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "app-ns",
			Labels: map[string]string{"env": "prod"},
		},
	}
	st.UpsertNamespace(nsUpdated)
	st.Recompute()

	// Central recomputation should automatically detect route is now accepted and emit an event!
	routeEvents := qRoute.drain()
	if len(routeEvents) != 1 {
		t.Fatalf("expected 1 HTTPRoute event on namespace label change, got %d", len(routeEvents))
	}
	if routeEvents[0].Namespace != "app-ns" || routeEvents[0].Name != "app-route" {
		t.Errorf("expected event for app-ns/app-route, got %v", routeEvents[0])
	}

	routeStatusAfter, _ := st.GetDesiredHTTPRouteStatus(types.NamespacedName{Namespace: "app-ns", Name: "app-route"})
	if routeStatusAfter.Parents[0].Conditions[0].Status != metav1.ConditionTrue {
		t.Errorf("expected route Accepted=True after namespace label change, got %v", routeStatusAfter.Parents[0].Conditions[0])
	}
}

func TestState_ReferenceGrantDeletionDependencyWithoutMapping(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	qRoute := newTestQueue()
	ctx := t.Context()
	_ = st.HTTPRouteSource().Start(ctx, qRoute)

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}

	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "backend-ns", Name: "my-svc"},
	}

	rg := &gatewayv1beta1.ReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Namespace: "backend-ns", Name: "allow-route"},
		Spec: gatewayv1beta1.ReferenceGrantSpec{
			From: []gatewayv1beta1.ReferenceGrantFrom{
				{
					Group:     gatewayv1.GroupName,
					Kind:      "HTTPRoute",
					Namespace: "default",
				},
			},
			To: []gatewayv1beta1.ReferenceGrantTo{
				{
					Group: "",
					Kind:  "Service",
					Name:  Ptr(gatewayv1.ObjectName("my-svc")),
				},
			},
		},
	}

	route := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "cross-ns-route"},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{
				ParentRefs: []gatewayv1.ParentReference{
					{Name: "my-gw"},
				},
			},
			Rules: []gatewayv1.HTTPRouteRule{
				{
					BackendRefs: []gatewayv1.HTTPBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Namespace: Ptr(gatewayv1.Namespace("backend-ns")),
									Name:      "my-svc",
								},
							},
						},
					},
				},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.UpsertService(svc)
	st.UpsertReferenceGrant(rg)
	st.UpsertHTTPRoute(route)
	st.Recompute()

	// Initially ResolvedRefs should be True
	statusBefore, ok := st.GetDesiredHTTPRouteStatus(types.NamespacedName{Namespace: "default", Name: "cross-ns-route"})
	if !ok || len(statusBefore.Parents) != 1 {
		t.Fatalf("expected route status present")
	}
	if statusBefore.Parents[0].Conditions[1].Status != metav1.ConditionTrue {
		t.Fatalf("expected ResolvedRefs=True, got %v", statusBefore.Parents[0].Conditions[1])
	}

	qRoute.drain()

	// Delete ReferenceGrant
	st.DeleteReferenceGrant(types.NamespacedName{Namespace: "backend-ns", Name: "allow-route"})
	st.Recompute()

	// Central recomputation should detect ResolvedRefs became False and emit an event
	events := qRoute.drain()
	if len(events) != 1 {
		t.Fatalf("expected 1 HTTPRoute event on ReferenceGrant deletion, got %d", len(events))
	}
	if events[0].Name != "cross-ns-route" {
		t.Errorf("expected event for cross-ns-route, got %s", events[0].Name)
	}

	statusAfter, _ := st.GetDesiredHTTPRouteStatus(types.NamespacedName{Namespace: "default", Name: "cross-ns-route"})
	if statusAfter.Parents[0].Conditions[1].Status != metav1.ConditionFalse ||
		statusAfter.Parents[0].Conditions[1].Reason != string(gatewayv1.RouteReasonRefNotPermitted) {
		t.Errorf("expected ResolvedRefs=False/RefNotPermitted, got %v", statusAfter.Parents[0].Conditions[1])
	}
}

func TestState_ConfigMapChangeBackendTLSPolicyDependencyWithoutMapping(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	qPolicy := newTestQueue()
	ctx := t.Context()
	_ = st.BackendTLSPolicySource().Start(ctx, qPolicy)

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}

	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "secure-svc"},
	}
	route := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "route"},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{
				ParentRefs: []gatewayv1.ParentReference{{Name: "my-gw"}},
			},
			Rules: []gatewayv1.HTTPRouteRule{
				{
					BackendRefs: []gatewayv1.HTTPBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{Name: "secure-svc"},
							},
						},
					},
				},
			},
		},
	}

	validCertPEM := "-----BEGIN CERTIFICATE-----\nMIIBkDCB+aADAgECAgEBMA0GCSqGSIb3DQEBCwUAMBMxETAPBgNVBAMMCHNlcnZp\nY2UwHhcNMjYwMTAxMDAwMDAwWhcNMjcwMTAxMDAwMDAwWjATMREwDwYDVQQDDAhz\nZXJ2aWNlMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC3/1234567890ABCDEF\nMA0GCSqGSIb3DQEBCwUAA4GBACb1234567890ABCDEF\n-----END CERTIFICATE-----"
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "ca-cert-cm"},
		Data: map[string]string{
			ConfigMapCACertKey: validCertPEM,
		},
	}

	policy := &gatewayv1.BackendTLSPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "tls-policy"},
		Spec: gatewayv1.BackendTLSPolicySpec{
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
				{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
						Group: "",
						Kind:  "Service",
						Name:  "secure-svc",
					},
				},
			},
			Validation: gatewayv1.BackendTLSPolicyValidation{
				CACertificateRefs: []gatewayv1.LocalObjectReference{
					{
						Group: "",
						Kind:  "ConfigMap",
						Name:  "ca-cert-cm",
					},
				},
				Hostname: "secure.example.com",
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.UpsertService(svc)
	st.UpsertHTTPRoute(route)
	st.UpsertConfigMap(cm)
	st.UpsertBackendTLSPolicy(policy)
	st.Recompute()

	// Policy should be Accepted=True
	policyStatus, ok := st.GetDesiredBackendTLSPolicyStatus(types.NamespacedName{Namespace: "default", Name: "tls-policy"})
	if !ok || len(policyStatus.Ancestors) != 1 {
		t.Fatalf("expected policy status with 1 ancestor, got %+v", policyStatus)
	}
	if policyStatus.Ancestors[0].Conditions[0].Status != metav1.ConditionTrue {
		t.Fatalf("expected policy Accepted=True, got %v", policyStatus.Ancestors[0].Conditions[0])
	}

	qPolicy.drain()

	// Update ConfigMap with invalid data
	cmInvalid := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "ca-cert-cm"},
		Data: map[string]string{
			ConfigMapCACertKey: "invalid cert data",
		},
	}
	st.UpsertConfigMap(cmInvalid)
	st.Recompute()

	// Central recomputation should detect policy Accepted=False and emit an event
	events := qPolicy.drain()
	if len(events) != 1 {
		t.Fatalf("expected 1 BackendTLSPolicy event on ConfigMap change, got %d", len(events))
	}
	if events[0].Name != "tls-policy" {
		t.Errorf("expected event for tls-policy, got %s", events[0].Name)
	}

	policyStatusAfter, _ := st.GetDesiredBackendTLSPolicyStatus(types.NamespacedName{Namespace: "default", Name: "tls-policy"})
	if policyStatusAfter.Ancestors[0].Conditions[0].Status != metav1.ConditionFalse {
		t.Errorf("expected policy Accepted=False after ConfigMap corruption, got %v", policyStatusAfter.Ancestors[0].Conditions[0])
	}
}

func TestMergeHTTPRouteStatus_DeterministicOrderAndOtherControllers(t *testing.T) {
	myCtrl := gatewayv1.GatewayController("example.net/gateway-controller")
	otherCtrl := gatewayv1.GatewayController("other.org/other-controller")

	t0 := metav1.NewTime(time.Now().Add(-5 * time.Minute))
	c := []metav1.Condition{
		{
			Type:               "Accepted",
			Status:             metav1.ConditionTrue,
			Reason:             "Accepted",
			Message:            "Accepted",
			ObservedGeneration: 1,
			LastTransitionTime: t0,
		},
	}

	current := &gatewayv1.HTTPRouteStatus{
		Parents: []gatewayv1.RouteParentStatus{
			{ParentRef: gatewayv1.ParentReference{Name: "gw-other"}, ControllerName: otherCtrl, Conditions: c},
			{ParentRef: gatewayv1.ParentReference{Name: "gw-b"}, ControllerName: myCtrl, Conditions: c},
			{ParentRef: gatewayv1.ParentReference{Name: "gw-a"}, ControllerName: myCtrl, Conditions: c},
		},
	}

	// Desired parents for our controller in unsorted order
	desired := gatewayv1.HTTPRouteStatus{
		Parents: []gatewayv1.RouteParentStatus{
			{ParentRef: gatewayv1.ParentReference{Name: "gw-b"}, ControllerName: myCtrl, Conditions: c},
			{ParentRef: gatewayv1.ParentReference{Name: "gw-a"}, ControllerName: myCtrl, Conditions: c},
		},
	}

	updated := MergeHTTPRouteStatus(current, desired, "default", myCtrl)
	if updated {
		t.Errorf("expected updated=false when only ordering of existing entries differs")
	}

	// Current parents should now be deterministically sorted: gw-a, gw-b, then gw-other
	if len(current.Parents) != 3 {
		t.Fatalf("expected 3 parents, got %d", len(current.Parents))
	}
	if current.Parents[0].ParentRef.Name != "gw-a" || current.Parents[0].ControllerName != myCtrl {
		t.Errorf("expected current.Parents[0] to be myCtrl/gw-a, got %+v", current.Parents[0])
	}
	if current.Parents[1].ParentRef.Name != "gw-b" || current.Parents[1].ControllerName != myCtrl {
		t.Errorf("expected current.Parents[1] to be myCtrl/gw-b, got %+v", current.Parents[1])
	}
	if current.Parents[2].ParentRef.Name != "gw-other" || current.Parents[2].ControllerName != otherCtrl {
		t.Errorf("expected current.Parents[2] to be otherCtrl/gw-other, got %+v", current.Parents[2])
	}
}

func TestState_GatewayReadinessGating(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})

	// 1. Initial recompute with not-serving error -> Programmed=False, Reason=Pending
	st.SetGatewayProvisioningErrors(gwKey, nil, &ConditionError{Type: string(gatewayv1.GatewayConditionProgrammed)})
	st.Recompute()

	status, ok := st.GetDesiredGatewayStatus(gwKey)
	if !ok {
		t.Fatalf("expected desired status for gateway")
	}
	var progCond *metav1.Condition
	for i := range status.Conditions {
		if status.Conditions[i].Type == string(gatewayv1.GatewayConditionProgrammed) {
			progCond = &status.Conditions[i]
			break
		}
	}
	if progCond == nil {
		t.Fatalf("expected Programmed condition")
	}
	if progCond.Status != metav1.ConditionFalse || progCond.Reason != string(gatewayv1.GatewayReasonPending) {
		t.Errorf("expected Programmed=False Reason=Pending when not serving, got Status=%s Reason=%s", progCond.Status, progCond.Reason)
	}

	// 2. Clear not-serving error -> Programmed=True, Reason=Programmed
	st.SetGatewayProvisioningErrors(gwKey, nil, nil)
	st.Recompute()

	status, ok = st.GetDesiredGatewayStatus(gwKey)
	if !ok {
		t.Fatalf("expected desired status for gateway")
	}
	for i := range status.Conditions {
		if status.Conditions[i].Type == string(gatewayv1.GatewayConditionProgrammed) {
			progCond = &status.Conditions[i]
			break
		}
	}
	if progCond.Status != metav1.ConditionTrue || progCond.Reason != string(gatewayv1.GatewayReasonProgrammed) {
		t.Errorf("expected Programmed=True Reason=Programmed when serving, got Status=%s Reason=%s", progCond.Status, progCond.Reason)
	}

	// 3. Custom not-serving reason and message
	st.SetGatewayProvisioningErrors(gwKey, nil, &ConditionError{
		Type:    string(gatewayv1.GatewayConditionProgrammed),
		Reason:  "Pending",
		Message: "Waiting for tunnel connection to frontend",
	})
	st.Recompute()

	status, ok = st.GetDesiredGatewayStatus(gwKey)
	if !ok {
		t.Fatalf("expected desired status for gateway")
	}
	progCond = nil
	for i := range status.Conditions {
		if status.Conditions[i].Type == string(gatewayv1.GatewayConditionProgrammed) {
			progCond = &status.Conditions[i]
			break
		}
	}
	if progCond == nil || progCond.Status != metav1.ConditionFalse || progCond.Reason != "Pending" || progCond.Message != "Waiting for tunnel connection to frontend" {
		t.Errorf("expected Programmed=False Reason=Pending Message='Waiting for tunnel connection to frontend', got %+v", progCond)
	}

	// 4. Same message with a different reason counts as a change and recomputes
	prevRevision := st.Recompute().Revision
	st.SetGatewayProvisioningErrors(gwKey, nil, &ConditionError{
		Type:    string(gatewayv1.GatewayConditionProgrammed),
		Reason:  string(gatewayv1.GatewayReasonAddressNotUsable),
		Message: "Waiting for tunnel connection to frontend",
	})
	outputs := st.Recompute()
	if outputs.Revision == prevRevision {
		t.Errorf("expected revision to advance when ConditionError reason changes with same message")
	}

	status, ok = st.GetDesiredGatewayStatus(gwKey)
	if !ok {
		t.Fatalf("expected desired status for gateway")
	}
	progCond = findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	if progCond == nil || progCond.Status != metav1.ConditionFalse || progCond.Reason != string(gatewayv1.GatewayReasonAddressNotUsable) || progCond.Message != "Waiting for tunnel connection to frontend" {
		t.Errorf("expected Programmed=False Reason=AddressNotUsable Message='Waiting for tunnel connection to frontend', got %+v", progCond)
	}
}

func TestState_GatewayProvisioningErrorStatus(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})

	// 1. With provisioning error -> Programmed=False, Message=error
	provisioningError := errors.New("conflict: existing Service default/my-gw-gari is not owned by Gateway my-gw")
	st.SetGatewayProvisioningErrors(gwKey, provisioningError, nil)
	st.Recompute()

	status, ok := st.GetDesiredGatewayStatus(gwKey)
	if !ok {
		t.Fatalf("expected desired status for gateway")
	}
	var progCond *metav1.Condition
	for i := range status.Conditions {
		if status.Conditions[i].Type == string(gatewayv1.GatewayConditionProgrammed) {
			progCond = &status.Conditions[i]
			break
		}
	}
	if progCond == nil {
		t.Fatalf("expected Programmed condition")
	}
	if progCond.Status != metav1.ConditionFalse || progCond.Message != provisioningError.Error() {
		t.Errorf("expected Programmed=False Message=%q when provisioning error present, got Status=%s Message=%q", provisioningError.Error(), progCond.Status, progCond.Message)
	}

	// 2. Clear provisioning error -> Programmed=True restored (given address and serving)
	st.SetGatewayProvisioningErrors(gwKey, nil, nil)
	st.Recompute()

	status, ok = st.GetDesiredGatewayStatus(gwKey)
	if !ok {
		t.Fatalf("expected desired status for gateway")
	}
	progCond = nil
	for i := range status.Conditions {
		if status.Conditions[i].Type == string(gatewayv1.GatewayConditionProgrammed) {
			progCond = &status.Conditions[i]
			break
		}
	}
	if progCond == nil {
		t.Fatalf("expected Programmed condition")
	}
	if progCond.Status != metav1.ConditionTrue || progCond.Reason != string(gatewayv1.GatewayReasonProgrammed) {
		t.Errorf("expected Programmed=True Reason=Programmed when provisioning error cleared, got Status=%s Reason=%s", progCond.Status, progCond.Reason)
	}
}

func TestState_GatewayProvisioningError_NoAddress_ReportsFirstReasonAndBothMessages(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)

	// Gateway has a provisioning error and no address assigned.
	provisioningErrorMessage := "conflict: existing Service default/my-gw-gari is not owned by Gateway my-gw"
	st.SetGatewayProvisioningErrors(gwKey, errors.New(provisioningErrorMessage), nil)
	st.Recompute()

	status, ok := st.GetDesiredGatewayStatus(gwKey)
	if !ok {
		t.Fatalf("expected desired status for gateway")
	}
	progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	if progCond == nil {
		t.Fatalf("expected Programmed condition")
	}
	if progCond.Status != metav1.ConditionFalse {
		t.Errorf("expected Programmed=False, got %s", progCond.Status)
	}
	if progCond.Reason != string(gatewayv1.GatewayReasonPending) {
		t.Errorf("expected Reason=Pending, got %s", progCond.Reason)
	}
	expectedMsg := provisioningErrorMessage + "; Waiting for address to be assigned to the Gateway"
	if progCond.Message != expectedMsg {
		t.Errorf("expected Message=%q, got %q", expectedMsg, progCond.Message)
	}

	// Also verify that a *ConditionError of type Programmed reports its own reason.
	customReason := "CustomConflictReason"
	customCondErr := &ConditionError{
		Type:    string(gatewayv1.GatewayConditionProgrammed),
		Reason:  customReason,
		Message: provisioningErrorMessage,
	}
	st.SetGatewayProvisioningErrors(gwKey, customCondErr, nil)
	st.Recompute()

	status, ok = st.GetDesiredGatewayStatus(gwKey)
	if !ok {
		t.Fatalf("expected desired status for gateway")
	}
	progCond = findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	if progCond == nil {
		t.Fatalf("expected Programmed condition")
	}
	if progCond.Status != metav1.ConditionFalse {
		t.Errorf("expected Programmed=False, got %s", progCond.Status)
	}
	if progCond.Reason != customReason {
		t.Errorf("expected Reason=%s, got %s", customReason, progCond.Reason)
	}
	if progCond.Message != expectedMsg {
		t.Errorf("expected Message=%q, got %q", expectedMsg, progCond.Message)
	}

	// A *ConditionError with a type other than Programmed reports reason Pending.
	otherTypeCondErr := &ConditionError{
		Type:    string(gatewayv1.GatewayConditionAccepted),
		Reason:  "OtherReason",
		Message: provisioningErrorMessage,
	}
	st.SetGatewayProvisioningErrors(gwKey, otherTypeCondErr, nil)
	st.Recompute()

	status, ok = st.GetDesiredGatewayStatus(gwKey)
	if !ok {
		t.Fatalf("expected desired status for gateway")
	}
	progCond = findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	if progCond == nil {
		t.Fatalf("expected Programmed condition")
	}
	if progCond.Status != metav1.ConditionFalse {
		t.Errorf("expected Programmed=False, got %s", progCond.Status)
	}
	if progCond.Reason != string(gatewayv1.GatewayReasonPending) {
		t.Errorf("expected Reason=Pending for non-Programmed ConditionError type, got %s", progCond.Reason)
	}
	if progCond.Message != expectedMsg {
		t.Errorf("expected Message=%q, got %q", expectedMsg, progCond.Message)
	}
}

func TestState_UnacceptedGateway_DoesNotAppendFurtherProgrammedErrors(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	// Gateway with no listeners is not accepted.
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners:        []gatewayv1.Listener{},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.Recompute()

	status, ok := st.GetDesiredGatewayStatus(gwKey)
	if !ok {
		t.Fatalf("expected desired status for gateway")
	}
	acceptedCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionAccepted))
	if acceptedCond == nil || acceptedCond.Status != metav1.ConditionFalse {
		t.Fatalf("expected Accepted=False, got %+v", acceptedCond)
	}
	progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	if progCond == nil {
		t.Fatalf("expected Programmed condition")
	}
	if progCond.Status != metav1.ConditionFalse {
		t.Errorf("expected Programmed=False, got %s", progCond.Status)
	}
	if progCond.Reason != string(gatewayv1.GatewayReasonInvalid) {
		t.Errorf("expected Reason=Invalid, got %s", progCond.Reason)
	}
	expectedMsg := "Gateway is not accepted"
	if progCond.Message != expectedMsg {
		t.Errorf("expected Message=%q, got %q", expectedMsg, progCond.Message)
	}
}

type mockDataplanePublisher struct {
	mu                sync.Mutex
	publishErr        error
	waitAppliedResult *PublishResult
	waitAppliedErr    error
	published         map[types.NamespacedName]*DataplaneConfig
}

func (m *mockDataplanePublisher) PublishDataplaneConfig(ctx context.Context, gw *gatewayv1.Gateway, config *DataplaneConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.publishErr != nil {
		return m.publishErr
	}
	if m.published == nil {
		m.published = make(map[types.NamespacedName]*DataplaneConfig)
	}
	if gw != nil {
		m.published[types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name}] = config
	}
	return nil
}

func (m *mockDataplanePublisher) WaitApplied(ctx context.Context, gateway *gatewayv1.Gateway, revision string) (PublishResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.waitAppliedResult != nil {
		return *m.waitAppliedResult, m.waitAppliedErr
	}
	return PublishResult{
		Applied: 1,
	}, nil
}

func (m *mockDataplanePublisher) setWaitAppliedResult(result PublishResult, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.waitAppliedResult = &result
	m.waitAppliedErr = err
}

func (m *mockDataplanePublisher) setPublishErr(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.publishErr = err
}

func TestState_PublishDataplaneConfig_OwnershipConflict(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	conflictErr := &OwnershipConflictError{
		Message: "conflict: existing Secret default/my-gw-gari is not owned by Gateway my-gw",
	}
	mockPub := &mockDataplanePublisher{
		publishErr: conflictErr,
	}
	st.SetDataplanePublisher(mockPub)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- st.Start(ctx)
	}()

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})

	// 1. Initial recompute publishes config and encounters OwnershipConflictError,
	// which records the provisioning error. Wait for the condition to update.
	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			return false
		}
		progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return progCond != nil && progCond.Status == metav1.ConditionFalse && progCond.Message == conflictErr.Error()
	})

	// 2. Conflict resolved: publisher succeeds, clearing the recorded error.
	mockPub.setPublishErr(nil)

	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			return false
		}
		progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return progCond != nil && progCond.Status == metav1.ConditionTrue && progCond.Reason == string(gatewayv1.GatewayReasonProgrammed)
	})

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}

func TestState_PublishDataplaneConfig_PlainError(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	plainErr := errors.New("simulated publish failure")
	mockPub := &mockDataplanePublisher{
		publishErr: plainErr,
	}
	st.SetDataplanePublisher(mockPub)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- st.Start(ctx)
	}()

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})

	// 1. Initial publish fails with a plain error, which records the provisioning error.
	// Wait for the Gateway condition to show Programmed=False with the error message.
	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			return false
		}
		progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return progCond != nil && progCond.Status == metav1.ConditionFalse && progCond.Message == plainErr.Error()
	})

	// 2. Failure resolved: publisher succeeds, clearing the recorded error.
	mockPub.setPublishErr(nil)

	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			return false
		}
		progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return progCond != nil && progCond.Status == metav1.ConditionTrue && progCond.Reason == string(gatewayv1.GatewayReasonProgrammed)
	})

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}

func TestState_PublishDataplaneConfig_InProcessApplyError(t *testing.T) {
	st := NewState()
	updater := &mockProxyUpdater{}
	pub := NewInProcessDataplanePublisher(updater)
	st.SetDataplanePublisher(pub)

	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: gwKey.Namespace, Name: gwKey.Name},
	}
	st.UpsertGateway(gw)
	// Config with an unparseable certificate triggers an apply error in ApplyDataplaneConfig.
	badConfig := &DataplaneConfig{
		GatewayName: gwKey,
		Certificates: map[string]CertificateData{
			"invalid-cert": {
				Certificate: [][]byte{[]byte("invalid-cert-bytes")},
				PrivateKey:  []byte("invalid-key-bytes"),
			},
		},
	}

	st.mu.Lock()
	st.previousOutputs = &Outputs{
		DataplaneConfigs: map[types.NamespacedName]*DataplaneConfig{
			gwKey: badConfig,
		},
		CompiledGateways: map[types.NamespacedName]*CompiledGateway{
			gwKey: {Gateway: gw},
		},
	}
	st.mu.Unlock()

	ctx := t.Context()
	err := st.reconcileDataplaneKey(ctx, gwKey)
	if err == nil {
		t.Fatalf("expected reconcileDataplaneKey to fail due to apply error")
	}

	st.mu.RLock()
	errs := st.gateways[gwKey].provisioningErrors
	st.mu.RUnlock()

	if errs.publish == nil {
		t.Fatalf("expected publish error to be recorded on gateway provisioning errors")
	}
	if errs.publish.Error() != err.Error() {
		t.Errorf("expected recorded error %q, got %q", err.Error(), errs.publish.Error())
	}
	if errs.provisioningError() == nil || errs.provisioningError().Error() != err.Error() {
		t.Errorf("expected provisioning error %q, got %v", err.Error(), errs.provisioningError())
	}
	var rejectedErr *RejectedError
	if !errors.As(errs.publish, &rejectedErr) {
		t.Fatalf("expected publish error to be *RejectedError, got %T: %v", errs.publish, errs.publish)
	}
	if len(rejectedErr.Rejections) != 1 {
		t.Fatalf("expected 1 rejection in recorded error, got %d", len(rejectedErr.Rejections))
	}
	if rejectedErr.Rejections[0].DataPlane != "in-process" {
		t.Errorf("expected DataPlane %q, got %q", "in-process", rejectedErr.Rejections[0].DataPlane)
	}

	// When a valid config is subsequently reconciled, the recorded error is cleared.
	validConfig := &DataplaneConfig{
		GatewayName: gwKey,
	}
	st.mu.Lock()
	st.previousOutputs.DataplaneConfigs[gwKey] = validConfig
	st.mu.Unlock()

	if err := st.reconcileDataplaneKey(ctx, gwKey); err != nil {
		t.Fatalf("unexpected error after valid config: %v", err)
	}

	st.mu.RLock()
	clearedErrs := st.gateways[gwKey].provisioningErrors
	dataplaneState := st.dataplaneState[gwKey]
	st.mu.RUnlock()

	if clearedErrs.publish != nil {
		t.Errorf("expected publish error to be cleared, got %v", clearedErrs.publish)
	}
	if clearedErrs.provisioningError() != nil {
		t.Errorf("expected provisioning error to be cleared, got %v", clearedErrs.provisioningError())
	}
	if dataplaneState.acceptedConfig == nil {
		t.Errorf("expected acceptedConfig to be saved in dataplane state")
	}
}

func TestState_PublishDataplaneConfig_MultipleRejections_ErrorsAs(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	twoRejections := []DataPlaneRejection{
		{DataPlane: "dp-east", Reason: "unsupported protocol"},
		{DataPlane: "dp-west", Reason: "certificate expired"},
	}
	mockPub := &mockDataplanePublisher{}
	mockPub.setWaitAppliedResult(PublishResult{
		Rejections: twoRejections,
	}, nil)
	st.SetDataplanePublisher(mockPub)

	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: gwKey.Namespace, Name: gwKey.Name},
	}
	st.UpsertGateway(gw)

	cfg := &DataplaneConfig{
		GatewayName: gwKey,
		Revision:    "rev-1",
	}
	st.mu.Lock()
	st.previousOutputs = &Outputs{
		DataplaneConfigs: map[types.NamespacedName]*DataplaneConfig{
			gwKey: cfg,
		},
		CompiledGateways: map[types.NamespacedName]*CompiledGateway{
			gwKey: {Gateway: gw},
		},
	}
	st.mu.Unlock()

	ctx := t.Context()
	err := st.reconcileDataplaneKey(ctx, gwKey)
	if err == nil {
		t.Fatalf("expected reconcileDataplaneKey to fail due to rejections")
	}

	expectedErrMsg := "dp-east: unsupported protocol; dp-west: certificate expired"
	if err.Error() != expectedErrMsg {
		t.Errorf("expected error message %q, got %q", expectedErrMsg, err.Error())
	}

	st.mu.RLock()
	errs := st.gateways[gwKey].provisioningErrors
	st.mu.RUnlock()

	if errs.publish == nil {
		t.Fatalf("expected publish error to be recorded on gateway provisioning errors")
	}

	var rejectedErr *RejectedError
	if !errors.As(errs.publish, &rejectedErr) {
		t.Fatalf("expected errors.As to return *RejectedError, got %T: %v", errs.publish, errs.publish)
	}
	if len(rejectedErr.Rejections) != 2 {
		t.Fatalf("expected 2 rejections, got %d", len(rejectedErr.Rejections))
	}
	if !slices.Equal(rejectedErr.Rejections, twoRejections) {
		t.Errorf("expected rejections %+v, got %+v", twoRejections, rejectedErr.Rejections)
	}
	if errs.provisioningError() == nil || errs.provisioningError().Error() != expectedErrMsg {
		t.Errorf("expected provisioning error %q, got %v", expectedErrMsg, errs.provisioningError())
	}
}

func TestState_PublishDataplaneConfig_Rejections_ChangeDetection(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	initialRejections := []DataPlaneRejection{
		{DataPlane: "dp-1", Reason: "bad certificate"},
		{DataPlane: "dp-2", Reason: "port conflict"},
	}
	mockPub := &mockDataplanePublisher{}
	mockPub.setWaitAppliedResult(PublishResult{
		Rejections: initialRejections,
	}, nil)
	st.SetDataplanePublisher(mockPub)

	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: gwKey.Namespace, Name: gwKey.Name},
	}
	st.UpsertGateway(gw)

	cfg := &DataplaneConfig{
		GatewayName: gwKey,
		Revision:    "rev-1",
	}
	st.mu.Lock()
	st.previousOutputs = &Outputs{
		DataplaneConfigs: map[types.NamespacedName]*DataplaneConfig{
			gwKey: cfg,
		},
		CompiledGateways: map[types.NamespacedName]*CompiledGateway{
			gwKey: {Gateway: gw},
		},
	}
	st.mu.Unlock()

	ctx := t.Context()
	// 1. First publish encounters rejections.
	if err := st.reconcileDataplaneKey(ctx, gwKey); err == nil {
		t.Fatalf("expected reconcileDataplaneKey to fail")
	}

	st.mu.RLock()
	revAfterFirstPublish := st.revision
	st.dirty = false // Reset dirty flag to test if second publish sets dirty
	st.mu.RUnlock()

	// 2. Second publish with the exact same rejections shouldn't count as a change.
	if err := st.reconcileDataplaneKey(ctx, gwKey); err == nil {
		t.Fatalf("expected reconcileDataplaneKey to fail")
	}

	st.mu.RLock()
	revAfterSecondPublish := st.revision
	dirtyAfterSecondPublish := st.dirty
	st.mu.RUnlock()

	if revAfterSecondPublish != revAfterFirstPublish {
		t.Errorf("expected revision not to change for same rejections, got %d -> %d", revAfterFirstPublish, revAfterSecondPublish)
	}
	if dirtyAfterSecondPublish {
		t.Errorf("expected dirty flag not to be set when rejections have not changed")
	}

	// 3. Third publish with the same rejections in a different order also shouldn't count as a change.
	reorderedRejections := []DataPlaneRejection{
		{DataPlane: "dp-2", Reason: "port conflict"},
		{DataPlane: "dp-1", Reason: "bad certificate"},
	}
	mockPub.setWaitAppliedResult(PublishResult{
		Rejections: reorderedRejections,
	}, nil)

	if err := st.reconcileDataplaneKey(ctx, gwKey); err == nil {
		t.Fatalf("expected reconcileDataplaneKey to fail")
	}

	st.mu.RLock()
	revAfterReorderedPublish := st.revision
	dirtyAfterReorderedPublish := st.dirty
	st.mu.RUnlock()

	if revAfterReorderedPublish != revAfterFirstPublish {
		t.Errorf("expected revision not to change for reordered rejections, got %d -> %d", revAfterFirstPublish, revAfterReorderedPublish)
	}
	if dirtyAfterReorderedPublish {
		t.Errorf("expected dirty flag not to be set when rejections are only reordered")
	}

	// 4. Fourth publish with a different reason DOES count as a change.
	changedRejections := []DataPlaneRejection{
		{DataPlane: "dp-1", Reason: "bad certificate"},
		{DataPlane: "dp-2", Reason: "different reason: connection refused"},
	}
	mockPub.setWaitAppliedResult(PublishResult{
		Rejections: changedRejections,
	}, nil)

	if err := st.reconcileDataplaneKey(ctx, gwKey); err == nil {
		t.Fatalf("expected reconcileDataplaneKey to fail")
	}

	st.mu.RLock()
	revAfterFourthPublish := st.revision
	dirtyAfterFourthPublish := st.dirty
	errs := st.gateways[gwKey].provisioningErrors
	st.mu.RUnlock()

	if revAfterFourthPublish == revAfterReorderedPublish {
		t.Errorf("expected revision to increment for different rejection reason, but stayed %d", revAfterFourthPublish)
	}
	if !dirtyAfterFourthPublish {
		t.Errorf("expected dirty flag to be set when rejection reason changed")
	}

	var rejectedErr *RejectedError
	if !errors.As(errs.publish, &rejectedErr) {
		t.Fatalf("expected errors.As to return *RejectedError")
	}
	expectedSortedRejections := []DataPlaneRejection{
		{DataPlane: "dp-1", Reason: "bad certificate"},
		{DataPlane: "dp-2", Reason: "different reason: connection refused"},
	}
	if !slices.Equal(rejectedErr.Rejections, expectedSortedRejections) {
		t.Errorf("expected recorded rejections %+v, got %+v", expectedSortedRejections, rejectedErr.Rejections)
	}
}

func TestNewRejectedError_SortsRejections(t *testing.T) {
	unsorted := []DataPlaneRejection{
		{DataPlane: "dp-b", Reason: "reason 2"},
		{DataPlane: "dp-a", Reason: "reason 2"},
		{DataPlane: "dp-b", Reason: "reason 1"},
		{DataPlane: "dp-a", Reason: "reason 1"},
	}
	expected := []DataPlaneRejection{
		{DataPlane: "dp-a", Reason: "reason 1"},
		{DataPlane: "dp-a", Reason: "reason 2"},
		{DataPlane: "dp-b", Reason: "reason 1"},
		{DataPlane: "dp-b", Reason: "reason 2"},
	}
	rejectedError := NewRejectedError(unsorted)
	if !slices.Equal(rejectedError.Rejections, expected) {
		t.Errorf("expected sorted rejections %+v, got %+v", expected, rejectedError.Rejections)
	}
}

func TestProvisioningErrorsEqual(t *testing.T) {
	rejectionsFirst := []DataPlaneRejection{
		{DataPlane: "dp1", Reason: "reason1"},
		{DataPlane: "dp2", Reason: "reason2"},
	}
	rejectionsSecond := []DataPlaneRejection{
		{DataPlane: "dp1", Reason: "reason1"},
		{DataPlane: "dp2", Reason: "reason2"},
	}
	rejectionsDifferentReason := []DataPlaneRejection{
		{DataPlane: "dp1", Reason: "reason1"},
		{DataPlane: "dp2", Reason: "different reason"},
	}
	rejectionsDifferentDataPlane := []DataPlaneRejection{
		{DataPlane: "dp1", Reason: "reason1"},
		{DataPlane: "dp-other", Reason: "reason2"},
	}
	rejectionsFewer := []DataPlaneRejection{
		{DataPlane: "dp1", Reason: "reason1"},
	}
	rejectionsReversed := []DataPlaneRejection{
		{DataPlane: "dp2", Reason: "reason2"},
		{DataPlane: "dp1", Reason: "reason1"},
	}

	tests := []struct {
		name        string
		firstError  error
		secondError error
		want        bool
	}{
		{
			name:        "both nil",
			firstError:  nil,
			secondError: nil,
			want:        true,
		},
		{
			name:        "one nil",
			firstError:  nil,
			secondError: errors.New("err"),
			want:        false,
		},
		{
			name:        "same RejectedError instances",
			firstError:  NewRejectedError(rejectionsFirst),
			secondError: NewRejectedError(rejectionsFirst),
			want:        true,
		},
		{
			name:        "different RejectedError instances with same rejections",
			firstError:  NewRejectedError(rejectionsFirst),
			secondError: NewRejectedError(rejectionsSecond),
			want:        true,
		},
		{
			name:        "RejectedError instances created from different ordering",
			firstError:  NewRejectedError(rejectionsFirst),
			secondError: NewRejectedError(rejectionsReversed),
			want:        true,
		},
		{
			name:        "RejectedError with different reason",
			firstError:  NewRejectedError(rejectionsFirst),
			secondError: NewRejectedError(rejectionsDifferentReason),
			want:        false,
		},
		{
			name:        "RejectedError with different dataplane",
			firstError:  NewRejectedError(rejectionsFirst),
			secondError: NewRejectedError(rejectionsDifferentDataPlane),
			want:        false,
		},
		{
			name:        "RejectedError with different count",
			firstError:  NewRejectedError(rejectionsFirst),
			secondError: NewRejectedError(rejectionsFewer),
			want:        false,
		},
		{
			name:        "RejectedError vs standard error",
			firstError:  NewRejectedError(rejectionsFirst),
			secondError: errors.New("dp1: reason1; dp2: reason2"),
			want:        false,
		},
		{
			name:        "standard errors with same message",
			firstError:  errors.New("timeout"),
			secondError: errors.New("timeout"),
			want:        true,
		},
		{
			name:        "standard errors with different message",
			firstError:  errors.New("timeout"),
			secondError: errors.New("connection reset"),
			want:        false,
		},
		{
			name:        "same ConditionError instances",
			firstError:  &ConditionError{Type: "Programmed", Reason: "Pending", Message: "wait"},
			secondError: &ConditionError{Type: "Programmed", Reason: "Pending", Message: "wait"},
			want:        true,
		},
		{
			name:        "ConditionError with different reason",
			firstError:  &ConditionError{Type: "Programmed", Reason: "Pending", Message: "wait"},
			secondError: &ConditionError{Type: "Programmed", Reason: "Conflict", Message: "wait"},
			want:        false,
		},
		{
			name:        "ConditionError with different message",
			firstError:  &ConditionError{Type: "Programmed", Reason: "Pending", Message: "wait 1"},
			secondError: &ConditionError{Type: "Programmed", Reason: "Pending", Message: "wait 2"},
			want:        false,
		},
		{
			name:        "ConditionError vs standard error",
			firstError:  &ConditionError{Type: "Programmed", Reason: "Pending", Message: "wait"},
			secondError: errors.New("wait"),
			want:        false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := provisioningErrorsEqual(tc.firstError, tc.secondError)
			if got != tc.want {
				t.Errorf("provisioningErrorsEqual(%v, %v) = %v; want %v", tc.firstError, tc.secondError, got, tc.want)
			}
		})
	}
}

func TestState_PublishAndProvisioningErrors_DoNotOverwriteOrClearEachOther(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	pubErr := errors.New("simulated publish failure")
	mockPub := &mockDataplanePublisher{
		publishErr: pubErr,
	}
	st.SetDataplanePublisher(mockPub)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- st.Start(ctx)
	}()

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})

	// 1. Initial publish fails with pubErr. Gateway status shows Programmed=False with publish error.
	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			return false
		}
		progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return progCond != nil && progCond.Status == metav1.ConditionFalse && progCond.Message == pubErr.Error()
	})

	// 2. Report a provisioning error from an address provider.
	// Address provider's error is shown first in Gateway status.
	addrErr := errors.New("conflict: existing Service default/my-gw-gari is not owned by Gateway my-gw")
	st.SetGatewayProvisioningErrors(gwKey, addrErr, nil)

	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			return false
		}
		progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return progCond != nil && progCond.Status == metav1.ConditionFalse && progCond.Message == addrErr.Error()
	})

	// 3. Resolve the publish error: publisher succeeds.
	mockPub.setPublishErr(nil)
	// Mutate listener port to change DataplaneConfig and trigger republish.
	gw.Spec.Listeners[0].Port = 8080
	st.UpsertGateway(gw)

	// Publish succeeds, but Gateway status must still show Programmed=False with the address provider error,
	// verifying that clearing the publish error did not clear the address provider error.
	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			return false
		}
		progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return progCond != nil && progCond.Status == metav1.ConditionFalse && progCond.Message == addrErr.Error()
	})

	// 4. Trigger publish error again while address provider error is still present.
	mockPub.setPublishErr(pubErr)
	gw.Spec.Listeners[0].Port = 8081
	st.UpsertGateway(gw)

	// Gateway status condition continues to show Programmed=False with address error.
	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			return false
		}
		progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return progCond != nil && progCond.Status == metav1.ConditionFalse && progCond.Message == addrErr.Error()
	})

	// 5. Clear the address provider provisioning error (address provider succeeds).
	st.SetGatewayProvisioningErrors(gwKey, nil, nil)

	// Verify that clearing addressProvider error reveals the still-failing publish error
	// (not Programmed=True), proving publish error was not overwritten or cleared.
	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			return false
		}
		progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return progCond != nil && progCond.Status == metav1.ConditionFalse && progCond.Message == pubErr.Error()
	})

	// 6. Finally, resolve the publish error as well.
	mockPub.setPublishErr(nil)
	gw.Spec.Listeners[0].Port = 8082
	st.UpsertGateway(gw)

	// Both errors resolved: Programmed=True is restored.
	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			return false
		}
		progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return progCond != nil && progCond.Status == metav1.ConditionTrue && progCond.Reason == string(gatewayv1.GatewayReasonProgrammed)
	})

	// 7. Deleting the Gateway removes its status.
	st.DeleteGateway(gwKey)
	pollUntil(t, 2*time.Second, func() bool {
		_, ok := st.GetDesiredGatewayStatus(gwKey)
		return !ok
	})

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}

func TestState_PublishErrorAndNotServingAddressNotAssigned_ReportsPublishReasonAndBothMessages(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	publishErr := &ConditionError{
		Type:    string(gatewayv1.GatewayConditionProgrammed),
		Reason:  "PublishFailed",
		Message: "simulated publish failure",
	}
	mockPub := &mockDataplanePublisher{
		publishErr: publishErr,
	}
	st.SetDataplanePublisher(mockPub)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- st.Start(ctx)
	}()

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	notServingMsg := "Waiting for LoadBalancer IP to be assigned"
	st.SetGatewayProvisioningErrors(gwKey, nil, &ConditionError{
		Type:    string(gatewayv1.GatewayConditionProgrammed),
		Reason:  string(gatewayv1.GatewayReasonAddressNotAssigned),
		Message: notServingMsg,
	})

	expectedMsg := publishErr.Error() + "; " + notServingMsg
	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			return false
		}
		progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return progCond != nil &&
			progCond.Status == metav1.ConditionFalse &&
			progCond.Reason == publishErr.Reason &&
			progCond.Message == expectedMsg
	})

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}

func TestState_PublishError_ClearedOnGatewayDeleteAndRecreate(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	pubErr := errors.New("simulated publish failure")
	mockPub := &mockDataplanePublisher{
		publishErr: pubErr,
	}
	st.SetDataplanePublisher(mockPub)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- st.Start(ctx)
	}()

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})

	// 1. Initial publish fails with pubErr. Wait for Programmed=False with pubErr.
	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			return false
		}
		progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return progCond != nil && progCond.Status == metav1.ConditionFalse && progCond.Message == pubErr.Error()
	})

	// 2. Delete the Gateway while publish is failing.
	st.DeleteGateway(gwKey)

	// Verify Gateway status is gone.
	pollUntil(t, 2*time.Second, func() bool {
		_, ok := st.GetDesiredGatewayStatus(gwKey)
		return !ok
	})

	// 3. Make publisher succeed, then recreate a Gateway with the same name.
	mockPub.setPublishErr(nil)

	recreatedGW := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}
	st.UpsertGateway(recreatedGW)
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})

	// 4. Assert that its status never shows the old publish error, and reaches Programmed=True.
	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			return false
		}
		progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		if progCond != nil && progCond.Message == pubErr.Error() {
			t.Fatalf("recreated Gateway status showed old publish error: %s", progCond.Message)
		}
		return progCond != nil && progCond.Status == metav1.ConditionTrue && progCond.Reason == string(gatewayv1.GatewayReasonProgrammed)
	})

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}

type neverAnsweringPublisher struct {
	mu        sync.Mutex
	published map[types.NamespacedName]*DataplaneConfig
}

func (p *neverAnsweringPublisher) PublishDataplaneConfig(ctx context.Context, gw *gatewayv1.Gateway, config *DataplaneConfig) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.published == nil {
		p.published = make(map[types.NamespacedName]*DataplaneConfig)
	}
	if gw != nil {
		p.published[types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name}] = config
	}
	return nil
}

func (p *neverAnsweringPublisher) WaitApplied(ctx context.Context, gateway *gatewayv1.Gateway, revision string) (PublishResult, error) {
	<-ctx.Done()
	return PublishResult{
		NotAnswered: 1,
	}, nil
}

func TestState_PublishDataplaneConfig_NeverAnsweringPublisher(t *testing.T) {
	pub := &neverAnsweringPublisher{}

	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: gwKey.Namespace, Name: gwKey.Name},
	}
	dpConfig := &DataplaneConfig{
		GatewayName: gwKey,
		Revision:    "rev-1",
	}

	// 1. Direct WaitApplied test: when ctx limit ends, WaitApplied returns NotAnswered=1 and nil error.
	shortCtx, shortCancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer shortCancel()
	directResult, err := pub.WaitApplied(shortCtx, gw, dpConfig.Revision)
	if err != nil {
		t.Fatalf("expected WaitApplied to return nil error when ctx limit ends, got: %v", err)
	}
	if directResult.NotAnswered != 1 {
		t.Errorf("expected NotAnswered=1, got %d", directResult.NotAnswered)
	}
	if directResult.Applied != 0 {
		t.Errorf("expected Applied=0, got %d", directResult.Applied)
	}

	// 2. State reconcile pass test: with publisher that never answers, WaitApplied returns when the limit ends,
	// the result counts the data plane as not answered, and the state records a NotAnsweredError publish error.
	st := NewState()
	st.SetDataplanePublisher(pub)
	st.UpsertGateway(gw)

	st.mu.Lock()
	st.previousOutputs = &Outputs{
		DataplaneConfigs: map[types.NamespacedName]*DataplaneConfig{
			gwKey: dpConfig,
		},
		CompiledGateways: map[types.NamespacedName]*CompiledGateway{
			gwKey: {Gateway: gw},
		},
	}
	st.mu.Unlock()

	ctx := t.Context()
	err = st.reconcileDataplaneKey(ctx, gwKey)
	if err == nil {
		t.Fatalf("expected reconcileDataplaneKey to fail due to unanswered data plane")
	}

	var notAnsweredErr *NotAnsweredError
	if !errors.As(err, &notAnsweredErr) {
		t.Fatalf("expected error to be *NotAnsweredError, got %T: %v", err, err)
	}
	if notAnsweredErr.NotAnswered != 1 {
		t.Errorf("expected NotAnswered=1, got %d", notAnsweredErr.NotAnswered)
	}

	st.mu.RLock()
	dataplaneState := st.dataplaneState[gwKey]
	var errs gatewayProvisioningErrors
	if gwState := st.gateways[gwKey]; gwState != nil {
		errs = gwState.provisioningErrors
	}
	st.mu.RUnlock()

	if errs.publish == nil {
		t.Fatalf("expected publish error to be recorded on gateway provisioning errors")
	}
	if !errors.As(errs.publish, &notAnsweredErr) {
		t.Fatalf("expected recorded publish error to be *NotAnsweredError, got %T: %v", errs.publish, errs.publish)
	}
	if dataplaneState.acceptedConfig != nil {
		t.Errorf("expected acceptedConfig NOT to be saved in dataplane state")
	}
}

func TestState_PublishDataplaneConfig_NotAnswered_PublicEntryPoints(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	mockPub := &mockDataplanePublisher{}
	mockPub.setWaitAppliedResult(PublishResult{
		NotAnswered: 1,
	}, nil)
	st.SetDataplanePublisher(mockPub)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- st.Start(ctx)
	}()

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})

	// 1. Wait for Gateway condition to show Programmed=False with reason Pending and count.
	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			return false
		}
		progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return progCond != nil &&
			progCond.Status == metav1.ConditionFalse &&
			progCond.Reason == string(gatewayv1.GatewayReasonPending) &&
			progCond.Message == "1 data plane has not applied the revision"
	})

	// 2. The data plane answers: publisher reports that the data plane applied the revision.
	// No change is made to the Gateway's spec. The existing retry mechanism in dataplaneWorker
	// retries the publish pass and clears the publish error.
	mockPub.setWaitAppliedResult(PublishResult{
		Applied: 1,
	}, nil)

	// 3. Wait for Gateway condition to return to Programmed=True with reason Programmed.
	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			return false
		}
		progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return progCond != nil &&
			progCond.Status == metav1.ConditionTrue &&
			progCond.Reason == string(gatewayv1.GatewayReasonProgrammed)
	})

	// 4. A result with both rejections and an unanswered data plane still reports the rejections.
	mockPub.setWaitAppliedResult(PublishResult{
		Rejections: []DataPlaneRejection{
			{DataPlane: "dp-1", Reason: "unsupported protocol"},
		},
		NotAnswered: 1,
	}, nil)

	// Change the Gateway to trigger a new publish.
	gwUpdated := gw.DeepCopy()
	gwUpdated.Spec.Listeners = append(gwUpdated.Spec.Listeners, gatewayv1.Listener{
		Name:     "http-2",
		Port:     8080,
		Protocol: gatewayv1.HTTPProtocolType,
	})
	st.UpsertGateway(gwUpdated)

	// Wait for Gateway condition to show Programmed=False with the rejection message.
	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			return false
		}
		progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
		return progCond != nil &&
			progCond.Status == metav1.ConditionFalse &&
			progCond.Reason == string(gatewayv1.GatewayReasonPending) &&
			progCond.Message == "dp-1: unsupported protocol"
	})

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}

type retryTestPublisher struct {
	mu                sync.Mutex
	failCount         int
	failKey           *types.NamespacedName
	failDeletionCount int
	attemptTimes      []time.Time
	attemptsByKey     map[types.NamespacedName]int
	deletionsByKey    map[types.NamespacedName]int
	published         map[types.NamespacedName]*DataplaneConfig
}

func (m *retryTestPublisher) PublishDataplaneConfig(ctx context.Context, gw *gatewayv1.Gateway, config *DataplaneConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.attemptTimes = append(m.attemptTimes, time.Now())
	var key types.NamespacedName
	if gw != nil {
		key = types.NamespacedName{Namespace: gw.Namespace, Name: gw.Name}
	}
	if m.attemptsByKey == nil {
		m.attemptsByKey = make(map[types.NamespacedName]int)
	}
	m.attemptsByKey[key]++

	if config == nil {
		if m.failDeletionCount > 0 {
			m.failDeletionCount--
			return errors.New("simulated deletion failure")
		}
		if m.deletionsByKey == nil {
			m.deletionsByKey = make(map[types.NamespacedName]int)
		}
		m.deletionsByKey[key]++
		delete(m.published, key)
		return nil
	}

	if m.failKey != nil && *m.failKey != key {
		// Only fail for the specified key
	} else if m.failCount > 0 {
		m.failCount--
		return errors.New("simulated publish failure")
	}
	if m.published == nil {
		m.published = make(map[types.NamespacedName]*DataplaneConfig)
	}
	m.published[key] = config
	return nil
}

func (m *retryTestPublisher) WaitApplied(ctx context.Context, gateway *gatewayv1.Gateway, revision string) (PublishResult, error) {
	return PublishResult{
		Applied: 1,
	}, nil
}

func (m *retryTestPublisher) getPublished(key types.NamespacedName) *DataplaneConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.published[key]
}

func (m *retryTestPublisher) attempts() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.attemptTimes)
}

func (m *retryTestPublisher) attemptsFor(key types.NamespacedName) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.attemptsByKey[key]
}

func (m *retryTestPublisher) deletionsFor(key types.NamespacedName) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.deletionsByKey[key]
}

func (m *retryTestPublisher) getAttemptTimes() []time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	res := make([]time.Time, len(m.attemptTimes))
	copy(res, m.attemptTimes)
	return res
}

func TestState_PublishDataplaneConfig_RetryOnFailure(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	mockPub := &retryTestPublisher{
		failCount: 1,
	}
	st.SetDataplanePublisher(mockPub)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- st.Start(ctx)
	}()

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})

	// Wait for retry to publish without any other event.
	pollUntil(t, 2*time.Second, func() bool {
		return mockPub.getPublished(gwKey) != nil
	})

	published := mockPub.getPublished(gwKey)
	if published == nil {
		t.Fatalf("expected config to be published on retry with no other event")
	}
	if published.GatewayName != gwKey {
		t.Errorf("expected GatewayName %v, got %v", gwKey, published.GatewayName)
	}
	if mockPub.attempts() != 2 {
		t.Errorf("expected exactly 2 publish attempts (1 initial failure + 1 retry), got %d", mockPub.attempts())
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}

func TestState_PublishDataplaneConfig_RepeatedFailuresBackoff(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	mockPub := &retryTestPublisher{
		failCount: 100, // always fail
	}
	st.SetDataplanePublisher(mockPub)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- st.Start(ctx)
	}()

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})

	// Wait for at least 4 publish attempts without any other events.
	pollUntil(t, 2*time.Second, func() bool {
		return mockPub.attempts() >= 4
	})

	times := mockPub.getAttemptTimes()
	if len(times) < 4 {
		t.Fatalf("expected at least 4 attempts, got %d", len(times))
	}

	d1 := times[1].Sub(times[0])
	d2 := times[2].Sub(times[1])
	d3 := times[3].Sub(times[2])

	// Expected nominal backoffs are 5ms, 10ms, 20ms from DefaultTypedControllerRateLimiter.
	// Verify intervals are non-spinning; lower bounds rise with each attempt.
	if d1 < 3*time.Millisecond {
		t.Errorf("expected d1 >= 3ms (not spinning), got %v", d1)
	}
	if d2 < 6*time.Millisecond {
		t.Errorf("expected d2 >= 6ms (not spinning), got %v", d2)
	}
	if d3 < 12*time.Millisecond {
		t.Errorf("expected d3 >= 12ms (not spinning), got %v", d3)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}

func TestState_PublishDataplaneConfig_UnrelatedChangesDoNotRetryFailingKey(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	gwKeyA := types.NamespacedName{Namespace: "default", Name: "my-gw-a"}
	mockPub := &retryTestPublisher{
		failKey:   &gwKeyA,
		failCount: 1000, // keep failing while the changes happen
	}
	st.SetDataplanePublisher(mockPub)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- st.Start(ctx)
	}()

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gwA := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw-a"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gwA)
	st.SetGatewayAddresses(gwKeyA, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})

	// Wait until gw-a has made about six attempts, so that its next retry is
	// more than 150 milliseconds away (5ms -> 10ms -> 20ms -> 40ms -> 80ms -> 160ms).
	pollUntil(t, 2*time.Second, func() bool {
		return mockPub.attemptsFor(gwKeyA) >= 6
	})

	attemptsBefore := mockPub.attemptsFor(gwKeyA)

	// Make an unrelated Gateway change and call Recompute() directly 20 times.
	gwB := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default",
			Name:      "my-gw-b",
		},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 8080, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}
	st.UpsertGateway(gwB)

	for i := range 20 {
		gwB.Annotations = map[string]string{"change": fmt.Sprintf("%d", i)}
		st.UpsertGateway(gwB)
		st.Recompute()
	}

	attemptsAfter := mockPub.attemptsFor(gwKeyA)
	if attemptsAfter != attemptsBefore {
		t.Errorf("expected failing key to make no further attempts during unrelated recomputes, got %d attempts (was %d)", attemptsAfter, attemptsBefore)
	}

	// Now let gw-a succeed and assert that the config arrives.
	mockPub.mu.Lock()
	mockPub.failCount = 0
	mockPub.mu.Unlock()

	pollUntil(t, 2*time.Second, func() bool {
		return mockPub.getPublished(gwKeyA) != nil
	})

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}

func TestState_SetDataplanePublisher_EnqueuesExistingConfigs(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- st.Start(ctx)
	}()

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})

	// Wait for the state to perform the initial recompute with the Gateway config.
	pollUntil(t, 2*time.Second, func() bool {
		_, ok := st.GetDesiredGatewayStatus(gwKey)
		return ok
	})

	// Set publisher after the initial recompute. It must receive the existing Gateway config.
	mockPub := &retryTestPublisher{}
	st.SetDataplanePublisher(mockPub)

	pollUntil(t, 2*time.Second, func() bool {
		return mockPub.getPublished(gwKey) != nil
	})

	published := mockPub.getPublished(gwKey)
	if published == nil {
		t.Fatalf("expected existing config to be published when publisher is set")
	}
	if published.GatewayName != gwKey {
		t.Errorf("expected GatewayName %v, got %v", gwKey, published.GatewayName)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}

func TestState_PublishDataplaneConfig_RetryCancelledOnGatewayDelete(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	mockPub := &retryTestPublisher{
		failCount: 100, // always fail
	}
	st.SetDataplanePublisher(mockPub)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- st.Start(ctx)
	}()

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})

	// Wait for first failure
	pollUntil(t, 2*time.Second, func() bool {
		return mockPub.attempts() >= 1
	})

	// Delete Gateway
	st.DeleteGateway(gwKey)

	// Poll until the attempt count stays unchanged over a window longer than the next scheduled retry.
	const stableWindow = 50 * time.Millisecond
	deadline := time.Now().Add(2 * time.Second)
	lastCount := mockPub.attempts()
	lastChange := time.Now()
	for time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
		curCount := mockPub.attempts()
		if curCount != lastCount {
			lastCount = curCount
			lastChange = time.Now()
		} else if time.Since(lastChange) >= stableWindow {
			break
		}
	}
	if time.Since(lastChange) < stableWindow {
		t.Fatalf("attempts count never stabilized after Gateway deletion")
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}

func TestState_PublishDataplaneConfig_FailedDeletionRetried(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	mockPub := &retryTestPublisher{
		failCount: 0,
	}
	st.SetDataplanePublisher(mockPub)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- st.Start(ctx)
	}()

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})

	// Wait for successful initial publish
	pollUntil(t, 2*time.Second, func() bool {
		return mockPub.getPublished(gwKey) != nil
	})

	// Configure publisher to fail deletion once
	mockPub.mu.Lock()
	mockPub.failDeletionCount = 1
	mockPub.mu.Unlock()

	// Delete Gateway
	st.DeleteGateway(gwKey)

	// Wait for deletion to be retried and succeed
	pollUntil(t, 2*time.Second, func() bool {
		return mockPub.deletionsFor(gwKey) >= 1
	})

	if got := mockPub.deletionsFor(gwKey); got != 1 {
		t.Errorf("expected exactly 1 successful deletion, got %d", got)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}

type countingProxyUpdater struct {
	mu          sync.Mutex
	updateCount int
}

func (c *countingProxyUpdater) UpdateConfig(listeners []InternalListener, routes []InternalRoute) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.updateCount++
	return nil
}

func (c *countingProxyUpdater) UpdateCertificates(certs map[string]*tls.Certificate, defaultCert *tls.Certificate) {
}

func (c *countingProxyUpdater) UpdateChallenges(challenges []HTTP01Challenge) {
}

func (c *countingProxyUpdater) Count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.updateCount
}

func recomputeCount(st *State) uint64 {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.recomputes
}

func pollUntil(t *testing.T, timeout time.Duration, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	if !condition() {
		t.Fatalf("condition not met within %v", timeout)
	}
}

func TestState_SetSyncedDoesNotRecomputeDirectly(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")
	st.SetSynced(false)

	if recomputeCount(st) != 0 {
		t.Fatalf("expected 0 recomputes initially, got %d", recomputeCount(st))
	}

	st.SetSynced(true)
	if recomputeCount(st) != 0 {
		t.Fatalf("expected SetSynced(true) to not trigger recompute directly, got %d", recomputeCount(st))
	}

	st.Recompute()
	if recomputeCount(st) != 1 {
		t.Fatalf("expected Recompute() to perform exactly 1 recompute, got %d", recomputeCount(st))
	}
}

func TestState_StartInitialRecomputeOnce(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")
	st.SetSynced(false)

	updater := &countingProxyUpdater{}
	st.SetProxy(updater)

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}
	st.UpsertGatewayClass(gc)
	st.UpsertGateway(gw)

	if recomputeCount(st) != 0 {
		t.Fatalf("expected 0 recomputes before Start, got %d", recomputeCount(st))
	}
	if updater.Count() != 0 {
		t.Fatalf("expected 0 proxy updates before Start, got %d", updater.Count())
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- st.Start(ctx)
	}()

	// Poll until the initial recompute has completed.
	pollUntil(t, 2*time.Second, func() bool {
		return recomputeCount(st) >= 1
	})

	// Verify that the recompute count remains exactly 1 over a short window (no duplicate initial recompute).
	time.Sleep(30 * time.Millisecond)
	if got := recomputeCount(st); got != 1 {
		t.Fatalf("expected initial recompute to run exactly 1 time, got %d", got)
	}

	// Verify that only one proxy push reaches the data plane at startup.
	if got := updater.Count(); got != 1 {
		t.Fatalf("expected initial proxy update to run exactly 1 time, got %d", got)
	}

	// Mutate state while running; should trigger a coalesced recompute via notification channel.
	st.UpsertNamespace(&corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "new-ns"},
	})

	// Poll for the second recompute after mutation.
	pollUntil(t, 2*time.Second, func() bool {
		return recomputeCount(st) >= 2
	})

	time.Sleep(30 * time.Millisecond)
	if got := recomputeCount(st); got != 2 {
		t.Fatalf("expected 2 recomputes after mutation while running, got %d", got)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}

func findCondition(conditions []metav1.Condition, condType string) *metav1.Condition {
	for i := range conditions {
		if conditions[i].Type == condType {
			return &conditions[i]
		}
	}
	return nil
}

func TestState_GatewayAddresses_UnsupportedType(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	st.UpsertGatewayClass(gc)

	// Case 1: Provider supports IPAddress, but Gateway requests test/fake-invalid-type
	st.SetSupportedAddressTypes([]gatewayv1.AddressType{gatewayv1.IPAddressType})

	invalidType := gatewayv1.AddressType("test/fake-invalid-type")
	gwKey := types.NamespacedName{Namespace: "default", Name: "gw-invalid"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw-invalid"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Addresses: []gatewayv1.GatewaySpecAddress{
				{Type: &invalidType, Value: "fake address"},
			},
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}
	st.UpsertGateway(gw)
	st.Recompute()

	status, ok := st.GetDesiredGatewayStatus(gwKey)
	if !ok {
		t.Fatalf("expected desired status for gateway")
	}
	acceptedCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionAccepted))
	if acceptedCond == nil || acceptedCond.Status != metav1.ConditionFalse || acceptedCond.Reason != string(gatewayv1.GatewayReasonUnsupportedAddress) {
		t.Errorf("expected Accepted=False Reason=UnsupportedAddress, got %+v", acceptedCond)
	}
	progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	if progCond == nil || progCond.Status != metav1.ConditionFalse || progCond.Reason != string(gatewayv1.GatewayReasonInvalid) {
		t.Errorf("expected Programmed=False Reason=Invalid when not accepted, got %+v", progCond)
	}
	if len(status.Addresses) != 0 {
		t.Errorf("expected no status addresses when address type is unsupported, got %+v", status.Addresses)
	}

	// Case 2: When provider declares NO supported types (default absent), any spec.addresses entry is UnsupportedAddress
	st2 := NewState()
	st2.SetControllerName("example.net/gateway-controller")
	st2.UpsertGatewayClass(gc)

	gwKey2 := types.NamespacedName{Namespace: "default", Name: "gw-default-none"}
	gw2 := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw-default-none"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Addresses: []gatewayv1.GatewaySpecAddress{
				{Type: Ptr(gatewayv1.IPAddressType), Value: "192.0.2.1"},
			},
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}
	st2.UpsertGateway(gw2)
	st2.Recompute()

	status2, ok := st2.GetDesiredGatewayStatus(gwKey2)
	if !ok {
		t.Fatalf("expected desired status for gateway")
	}
	acceptedCond2 := findCondition(status2.Conditions, string(gatewayv1.GatewayConditionAccepted))
	if acceptedCond2 == nil || acceptedCond2.Status != metav1.ConditionFalse || acceptedCond2.Reason != string(gatewayv1.GatewayReasonUnsupportedAddress) {
		t.Errorf("expected Accepted=False Reason=UnsupportedAddress with default absent types, got %+v", acceptedCond2)
	}
}

func TestState_GatewayAddresses_AddressNotUsable(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")
	st.SetSupportedAddressTypes([]gatewayv1.AddressType{gatewayv1.IPAddressType})

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	st.UpsertGatewayClass(gc)

	gwKey := types.NamespacedName{Namespace: "default", Name: "gw-unusable"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw-unusable"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Addresses: []gatewayv1.GatewaySpecAddress{
				{Type: Ptr(gatewayv1.IPAddressType), Value: "192.0.2.1"},
			},
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}
	st.UpsertGateway(gw)

	// Provider reports AddressNotUsable not-serving error
	notUsableMsg := "Requested address 192.0.2.1 could not be bound to Service"
	st.SetGatewayAddresses(gwKey, nil)
	st.SetGatewayProvisioningErrors(gwKey, nil, &ConditionError{
		Type:    string(gatewayv1.GatewayConditionProgrammed),
		Reason:  string(gatewayv1.GatewayReasonAddressNotUsable),
		Message: notUsableMsg,
	})
	st.Recompute()

	status, ok := st.GetDesiredGatewayStatus(gwKey)
	if !ok {
		t.Fatalf("expected desired status for gateway")
	}
	acceptedCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionAccepted))
	if acceptedCond == nil || acceptedCond.Status != metav1.ConditionTrue || acceptedCond.Reason != string(gatewayv1.GatewayReasonAccepted) {
		t.Errorf("expected Accepted=True Reason=Accepted, got %+v", acceptedCond)
	}
	progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	if progCond == nil || progCond.Status != metav1.ConditionFalse || progCond.Reason != string(gatewayv1.GatewayReasonAddressNotUsable) || progCond.Message != notUsableMsg {
		t.Errorf("expected Programmed=False Reason=AddressNotUsable Message=%q, got %+v", notUsableMsg, progCond)
	}
	if len(status.Addresses) != 0 {
		t.Errorf("expected no status addresses when address is not usable, got %+v", status.Addresses)
	}
}

func TestState_GatewayAddresses_BoundProgrammed(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")
	st.SetSupportedAddressTypes([]gatewayv1.AddressType{gatewayv1.IPAddressType})

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	st.UpsertGatewayClass(gc)

	gwKey := types.NamespacedName{Namespace: "default", Name: "gw-bound"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw-bound"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Addresses: []gatewayv1.GatewaySpecAddress{
				{Type: Ptr(gatewayv1.IPAddressType), Value: "192.0.2.1"},
			},
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}
	st.UpsertGateway(gw)

	// Provider reports bound address, also includes another unrelated address to test filtering
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{
		{Type: Ptr(gatewayv1.IPAddressType), Value: "192.0.2.1"},
		{Type: Ptr(gatewayv1.IPAddressType), Value: "10.0.0.99"},
	})
	st.Recompute()

	status, ok := st.GetDesiredGatewayStatus(gwKey)
	if !ok {
		t.Fatalf("expected desired status for gateway")
	}
	acceptedCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionAccepted))
	if acceptedCond == nil || acceptedCond.Status != metav1.ConditionTrue {
		t.Errorf("expected Accepted=True, got %+v", acceptedCond)
	}
	progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	if progCond == nil || progCond.Status != metav1.ConditionTrue || progCond.Reason != string(gatewayv1.GatewayReasonProgrammed) {
		t.Errorf("expected Programmed=True Reason=Programmed, got %+v", progCond)
	}
	// Status addresses should contain exactly the requested bound address, nothing else
	if len(status.Addresses) != 1 {
		t.Fatalf("expected exactly 1 status address, got %d: %+v", len(status.Addresses), status.Addresses)
	}
	if status.Addresses[0].Value != "192.0.2.1" || *status.Addresses[0].Type != gatewayv1.IPAddressType {
		t.Errorf("expected status address 192.0.2.1 (IPAddress), got %+v", status.Addresses[0])
	}
}

func TestState_GatewayAddresses_EmptyValueNormalAllocation(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")
	st.SetSupportedAddressTypes([]gatewayv1.AddressType{gatewayv1.IPAddressType})

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	st.UpsertGatewayClass(gc)

	gwKey := types.NamespacedName{Namespace: "default", Name: "gw-empty-val"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw-empty-val"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Addresses: []gatewayv1.GatewaySpecAddress{
				{Type: Ptr(gatewayv1.IPAddressType), Value: ""},
			},
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}
	st.UpsertGateway(gw)

	// Normal dynamic allocation assigns an IP
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{
		{Type: Ptr(gatewayv1.IPAddressType), Value: "10.0.0.5"},
	})
	st.Recompute()

	status, ok := st.GetDesiredGatewayStatus(gwKey)
	if !ok {
		t.Fatalf("expected desired status for gateway")
	}
	acceptedCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionAccepted))
	if acceptedCond == nil || acceptedCond.Status != metav1.ConditionTrue {
		t.Errorf("expected Accepted=True, got %+v", acceptedCond)
	}
	progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	if progCond == nil || progCond.Status != metav1.ConditionTrue || progCond.Reason != string(gatewayv1.GatewayReasonProgrammed) {
		t.Errorf("expected Programmed=True Reason=Programmed, got %+v", progCond)
	}
	if len(status.Addresses) != 1 || status.Addresses[0].Value != "10.0.0.5" {
		t.Errorf("expected status address 10.0.0.5, got %+v", status.Addresses)
	}
}

func TestState_GatewayAddresses_Routability(t *testing.T) {
	newState := func(supportedRoutabilities []gatewayv1.GatewayAddressRoutabilityType) *State {
		st := NewState()
		st.SetControllerName("example.net/gateway-controller")
		st.SetSupportedAddressTypes([]gatewayv1.AddressType{gatewayv1.IPAddressType, gatewayv1.HostnameAddressType})
		st.SetSupportedAddressRoutabilities(supportedRoutabilities)
		st.UpsertGatewayClass(&gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
			Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
		})
		return st
	}

	makeGW := func(name string, addrs []gatewayv1.GatewaySpecAddress) *gatewayv1.Gateway {
		return &gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "my-class",
				Addresses:        addrs,
				Listeners:        []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}},
			},
		}
	}

	t.Run("empty routability preserves existing behavior", func(t *testing.T) {
		st := newState([]gatewayv1.GatewayAddressRoutabilityType{gatewayv1.GatewayAddressRoutabilityCluster})
		gw := makeGW("gw-default", []gatewayv1.GatewaySpecAddress{{Type: Ptr(gatewayv1.IPAddressType), Value: "192.0.2.1"}})
		gwKey := types.NamespacedName{Namespace: "default", Name: gw.Name}
		st.UpsertGateway(gw)
		st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{Type: Ptr(gatewayv1.IPAddressType), Value: "192.0.2.1"}})
		st.Recompute()

		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			t.Fatalf("expected desired status")
		}
		if c := findCondition(status.Conditions, string(gatewayv1.GatewayConditionAccepted)); c == nil || c.Status != metav1.ConditionTrue {
			t.Errorf("expected Accepted=True, got %+v", c)
		}
		if len(status.Addresses) != 1 || status.Addresses[0].Value != "192.0.2.1" || status.Addresses[0].Routability != nil {
			t.Errorf("expected 192.0.2.1 with nil routability, got %+v", status.Addresses)
		}
	})

	t.Run("Cluster routability dynamic and static preserve status routability", func(t *testing.T) {
		for _, val := range []string{"", "10.96.0.42"} {
			st := newState([]gatewayv1.GatewayAddressRoutabilityType{gatewayv1.GatewayAddressRoutabilityCluster})
			gw := makeGW("gw-cluster", []gatewayv1.GatewaySpecAddress{{
				Type:        Ptr(gatewayv1.IPAddressType),
				Value:       val,
				Routability: gatewayv1.GatewayAddressRoutabilityCluster,
			}})
			gwKey := types.NamespacedName{Namespace: "default", Name: gw.Name}
			st.UpsertGateway(gw)
			st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{
				Type:        Ptr(gatewayv1.IPAddressType),
				Value:       "10.96.0.42",
				Routability: Ptr(gatewayv1.GatewayAddressRoutabilityCluster),
			}})
			st.Recompute()

			status, ok := st.GetDesiredGatewayStatus(gwKey)
			if !ok {
				t.Fatalf("expected desired status")
			}
			if c := findCondition(status.Conditions, string(gatewayv1.GatewayConditionAccepted)); c == nil || c.Status != metav1.ConditionTrue {
				t.Errorf("val=%q: expected Accepted=True, got %+v", val, c)
			}
			if c := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed)); c == nil || c.Status != metav1.ConditionTrue {
				t.Errorf("val=%q: expected Programmed=True, got %+v", val, c)
			}
			if len(status.Addresses) != 1 || status.Addresses[0].Value != "10.96.0.42" || ValueOf(status.Addresses[0].Routability) != gatewayv1.GatewayAddressRoutabilityCluster {
				t.Errorf("val=%q: expected Cluster routability address 10.96.0.42, got %+v", val, status.Addresses)
			}
		}
	})

	t.Run("unknown routability rejected with Accepted=False UnsupportedAddress", func(t *testing.T) {
		st := newState([]gatewayv1.GatewayAddressRoutabilityType{gatewayv1.GatewayAddressRoutabilityCluster})
		gw := makeGW("gw-unknown", []gatewayv1.GatewaySpecAddress{{
			Type:        Ptr(gatewayv1.IPAddressType),
			Routability: gatewayv1.GatewayAddressRoutabilityType("example.com/vpc"),
		}})
		gwKey := types.NamespacedName{Namespace: "default", Name: gw.Name}
		st.UpsertGateway(gw)
		st.Recompute()

		status, ok := st.GetDesiredGatewayStatus(gwKey)
		if !ok {
			t.Fatalf("expected desired status")
		}
		if c := findCondition(status.Conditions, string(gatewayv1.GatewayConditionAccepted)); c == nil || c.Status != metav1.ConditionFalse || c.Reason != string(gatewayv1.GatewayReasonUnsupportedAddress) {
			t.Errorf("expected Accepted=False Reason=UnsupportedAddress, got %+v", c)
		}
		if c := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed)); c == nil || c.Status != metav1.ConditionFalse || c.Reason != string(gatewayv1.GatewayReasonInvalid) {
			t.Errorf("expected Programmed=False Reason=Invalid, got %+v", c)
		}
	})

	t.Run("Cluster routability rejected when provider does not support it or with Hostname", func(t *testing.T) {
		cases := []struct {
			name      string
			supported []gatewayv1.GatewayAddressRoutabilityType
			addr      gatewayv1.GatewaySpecAddress
		}{
			{
				name:      "provider without Cluster support",
				supported: nil,
				addr:      gatewayv1.GatewaySpecAddress{Type: Ptr(gatewayv1.IPAddressType), Routability: gatewayv1.GatewayAddressRoutabilityCluster},
			},
			{
				name:      "Hostname with Cluster routability",
				supported: []gatewayv1.GatewayAddressRoutabilityType{gatewayv1.GatewayAddressRoutabilityCluster},
				addr:      gatewayv1.GatewaySpecAddress{Type: Ptr(gatewayv1.HostnameAddressType), Routability: gatewayv1.GatewayAddressRoutabilityCluster},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				st := newState(tc.supported)
				gw := makeGW("gw-reject", []gatewayv1.GatewaySpecAddress{tc.addr})
				gwKey := types.NamespacedName{Namespace: "default", Name: gw.Name}
				st.UpsertGateway(gw)
				st.Recompute()

				status, ok := st.GetDesiredGatewayStatus(gwKey)
				if !ok {
					t.Fatalf("expected desired status")
				}
				if c := findCondition(status.Conditions, string(gatewayv1.GatewayConditionAccepted)); c == nil || c.Status != metav1.ConditionFalse || c.Reason != string(gatewayv1.GatewayReasonUnsupportedAddress) {
					t.Errorf("expected Accepted=False Reason=UnsupportedAddress, got %+v", c)
				}
			})
		}
	})
}

func TestState_GatewayAddresses_NoSpecAddresses(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	st.UpsertGatewayClass(gc)

	gwKey := types.NamespacedName{Namespace: "default", Name: "gw-no-spec-addrs"}
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw-no-spec-addrs"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}
	st.UpsertGateway(gw)

	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{
		{Type: Ptr(gatewayv1.IPAddressType), Value: "10.0.0.1"},
	})
	st.Recompute()

	status, ok := st.GetDesiredGatewayStatus(gwKey)
	if !ok {
		t.Fatalf("expected desired status for gateway")
	}
	acceptedCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionAccepted))
	if acceptedCond == nil || acceptedCond.Status != metav1.ConditionTrue {
		t.Errorf("expected Accepted=True, got %+v", acceptedCond)
	}
	progCond := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	if progCond == nil || progCond.Status != metav1.ConditionTrue || progCond.Reason != string(gatewayv1.GatewayReasonProgrammed) {
		t.Errorf("expected Programmed=True Reason=Programmed, got %+v", progCond)
	}
	if len(status.Addresses) != 1 || status.Addresses[0].Value != "10.0.0.1" {
		t.Errorf("expected status address 10.0.0.1, got %+v", status.Addresses)
	}
}

func TestState_GatewayCRDBundleVersionEnqueuesGatewayClass(t *testing.T) {
	st := NewState()
	st.SetControllerName("test-controller")

	qGC := newTestQueue()
	ctx := t.Context()
	_ = st.GatewayClassSource().Start(ctx, qGC)

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "test-gc", Generation: 1},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "test-controller"},
	}
	st.UpsertGatewayClass(gc)
	st.Recompute()

	// Initial reconcile without bundle version has Accepted=True, but no SupportedVersion condition
	qGC.drain()
	status, ok := st.GetDesiredGatewayClassStatus(types.NamespacedName{Name: "test-gc"})
	if !ok {
		t.Fatalf("expected desired GatewayClassStatus to be present")
	}
	if findCondition(status.Conditions, string(gatewayv1.GatewayClassConditionStatusSupportedVersion)) != nil {
		t.Fatalf("expected SupportedVersion condition to be absent before bundle version is set")
	}

	// Setting bundle version and recomputing adds SupportedVersion to outputs and enqueues GatewayClass
	bundleVersion := gatewayconsts.BundleVersion
	st.SetGatewayCRDBundleVersion(&bundleVersion)
	st.Recompute()

	enqueued := qGC.drain()
	if len(enqueued) != 1 || enqueued[0].Name != "test-gc" {
		t.Errorf("expected GatewayClass test-gc to be enqueued, got %v", enqueued)
	}

	status, ok = st.GetDesiredGatewayClassStatus(types.NamespacedName{Name: "test-gc"})
	if !ok {
		t.Fatalf("expected desired GatewayClassStatus to be present after recompute")
	}
	cond := findCondition(status.Conditions, string(gatewayv1.GatewayClassConditionStatusSupportedVersion))
	if cond == nil {
		t.Fatalf("expected SupportedVersion condition to be present after recompute, got nil")
	}
	if cond.Status != metav1.ConditionTrue || cond.Reason != string(gatewayv1.GatewayClassReasonSupportedVersion) {
		t.Errorf("expected SupportedVersion=True/SupportedVersion, got %+v", cond)
	}

	// Setting previous minor bundle version (N-1) keeps SupportedVersion=True
	compiledV, err := version.ParseSemantic(gatewayconsts.BundleVersion)
	if err != nil {
		t.Fatalf("failed to parse compiled bundle version %q: %v", gatewayconsts.BundleVersion, err)
	}
	prevMinor := fmt.Sprintf("v%d.%d.0", compiledV.Major(), compiledV.Minor()-1)
	st.SetGatewayCRDBundleVersion(&prevMinor)
	st.Recompute()

	status, ok = st.GetDesiredGatewayClassStatus(types.NamespacedName{Name: "test-gc"})
	if !ok {
		t.Fatalf("expected desired GatewayClassStatus to be present")
	}
	cond = findCondition(status.Conditions, string(gatewayv1.GatewayClassConditionStatusSupportedVersion))
	if cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != string(gatewayv1.GatewayClassReasonSupportedVersion) {
		t.Errorf("expected SupportedVersion=True/SupportedVersion for previous minor, got %+v", cond)
	}

	// Changing to mismatched bundle version (N-2) updates status and enqueues GatewayClass again
	mismatched := fmt.Sprintf("v%d.%d.0", compiledV.Major(), compiledV.Minor()-2)
	st.SetGatewayCRDBundleVersion(&mismatched)
	st.Recompute()

	enqueued = qGC.drain()
	if len(enqueued) != 1 || enqueued[0].Name != "test-gc" {
		t.Errorf("expected GatewayClass test-gc to be enqueued on version mismatch change, got %v", enqueued)
	}

	status, _ = st.GetDesiredGatewayClassStatus(types.NamespacedName{Name: "test-gc"})
	cond = findCondition(status.Conditions, string(gatewayv1.GatewayClassConditionStatusSupportedVersion))
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != string(gatewayv1.GatewayClassReasonUnsupportedVersion) {
		t.Errorf("expected SupportedVersion=False/UnsupportedVersion, got %+v", cond)
	}
}

func TestState_GatewayState_AddressesReadinessErrorsLifecycle(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	gwKey := types.NamespacedName{Namespace: "default", Name: "my-gw"}

	// 1. Setting addresses and errors for a non-existent Gateway is safely ignored.
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})
	st.SetGatewayProvisioningErrors(gwKey, errors.New("some-err"), &ConditionError{
		Type:    string(gatewayv1.GatewayConditionProgrammed),
		Reason:  string(gatewayv1.GatewayReasonPending),
		Message: "not serving",
	})

	st.mu.RLock()
	_, exists := st.gateways[gwKey]
	st.mu.RUnlock()
	if exists {
		t.Fatalf("expected non-existent Gateway not to be created in gateways")
	}
	if addrs := st.GetGatewayAddresses(); len(addrs) != 0 {
		t.Fatalf("expected no addresses for non-existent Gateway, got: %v", addrs)
	}

	// 2. Upsert Gateway and populate addresses and provisioning errors.
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}
	notServingErr := &ConditionError{
		Type:    string(gatewayv1.GatewayConditionProgrammed),
		Reason:  string(gatewayv1.GatewayReasonPending),
		Message: "waiting for deployment",
	}
	st.UpsertGateway(gw)
	st.SetGatewayAddresses(gwKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})
	st.SetGatewayProvisioningErrors(gwKey, errors.New("test provisioning error"), notServingErr)

	st.mu.RLock()
	gwState := st.gateways[gwKey]
	if gwState == nil {
		st.mu.RUnlock()
		t.Fatalf("expected Gateway to exist in gateways")
	}
	if len(gwState.addresses) != 1 || gwState.addresses[0].Value != "192.0.2.1" {
		t.Errorf("expected addresses to be stored on GatewayState, got: %+v", gwState.addresses)
	}
	if gwState.provisioningErrors.notServing == nil || *gwState.provisioningErrors.notServing != *notServingErr {
		t.Errorf("expected notServing error to be stored on GatewayState, got: %+v", gwState.provisioningErrors.notServing)
	}
	if gwState.provisioningErrors.addressProvider == nil || gwState.provisioningErrors.addressProvider.Error() != "test provisioning error" {
		t.Errorf("expected provisioning error to be stored on GatewayState, got: %+v", gwState.provisioningErrors)
	}
	st.mu.RUnlock()

	// 3. Updating Gateway spec preserves addresses and provisioning errors.
	gwUpdated := gw.DeepCopy()
	gwUpdated.Spec.Listeners[0].Port = 8080
	st.UpsertGateway(gwUpdated)

	st.mu.RLock()
	gwStateUpdated := st.gateways[gwKey]
	if gwStateUpdated == nil {
		st.mu.RUnlock()
		t.Fatalf("expected Gateway to exist in gateways after spec update")
	}
	if len(gwStateUpdated.addresses) != 1 || gwStateUpdated.addresses[0].Value != "192.0.2.1" {
		t.Errorf("expected addresses to be preserved after spec update, got: %+v", gwStateUpdated.addresses)
	}
	if gwStateUpdated.provisioningErrors.notServing == nil || *gwStateUpdated.provisioningErrors.notServing != *notServingErr {
		t.Errorf("expected notServing error to be preserved after spec update, got: %+v", gwStateUpdated.provisioningErrors.notServing)
	}
	if gwStateUpdated.provisioningErrors.addressProvider == nil || gwStateUpdated.provisioningErrors.addressProvider.Error() != "test provisioning error" {
		t.Errorf("expected provisioning error to be preserved after spec update, got: %+v", gwStateUpdated.provisioningErrors)
	}
	st.mu.RUnlock()

	// 4. Deleting Gateway removes GatewayState and all its stored fields.
	st.DeleteGateway(gwKey)

	st.mu.RLock()
	_, existsAfterDelete := st.gateways[gwKey]
	st.mu.RUnlock()
	if existsAfterDelete {
		t.Errorf("expected Gateway to be removed from gateways after delete")
	}
	if addrs := st.GetGatewayAddresses(); len(addrs) != 0 {
		t.Errorf("expected GetGatewayAddresses to be empty after delete, got: %v", addrs)
	}
}

func TestState_BackendTLSPolicy_PortAddedClearsCondition(t *testing.T) {
	st := NewState()
	st.SetControllerName("test-controller")

	certPEM, _ := generateTestCertPEM(t, "example.com")
	st.UpsertConfigMap(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "valid-ca"},
		Data:       map[string]string{ConfigMapCACertKey: string(certPEM)},
	})

	gc := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "reference-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "test-controller"},
	}
	st.UpsertGatewayClass(gc)

	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "default"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "reference-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}
	st.UpsertGateway(gw)

	route := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "route", Namespace: "default"},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{
				ParentRefs: []gatewayv1.ParentReference{{Name: "gw"}},
			},
			Rules: []gatewayv1.HTTPRouteRule{
				{
					BackendRefs: []gatewayv1.HTTPBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: "backend",
								},
							},
						},
					},
				},
			},
		},
	}
	st.UpsertHTTPRoute(route)

	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "backend"},
		Spec: corev1.ServiceSpec{
			Ports: []corev1.ServicePort{
				{Name: "http", Port: 80},
			},
		},
	}
	st.UpsertService(svc)

	missingSection := gatewayv1.SectionName("https")
	policyKey := types.NamespacedName{Namespace: "default", Name: "policy"}
	policy := &gatewayv1.BackendTLSPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "policy", Namespace: "default", Generation: 1},
		Spec: gatewayv1.BackendTLSPolicySpec{
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
				{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
						Group: "",
						Kind:  "Service",
						Name:  "backend",
					},
					SectionName: &missingSection,
				},
			},
			Validation: gatewayv1.BackendTLSPolicyValidation{
				Hostname: "backend.example.com",
				CACertificateRefs: []gatewayv1.LocalObjectReference{
					{Group: "", Kind: "ConfigMap", Name: "valid-ca"},
				},
			},
		},
	}
	st.UpsertBackendTLSPolicy(policy)

	qPolicy := newTestQueue()
	if err := st.BackendTLSPolicySource().Start(t.Context(), qPolicy); err != nil {
		t.Fatalf("failed to start BackendTLSPolicy source: %v", err)
	}

	st.Recompute()

	status, ok := st.GetDesiredBackendTLSPolicyStatus(policyKey)
	if !ok {
		t.Fatalf("expected desired status for policy")
	}
	if len(status.Ancestors) != 1 {
		t.Fatalf("expected 1 ancestor, got %d", len(status.Ancestors))
	}
	refsCond := findCondition(status.Ancestors[0].Conditions, string(gatewayv1.BackendTLSPolicyConditionResolvedRefs))
	if refsCond == nil || refsCond.Status != metav1.ConditionFalse {
		t.Fatalf("expected ResolvedRefs=False before port is added, got %+v", refsCond)
	}
	if refsCond.Reason != string(gatewayv1.PolicyReasonTargetNotFound) {
		t.Errorf("expected ResolvedRefs reason %q, got %q", gatewayv1.PolicyReasonTargetNotFound, refsCond.Reason)
	}
	if !strings.Contains(refsCond.Message, "backend") || !strings.Contains(refsCond.Message, "https") {
		t.Errorf("expected message to mention backend and https, got %q", refsCond.Message)
	}

	// Now add the port to the Service and recompute
	svcWithPort := svc.DeepCopy()
	svcWithPort.Spec.Ports = append(svcWithPort.Spec.Ports, corev1.ServicePort{Name: "https", Port: 443})
	st.UpsertService(svcWithPort)
	st.Recompute()

	status, ok = st.GetDesiredBackendTLSPolicyStatus(policyKey)
	if !ok {
		t.Fatalf("expected desired status for policy after update")
	}
	refsCond = findCondition(status.Ancestors[0].Conditions, string(gatewayv1.BackendTLSPolicyConditionResolvedRefs))
	if refsCond == nil || refsCond.Status != metav1.ConditionTrue {
		t.Fatalf("expected ResolvedRefs=True after port is added, got %+v", refsCond)
	}
	if refsCond.Reason != string(gatewayv1.BackendTLSPolicyReasonResolvedRefs) {
		t.Errorf("expected ResolvedRefs reason %q, got %q", gatewayv1.BackendTLSPolicyReasonResolvedRefs, refsCond.Reason)
	}
	if refsCond.Message != "All references resolved" {
		t.Errorf("expected message 'All references resolved', got %q", refsCond.Message)
	}
}

func newGatewayAndListenerSetFixtures() (*gatewayv1.GatewayClass, *gatewayv1.Gateway, *gatewayv1.ListenerSet) {
	sameNamespace := gatewayv1.NamespacesFromSame
	gatewayClass := &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "my-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "example.net/gateway-controller"},
	}
	gateway := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-gw", Generation: 1},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "my-class",
			Listeners: []gatewayv1.Listener{
				{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
			},
			AllowedListeners: &gatewayv1.AllowedListeners{
				Namespaces: &gatewayv1.ListenerNamespaces{From: &sameNamespace},
			},
		},
	}
	listenerSet := &gatewayv1.ListenerSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "my-ls", Generation: 2},
		Spec: gatewayv1.ListenerSetSpec{
			ParentRef: gatewayv1.ParentGatewayReference{Name: "my-gw"},
			Listeners: []gatewayv1.ListenerEntry{
				{Name: "extra-http", Port: 8080, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}
	return gatewayClass, gateway, listenerSet
}

func TestState_ListenerSetProgrammedFollowsParentGateway_PublishError(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	publishError := errors.New("simulated publish failure")
	mockPublisher := &mockDataplanePublisher{publishErr: publishError}
	st.SetDataplanePublisher(mockPublisher)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	startErrors := make(chan error, 1)
	go func() {
		startErrors <- st.Start(ctx)
	}()

	gatewayClass, gateway, listenerSet := newGatewayAndListenerSetFixtures()
	gatewayKey := types.NamespacedName{Namespace: gateway.Namespace, Name: gateway.Name}
	listenerSetKey := types.NamespacedName{Namespace: listenerSet.Namespace, Name: listenerSet.Name}

	st.UpsertGatewayClass(gatewayClass)
	st.UpsertGateway(gateway)
	st.SetGatewayAddresses(gatewayKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})
	st.UpsertListenerSet(listenerSet)

	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredListenerSetStatus(listenerSetKey)
		if !ok || len(status.Listeners) != 1 {
			return false
		}
		accepted := findCondition(status.Conditions, string(gatewayv1.ListenerSetConditionAccepted))
		programmed := findCondition(status.Conditions, string(gatewayv1.ListenerSetConditionProgrammed))
		listenerProgrammed := findCondition(status.Listeners[0].Conditions, string(gatewayv1.ListenerEntryConditionProgrammed))
		return accepted != nil && accepted.Status == metav1.ConditionTrue &&
			programmed != nil && programmed.Status == metav1.ConditionFalse &&
			programmed.Reason == string(gatewayv1.ListenerSetReasonPending) &&
			strings.Contains(programmed.Message, string(gatewayv1.GatewayReasonPending)) &&
			strings.Contains(programmed.Message, publishError.Error()) &&
			listenerProgrammed != nil && listenerProgrammed.Status == metav1.ConditionFalse &&
			listenerProgrammed.Reason == string(gatewayv1.ListenerEntryReasonPending) &&
			strings.Contains(listenerProgrammed.Message, string(gatewayv1.GatewayReasonPending))
	})

	mockPublisher.mu.Lock()
	mockPublisher.publishErr = nil
	mockPublisher.mu.Unlock()

	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredListenerSetStatus(listenerSetKey)
		if !ok || len(status.Listeners) != 1 {
			return false
		}
		programmed := findCondition(status.Conditions, string(gatewayv1.ListenerSetConditionProgrammed))
		listenerProgrammed := findCondition(status.Listeners[0].Conditions, string(gatewayv1.ListenerEntryConditionProgrammed))
		return programmed != nil && programmed.Status == metav1.ConditionTrue &&
			programmed.Reason == string(gatewayv1.ListenerSetReasonProgrammed) &&
			listenerProgrammed != nil && listenerProgrammed.Status == metav1.ConditionTrue &&
			listenerProgrammed.Reason == string(gatewayv1.ListenerEntryReasonProgrammed)
	})

	cancel()
	if err := <-startErrors; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}

func TestState_ListenerSetProgrammedFollowsParentGateway_NoAddress(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	gatewayClass, gateway, listenerSet := newGatewayAndListenerSetFixtures()
	gatewayKey := types.NamespacedName{Namespace: gateway.Namespace, Name: gateway.Name}
	listenerSetKey := types.NamespacedName{Namespace: listenerSet.Namespace, Name: listenerSet.Name}

	st.UpsertGatewayClass(gatewayClass)
	st.UpsertGateway(gateway)
	st.UpsertListenerSet(listenerSet)
	st.Recompute()

	status, ok := st.GetDesiredListenerSetStatus(listenerSetKey)
	if !ok {
		t.Fatalf("expected desired status for ListenerSet")
	}
	if len(status.Listeners) != 1 {
		t.Fatalf("expected 1 listener status, got %d", len(status.Listeners))
	}
	accepted := findCondition(status.Conditions, string(gatewayv1.ListenerSetConditionAccepted))
	if accepted == nil || accepted.Status != metav1.ConditionTrue {
		t.Fatalf("expected ListenerSet Accepted=True, got %+v", accepted)
	}
	programmed := findCondition(status.Conditions, string(gatewayv1.ListenerSetConditionProgrammed))
	if programmed == nil || programmed.Status != metav1.ConditionFalse ||
		programmed.Reason != string(gatewayv1.ListenerSetReasonPending) ||
		!strings.Contains(programmed.Message, string(gatewayv1.GatewayReasonAddressNotAssigned)) {
		t.Errorf("expected ListenerSet Programmed=False/Pending naming AddressNotAssigned, got %+v", programmed)
	}
	listenerProgrammed := findCondition(status.Listeners[0].Conditions, string(gatewayv1.ListenerEntryConditionProgrammed))
	if listenerProgrammed == nil || listenerProgrammed.Status != metav1.ConditionFalse ||
		listenerProgrammed.Reason != string(gatewayv1.ListenerEntryReasonPending) ||
		!strings.Contains(listenerProgrammed.Message, string(gatewayv1.GatewayReasonAddressNotAssigned)) {
		t.Errorf("expected listener Programmed=False/Pending naming AddressNotAssigned, got %+v", listenerProgrammed)
	}

	st.SetGatewayAddresses(gatewayKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})
	st.Recompute()

	status, ok = st.GetDesiredListenerSetStatus(listenerSetKey)
	if !ok {
		t.Fatalf("expected desired status for ListenerSet after address assignment")
	}
	programmed = findCondition(status.Conditions, string(gatewayv1.ListenerSetConditionProgrammed))
	if programmed == nil || programmed.Status != metav1.ConditionTrue || programmed.Reason != string(gatewayv1.ListenerSetReasonProgrammed) {
		t.Errorf("expected ListenerSet Programmed=True/Programmed after address assignment, got %+v", programmed)
	}
	listenerProgrammed = findCondition(status.Listeners[0].Conditions, string(gatewayv1.ListenerEntryConditionProgrammed))
	if listenerProgrammed == nil || listenerProgrammed.Status != metav1.ConditionTrue || listenerProgrammed.Reason != string(gatewayv1.ListenerEntryReasonProgrammed) {
		t.Errorf("expected listener Programmed=True/Programmed after address assignment, got %+v", listenerProgrammed)
	}
}

func TestState_ListenerSetProgrammedFollowsParentGateway_ReasonMappingAndUnaccepted(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	gatewayClass, gateway, listenerSet := newGatewayAndListenerSetFixtures()
	listenerSet.Spec.Listeners = append(listenerSet.Spec.Listeners, gatewayv1.ListenerEntry{
		Name:     "conflicting-http",
		Port:     80,
		Protocol: gatewayv1.HTTPProtocolType,
	})
	disallowedListenerSet := &gatewayv1.ListenerSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "other-ns", Name: "disallowed-ls", Generation: 1},
		Spec: gatewayv1.ListenerSetSpec{
			ParentRef: gatewayv1.ParentGatewayReference{
				Namespace: Ptr(gatewayv1.Namespace("default")),
				Name:      "my-gw",
			},
			Listeners: []gatewayv1.ListenerEntry{
				{Name: "http", Port: 8081, Protocol: gatewayv1.HTTPProtocolType},
			},
		},
	}

	gatewayKey := types.NamespacedName{Namespace: gateway.Namespace, Name: gateway.Name}
	listenerSetKey := types.NamespacedName{Namespace: listenerSet.Namespace, Name: listenerSet.Name}
	disallowedKey := types.NamespacedName{Namespace: disallowedListenerSet.Namespace, Name: disallowedListenerSet.Name}

	st.UpsertGatewayClass(gatewayClass)
	st.UpsertGateway(gateway)
	st.SetGatewayAddresses(gatewayKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})
	st.SetGatewayProvisioningErrors(gatewayKey, nil, &ConditionError{
		Type:    string(gatewayv1.GatewayConditionProgrammed),
		Reason:  string(gatewayv1.GatewayReasonAddressNotUsable),
		Message: "Requested address cannot be bound",
	})
	st.UpsertListenerSet(listenerSet)
	st.UpsertListenerSet(disallowedListenerSet)
	st.Recompute()

	status, ok := st.GetDesiredListenerSetStatus(listenerSetKey)
	if !ok || len(status.Listeners) != 2 {
		t.Fatalf("expected accepted ListenerSet status with 2 listeners, got ok=%v listeners=%d", ok, len(status.Listeners))
	}
	programmed := findCondition(status.Conditions, string(gatewayv1.ListenerSetConditionProgrammed))
	if programmed == nil || programmed.Status != metav1.ConditionFalse ||
		programmed.Reason != string(gatewayv1.ListenerSetReasonPending) ||
		!strings.Contains(programmed.Message, string(gatewayv1.GatewayReasonAddressNotUsable)) {
		t.Errorf("expected ListenerSet Programmed=False/Pending naming AddressNotUsable, got %+v", programmed)
	}

	validListenerProgrammed := findCondition(status.Listeners[0].Conditions, string(gatewayv1.ListenerEntryConditionProgrammed))
	if validListenerProgrammed == nil || validListenerProgrammed.Status != metav1.ConditionFalse ||
		validListenerProgrammed.Reason != string(gatewayv1.ListenerEntryReasonPending) ||
		!strings.Contains(validListenerProgrammed.Message, string(gatewayv1.GatewayReasonAddressNotUsable)) {
		t.Errorf("expected valid listener Programmed=False/Pending naming AddressNotUsable, got %+v", validListenerProgrammed)
	}

	conflictingListenerProgrammed := findCondition(status.Listeners[1].Conditions, string(gatewayv1.ListenerEntryConditionProgrammed))
	if conflictingListenerProgrammed == nil || conflictingListenerProgrammed.Status != metav1.ConditionFalse ||
		conflictingListenerProgrammed.Reason != string(gatewayv1.ListenerReasonHostnameConflict) {
		t.Errorf("expected conflicting listener to keep HostnameConflict reason, got %+v", conflictingListenerProgrammed)
	}

	disallowedStatus, ok := st.GetDesiredListenerSetStatus(disallowedKey)
	if !ok {
		t.Fatalf("expected desired status for disallowed ListenerSet")
	}
	disallowedProgrammed := findCondition(disallowedStatus.Conditions, string(gatewayv1.ListenerSetConditionProgrammed))
	if disallowedProgrammed == nil || disallowedProgrammed.Status != metav1.ConditionFalse ||
		disallowedProgrammed.Reason != string(gatewayv1.ListenerSetReasonNotAllowed) {
		t.Errorf("expected unaccepted ListenerSet to stay Programmed=False/NotAllowed, got %+v", disallowedProgrammed)
	}
}

func TestState_GatewayListenerProgrammedFollowsGateway_NoAddress(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	gatewayClass, gateway, _ := newGatewayAndListenerSetFixtures()
	gatewayKey := types.NamespacedName{Namespace: gateway.Namespace, Name: gateway.Name}

	st.UpsertGatewayClass(gatewayClass)
	st.UpsertGateway(gateway)
	st.Recompute()

	status, ok := st.GetDesiredGatewayStatus(gatewayKey)
	if !ok || len(status.Listeners) != 1 {
		t.Fatalf("expected desired Gateway status with 1 listener, got ok=%v listeners=%d", ok, len(status.Listeners))
	}
	gatewayAccepted := findCondition(status.Conditions, string(gatewayv1.GatewayConditionAccepted))
	if gatewayAccepted == nil || gatewayAccepted.Status != metav1.ConditionTrue {
		t.Fatalf("expected Gateway Accepted=True, got %+v", gatewayAccepted)
	}
	gatewayProgrammed := findCondition(status.Conditions, string(gatewayv1.GatewayConditionProgrammed))
	if gatewayProgrammed == nil || gatewayProgrammed.Status != metav1.ConditionFalse ||
		gatewayProgrammed.Reason != string(gatewayv1.GatewayReasonAddressNotAssigned) {
		t.Fatalf("expected Gateway Programmed=False/AddressNotAssigned, got %+v", gatewayProgrammed)
	}

	listenerAccepted := findCondition(status.Listeners[0].Conditions, string(gatewayv1.ListenerConditionAccepted))
	if listenerAccepted == nil || listenerAccepted.Status != metav1.ConditionTrue {
		t.Errorf("expected listener Accepted=True, got %+v", listenerAccepted)
	}
	listenerProgrammed := findCondition(status.Listeners[0].Conditions, string(gatewayv1.ListenerConditionProgrammed))
	if listenerProgrammed == nil || listenerProgrammed.Status != metav1.ConditionFalse ||
		listenerProgrammed.Reason != string(gatewayv1.ListenerReasonPending) ||
		!strings.Contains(listenerProgrammed.Message, string(gatewayv1.GatewayReasonAddressNotAssigned)) ||
		!strings.Contains(listenerProgrammed.Message, gatewayProgrammed.Message) {
		t.Errorf("expected listener Programmed=False/Pending naming Gateway reason and message, got %+v", listenerProgrammed)
	}

	st.SetGatewayAddresses(gatewayKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})
	st.Recompute()

	status, ok = st.GetDesiredGatewayStatus(gatewayKey)
	if !ok || len(status.Listeners) != 1 {
		t.Fatalf("expected desired Gateway status after address assignment, got ok=%v listeners=%d", ok, len(status.Listeners))
	}
	listenerProgrammed = findCondition(status.Listeners[0].Conditions, string(gatewayv1.ListenerConditionProgrammed))
	if listenerProgrammed == nil || listenerProgrammed.Status != metav1.ConditionTrue ||
		listenerProgrammed.Reason != string(gatewayv1.ListenerReasonProgrammed) {
		t.Errorf("expected listener Programmed=True/Programmed after address assignment, got %+v", listenerProgrammed)
	}
}

func TestState_GatewayListenerProgrammedFollowsGateway_PublishError(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	publishError := errors.New("simulated publish failure")
	mockPublisher := &mockDataplanePublisher{publishErr: publishError}
	st.SetDataplanePublisher(mockPublisher)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	startErrors := make(chan error, 1)
	go func() {
		startErrors <- st.Start(ctx)
	}()

	gatewayClass, gateway, _ := newGatewayAndListenerSetFixtures()
	gatewayKey := types.NamespacedName{Namespace: gateway.Namespace, Name: gateway.Name}

	st.UpsertGatewayClass(gatewayClass)
	st.UpsertGateway(gateway)
	st.SetGatewayAddresses(gatewayKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})

	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gatewayKey)
		if !ok || len(status.Listeners) != 1 {
			return false
		}
		gatewayAccepted := findCondition(status.Conditions, string(gatewayv1.GatewayConditionAccepted))
		listenerProgrammed := findCondition(status.Listeners[0].Conditions, string(gatewayv1.ListenerConditionProgrammed))
		return gatewayAccepted != nil && gatewayAccepted.Status == metav1.ConditionTrue &&
			listenerProgrammed != nil && listenerProgrammed.Status == metav1.ConditionFalse &&
			listenerProgrammed.Reason == string(gatewayv1.ListenerReasonPending) &&
			strings.Contains(listenerProgrammed.Message, string(gatewayv1.GatewayReasonPending)) &&
			strings.Contains(listenerProgrammed.Message, publishError.Error())
	})

	mockPublisher.setPublishErr(nil)

	pollUntil(t, 2*time.Second, func() bool {
		status, ok := st.GetDesiredGatewayStatus(gatewayKey)
		if !ok || len(status.Listeners) != 1 {
			return false
		}
		listenerProgrammed := findCondition(status.Listeners[0].Conditions, string(gatewayv1.ListenerConditionProgrammed))
		return listenerProgrammed != nil && listenerProgrammed.Status == metav1.ConditionTrue &&
			listenerProgrammed.Reason == string(gatewayv1.ListenerReasonProgrammed)
	})

	cancel()
	if err := <-startErrors; err != nil {
		t.Fatalf("Start returned error: %v", err)
	}
}

func TestState_GatewayListenerProgrammedFollowsGateway_PreservesSpecificReasons(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.net/gateway-controller")

	gatewayClass, gateway, _ := newGatewayAndListenerSetFixtures()
	gateway.Spec.Listeners = []gatewayv1.Listener{
		{Name: "valid-http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
		{
			Name:     "invalid-https",
			Port:     443,
			Protocol: gatewayv1.HTTPSProtocolType,
			TLS: &gatewayv1.ListenerTLSConfig{
				CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "missing-secret"}},
			},
		},
		{Name: "reserved-tcp", Port: DataPlaneHTTPPort, Protocol: gatewayv1.TCPProtocolType},
		{Name: "conflict-a", Port: 8081, Protocol: gatewayv1.HTTPProtocolType, Hostname: Ptr(gatewayv1.Hostname("dup.example.com"))},
		{Name: "conflict-b", Port: 8081, Protocol: gatewayv1.HTTPProtocolType, Hostname: Ptr(gatewayv1.Hostname("dup.example.com"))},
	}

	gatewayKey := types.NamespacedName{Namespace: gateway.Namespace, Name: gateway.Name}
	st.UpsertGatewayClass(gatewayClass)
	st.UpsertGateway(gateway)
	st.SetGatewayAddresses(gatewayKey, []gatewayv1.GatewayStatusAddress{{Value: "192.0.2.1"}})
	st.SetGatewayProvisioningErrors(gatewayKey, nil, &ConditionError{
		Type:    string(gatewayv1.GatewayConditionProgrammed),
		Reason:  string(gatewayv1.GatewayReasonAddressNotUsable),
		Message: "Requested address cannot be bound",
	})
	st.Recompute()

	status, ok := st.GetDesiredGatewayStatus(gatewayKey)
	if !ok || len(status.Listeners) != 5 {
		t.Fatalf("expected desired Gateway status with 5 listeners, got ok=%v listeners=%d", ok, len(status.Listeners))
	}

	listenerByName := make(map[gatewayv1.SectionName]gatewayv1.ListenerStatus, len(status.Listeners))
	for _, listenerStatus := range status.Listeners {
		listenerByName[listenerStatus.Name] = listenerStatus
	}

	validProgrammed := findCondition(listenerByName["valid-http"].Conditions, string(gatewayv1.ListenerConditionProgrammed))
	if validProgrammed == nil || validProgrammed.Status != metav1.ConditionFalse ||
		validProgrammed.Reason != string(gatewayv1.ListenerReasonPending) ||
		!strings.Contains(validProgrammed.Message, string(gatewayv1.GatewayReasonAddressNotUsable)) ||
		!strings.Contains(validProgrammed.Message, "Requested address cannot be bound") {
		t.Errorf("expected valid-http Programmed=False/Pending naming AddressNotUsable and message, got %+v", validProgrammed)
	}

	invalidProgrammed := findCondition(listenerByName["invalid-https"].Conditions, string(gatewayv1.ListenerConditionProgrammed))
	if invalidProgrammed == nil || invalidProgrammed.Status != metav1.ConditionFalse ||
		invalidProgrammed.Reason != string(gatewayv1.ListenerReasonInvalid) ||
		strings.Contains(invalidProgrammed.Message, "Gateway is not programmed") {
		t.Errorf("expected invalid-https to keep Invalid reason and original message, got %+v", invalidProgrammed)
	}

	reservedProgrammed := findCondition(listenerByName["reserved-tcp"].Conditions, string(gatewayv1.ListenerConditionProgrammed))
	if reservedProgrammed == nil || reservedProgrammed.Status != metav1.ConditionFalse ||
		reservedProgrammed.Reason != string(gatewayv1.ListenerReasonPortUnavailable) ||
		strings.Contains(reservedProgrammed.Message, "Gateway is not programmed") {
		t.Errorf("expected reserved-tcp to keep PortUnavailable reason and original message, got %+v", reservedProgrammed)
	}

	conflictProgrammed := findCondition(listenerByName["conflict-b"].Conditions, string(gatewayv1.ListenerConditionProgrammed))
	if conflictProgrammed == nil || conflictProgrammed.Status != metav1.ConditionFalse ||
		conflictProgrammed.Reason != string(gatewayv1.ListenerReasonHostnameConflict) ||
		strings.Contains(conflictProgrammed.Message, "Gateway is not programmed") {
		t.Errorf("expected conflict-b to keep HostnameConflict reason and original message, got %+v", conflictProgrammed)
	}
}
