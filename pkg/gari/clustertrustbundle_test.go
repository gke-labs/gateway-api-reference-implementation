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

package gari_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/gke-labs/gateway-api-reference-implementation/pkg/controller"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/gari"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/state"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/testdataplane"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/testenv"
)

func startControllerForTest(t *testing.T, env *testenv.Environment) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	opts := gari.DefaultOptions()
	opts.RestConfig, opts.Scheme, opts.LeaderElection = env.Config, env.Scheme, false
	opts.MetricsAddr, opts.HealthProbeBindAddress, opts.ProxyAddr, opts.ProxyHTTPSAddr = "0", "0", "", ""

	mgr, err := ctrl.NewManager(env.Config, ctrl.Options{
		Scheme:     env.Scheme,
		Metrics:    metricsserver.Options{BindAddress: "0"},
		Controller: config.Controller{SkipNameValidation: state.Ptr(true)},
	})
	if err != nil {
		t.Fatalf("ctrl.NewManager failed: %v", err)
	}
	server, err := gari.NewWithManager(mgr, opts)
	if err != nil {
		t.Fatalf("gari.NewWithManager failed: %v", err)
	}
	go func() {
		if err := server.Manager().Start(ctx); err != nil {
			t.Logf("manager exited: %v", err)
		}
	}()
	if !server.Manager().GetCache().WaitForCacheSync(ctx) {
		t.Fatalf("timed out waiting for cache sync")
	}
	return ctx
}

func createClusterTrustBundleFixtures(t *testing.T, ctx context.Context, c client.Client, bundleName string) []byte {
	t.Helper()
	caPEM, serverCert, err := testdataplane.GenerateTestCAAndServerCert()
	if err != nil {
		t.Fatalf("GenerateTestCAAndServerCert failed: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverCert.PrivateKey)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey failed: %v", err)
	}
	ctbRef := gatewayv1.ObjectReference{Group: state.ClusterTrustBundleGroup, Kind: state.ClusterTrustBundleKind, Name: gatewayv1.ObjectName(bundleName)}

	objects := []client.Object{
		&gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: "gari-class"},
			Spec:       gatewayv1.GatewayClassSpec{ControllerName: controller.DefaultControllerName},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "server-cert"},
			Data: map[string][]byte{
				corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCert.Certificate[0]}),
				corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
			},
		},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "backend-svc"},
			Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "https", Port: 443}}},
		},
		&gatewayv1.Gateway{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw"},
			Spec: gatewayv1.GatewaySpec{
				GatewayClassName: "gari-class",
				Listeners: []gatewayv1.Listener{
					{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType},
					{
						Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType,
						TLS: &gatewayv1.ListenerTLSConfig{
							Mode:            state.Ptr(gatewayv1.TLSModeTerminate),
							CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "server-cert"}},
						},
					},
				},
				TLS: &gatewayv1.GatewayTLSConfig{
					Frontend: &gatewayv1.FrontendTLSConfig{
						Default: gatewayv1.TLSConfig{Validation: &gatewayv1.FrontendTLSValidation{CACertificateRefs: []gatewayv1.ObjectReference{ctbRef}}},
					},
				},
			},
		},
		&gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "route"},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gw", SectionName: state.Ptr(gatewayv1.SectionName("http"))}}},
				Rules: []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
					BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend-svc", Port: state.Ptr(gatewayv1.PortNumber(443))},
				}}}}},
			},
		},
		&gatewayv1.BackendTLSPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "btls"},
			Spec: gatewayv1.BackendTLSPolicySpec{
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Kind: "Service", Name: "backend-svc"}}},
				Validation: gatewayv1.BackendTLSPolicyValidation{
					Hostname:          "backend.example.com",
					CACertificateRefs: []gatewayv1.LocalObjectReference{{Group: ctbRef.Group, Kind: ctbRef.Kind, Name: ctbRef.Name}},
				},
			},
		},
	}
	for _, obj := range objects {
		if err := c.Create(ctx, obj); err != nil {
			t.Fatalf("failed to create %T %s: %v", obj, obj.GetName(), err)
		}
	}
	return caPEM
}

func waitForBundleConditions(t *testing.T, ctx context.Context, c client.Client, wantResolved bool, wantMsgSubstr string) {
	t.Helper()
	wantStatus := metav1.ConditionFalse
	if wantResolved {
		wantStatus = metav1.ConditionTrue
	}
	err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 15*time.Second, true, func(ctx context.Context) (bool, error) {
		var gw gatewayv1.Gateway
		if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "gw"}, &gw); err != nil {
			return false, nil
		}
		var httpOK, httpsOK bool
		for _, l := range gw.Status.Listeners {
			if l.Name == "http" {
				cond := state.FindCondition(l.Conditions, string(gatewayv1.ListenerConditionAccepted))
				httpOK = cond != nil && cond.Status == metav1.ConditionTrue
			}
			if l.Name == "https" {
				cond := state.FindCondition(l.Conditions, string(gatewayv1.ListenerConditionResolvedRefs))
				httpsOK = cond != nil && cond.Status == wantStatus &&
					(wantResolved || cond.Reason == string(gatewayv1.ListenerReasonInvalidCACertificateRef)) &&
					strings.Contains(cond.Message, wantMsgSubstr)
			}
		}
		if !httpOK || !httpsOK {
			return false, nil
		}

		var btls gatewayv1.BackendTLSPolicy
		if err := c.Get(ctx, types.NamespacedName{Namespace: "default", Name: "btls"}, &btls); err != nil {
			return false, nil
		}
		for _, anc := range btls.Status.Ancestors {
			res := state.FindCondition(anc.Conditions, string(gatewayv1.BackendTLSPolicyConditionResolvedRefs))
			if res == nil || res.Status != wantStatus || !strings.Contains(res.Message, wantMsgSubstr) {
				continue
			}
			if !wantResolved && res.Reason == string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef) {
				return true, nil
			}
			acc := state.FindCondition(anc.Conditions, string(gatewayv1.PolicyConditionAccepted))
			if wantResolved && acc != nil && acc.Status == metav1.ConditionTrue {
				return true, nil
			}
		}
		return false, nil
	})
	if err != nil {
		t.Fatalf("timed out waiting for ClusterTrustBundle conditions (wantResolved=%v, msg=%q): %v", wantResolved, wantMsgSubstr, err)
	}
}

func TestClusterTrustBundle_APIUnavailable(t *testing.T) {
	env, err := testenv.New()
	if err != nil {
		t.Fatalf("testenv.New failed: %v", err)
	}
	// Disable ClusterTrustBundle across both v1 and v1beta1 to model clusters that do not serve the API.
	env.Env.ControlPlane.GetAPIServer().Configure().Set(
		"runtime-config",
		"certificates.k8s.io/v1/clustertrustbundles=false,certificates.k8s.io/v1beta1/clustertrustbundles=false",
	)
	if _, err := env.Start(); err != nil {
		t.Fatalf("testenv.Start failed: %v", err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Logf("env.Stop warning: %v", err)
		}
	})

	ctx := startControllerForTest(t, env)
	createClusterTrustBundleFixtures(t, ctx, env.Client, "shared-ca")
	waitForBundleConditions(t, ctx, env.Client, false, "not served by the cluster")
}

func TestClusterTrustBundle_WatchAndReconcile(t *testing.T) {
	env := testenv.Start(t)
	ctx := startControllerForTest(t, env)

	const bundleName = "watched-ca"
	caPEM := createClusterTrustBundleFixtures(t, ctx, env.Client, bundleName)
	waitForBundleConditions(t, ctx, env.Client, false, "")

	ctb := &certificatesv1.ClusterTrustBundle{
		ObjectMeta: metav1.ObjectMeta{Name: bundleName},
		Spec:       certificatesv1.ClusterTrustBundleSpec{TrustBundle: string(caPEM)},
	}
	if err := env.Client.Create(ctx, ctb); err != nil {
		t.Fatalf("failed to create ClusterTrustBundle: %v", err)
	}
	waitForBundleConditions(t, ctx, env.Client, true, "")

	if err := env.Client.Delete(ctx, ctb); err != nil {
		t.Fatalf("failed to delete ClusterTrustBundle: %v", err)
	}
	waitForBundleConditions(t, ctx, env.Client, false, "")
}
