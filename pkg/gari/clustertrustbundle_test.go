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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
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
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/testenv"
)

func generateTestCertAndKey(t *testing.T, cn string, isCA bool) ([]byte, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	if isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("failed to create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("failed to marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func startControllerForTest(t *testing.T, env *testenv.Environment) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	opts := gari.DefaultOptions()
	opts.RestConfig = env.Config
	opts.Scheme = env.Scheme
	opts.MetricsAddr = "0"
	opts.HealthProbeBindAddress = "0"
	opts.ProxyAddr = ""
	opts.ProxyHTTPSAddr = ""
	opts.LeaderElection = false

	mgr, err := ctrl.NewManager(env.Config, ctrl.Options{
		Scheme:  env.Scheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
		Controller: config.Controller{
			SkipNameValidation: state.Ptr(true),
		},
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

func createClusterTrustBundleFixtures(t *testing.T, ctx context.Context, c client.Client, bundleName string) {
	t.Helper()
	serverCert, serverKey := generateTestCertAndKey(t, "server.example.com", false)
	objects := []client.Object{
		&gatewayv1.GatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: "gari-class"},
			Spec:       gatewayv1.GatewayClassSpec{ControllerName: controller.DefaultControllerName},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "server-cert"},
			Data:       map[string][]byte{corev1.TLSCertKey: serverCert, corev1.TLSPrivateKeyKey: serverKey},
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
						Name:     "https",
						Port:     443,
						Protocol: gatewayv1.HTTPSProtocolType,
						TLS: &gatewayv1.ListenerTLSConfig{
							Mode:            state.Ptr(gatewayv1.TLSModeTerminate),
							CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "server-cert"}},
						},
					},
				},
				TLS: &gatewayv1.GatewayTLSConfig{
					Frontend: &gatewayv1.FrontendTLSConfig{
						Default: gatewayv1.TLSConfig{
							Validation: &gatewayv1.FrontendTLSValidation{
								CACertificateRefs: []gatewayv1.ObjectReference{{
									Group: state.ClusterTrustBundleGroup,
									Kind:  state.ClusterTrustBundleKind,
									Name:  gatewayv1.ObjectName(bundleName),
								}},
							},
						},
					},
				},
			},
		},
		&gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "route"},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{
					ParentRefs: []gatewayv1.ParentReference{{Name: "gw", SectionName: state.Ptr(gatewayv1.SectionName("http"))}},
				},
				Rules: []gatewayv1.HTTPRouteRule{{
					BackendRefs: []gatewayv1.HTTPBackendRef{{
						BackendRef: gatewayv1.BackendRef{
							BackendObjectReference: gatewayv1.BackendObjectReference{
								Name: "backend-svc",
								Port: state.Ptr(gatewayv1.PortNumber(443)),
							},
						},
					}},
				}},
			},
		},
		&gatewayv1.BackendTLSPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "btls"},
			Spec: gatewayv1.BackendTLSPolicySpec{
				TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{
					LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
						Group: "",
						Kind:  "Service",
						Name:  "backend-svc",
					},
				}},
				Validation: gatewayv1.BackendTLSPolicyValidation{
					Hostname: "backend.example.com",
					CACertificateRefs: []gatewayv1.LocalObjectReference{{
						Group: state.ClusterTrustBundleGroup,
						Kind:  state.ClusterTrustBundleKind,
						Name:  gatewayv1.ObjectName(bundleName),
					}},
				},
			},
		},
	}
	for _, obj := range objects {
		if err := c.Create(ctx, obj); err != nil {
			t.Fatalf("failed to create %T %s: %v", obj, obj.GetName(), err)
		}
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

	// Verify the controller still reconciles unaffected listeners while reporting clear errors on ClusterTrustBundle refs.
	err = wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 15*time.Second, true, func(ctx context.Context) (bool, error) {
		var gw gatewayv1.Gateway
		if err := env.Client.Get(ctx, types.NamespacedName{Namespace: "default", Name: "gw"}, &gw); err != nil {
			return false, nil
		}
		var httpAccepted, httpsRejected bool
		for _, l := range gw.Status.Listeners {
			for _, c := range l.Conditions {
				if l.Name == "http" && c.Type == string(gatewayv1.ListenerConditionAccepted) && c.Status == metav1.ConditionTrue {
					httpAccepted = true
				}
				if l.Name == "https" && c.Type == string(gatewayv1.ListenerConditionResolvedRefs) &&
					c.Status == metav1.ConditionFalse &&
					c.Reason == string(gatewayv1.ListenerReasonInvalidCACertificateRef) &&
					strings.Contains(c.Message, "not served by the cluster") {
					httpsRejected = true
				}
			}
		}
		if !httpAccepted || !httpsRejected {
			return false, nil
		}

		var btls gatewayv1.BackendTLSPolicy
		if err := env.Client.Get(ctx, types.NamespacedName{Namespace: "default", Name: "btls"}, &btls); err != nil {
			return false, nil
		}
		for _, anc := range btls.Status.Ancestors {
			for _, c := range anc.Conditions {
				if c.Type == string(gatewayv1.BackendTLSPolicyConditionResolvedRefs) &&
					c.Status == metav1.ConditionFalse &&
					c.Reason == string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef) &&
					strings.Contains(c.Message, "not served by the cluster") {
					return true, nil
				}
			}
		}
		return false, nil
	})
	if err != nil {
		t.Fatalf("timed out waiting for expected conditions without ClusterTrustBundle API: %v", err)
	}
}

func TestClusterTrustBundle_WatchAndReconcile(t *testing.T) {
	env := testenv.Start(t)
	ctx := startControllerForTest(t, env)

	const bundleName = "watched-ca"
	createClusterTrustBundleFixtures(t, ctx, env.Client, bundleName)

	// Wait for missing-bundle conditions before the ClusterTrustBundle is created.
	err := wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 15*time.Second, true, func(ctx context.Context) (bool, error) {
		var gw gatewayv1.Gateway
		if err := env.Client.Get(ctx, types.NamespacedName{Namespace: "default", Name: "gw"}, &gw); err != nil {
			return false, nil
		}
		var httpsMissing bool
		for _, l := range gw.Status.Listeners {
			if l.Name != "https" {
				continue
			}
			for _, c := range l.Conditions {
				if c.Type == string(gatewayv1.ListenerConditionResolvedRefs) &&
					c.Status == metav1.ConditionFalse &&
					c.Reason == string(gatewayv1.ListenerReasonInvalidCACertificateRef) {
					httpsMissing = true
				}
			}
		}
		if !httpsMissing {
			return false, nil
		}
		var btls gatewayv1.BackendTLSPolicy
		if err := env.Client.Get(ctx, types.NamespacedName{Namespace: "default", Name: "btls"}, &btls); err != nil {
			return false, nil
		}
		for _, anc := range btls.Status.Ancestors {
			for _, c := range anc.Conditions {
				if c.Type == string(gatewayv1.BackendTLSPolicyConditionResolvedRefs) &&
					c.Status == metav1.ConditionFalse &&
					c.Reason == string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef) {
					return true, nil
				}
			}
		}
		return false, nil
	})
	if err != nil {
		t.Fatalf("timed out waiting for initial missing ClusterTrustBundle conditions: %v", err)
	}

	// Create the ClusterTrustBundle and verify the watch triggers reconciliation for both Gateway and BackendTLSPolicy.
	caCert, _ := generateTestCertAndKey(t, "ca.example.com", true)
	ctb := &certificatesv1.ClusterTrustBundle{
		ObjectMeta: metav1.ObjectMeta{Name: bundleName},
		Spec: certificatesv1.ClusterTrustBundleSpec{
			TrustBundle: string(caCert),
		},
	}
	if err := env.Client.Create(ctx, ctb); err != nil {
		t.Fatalf("failed to create ClusterTrustBundle: %v", err)
	}

	err = wait.PollUntilContextTimeout(ctx, 100*time.Millisecond, 15*time.Second, true, func(ctx context.Context) (bool, error) {
		var gw gatewayv1.Gateway
		if err := env.Client.Get(ctx, types.NamespacedName{Namespace: "default", Name: "gw"}, &gw); err != nil {
			return false, nil
		}
		var httpsResolved bool
		for _, l := range gw.Status.Listeners {
			if l.Name != "https" {
				continue
			}
			for _, c := range l.Conditions {
				if c.Type == string(gatewayv1.ListenerConditionResolvedRefs) && c.Status == metav1.ConditionTrue {
					httpsResolved = true
				}
			}
		}
		if !httpsResolved {
			return false, nil
		}
		var btls gatewayv1.BackendTLSPolicy
		if err := env.Client.Get(ctx, types.NamespacedName{Namespace: "default", Name: "btls"}, &btls); err != nil {
			return false, nil
		}
		for _, anc := range btls.Status.Ancestors {
			var accepted, resolved bool
			for _, c := range anc.Conditions {
				if c.Type == string(gatewayv1.PolicyConditionAccepted) && c.Status == metav1.ConditionTrue {
					accepted = true
				}
				if c.Type == string(gatewayv1.BackendTLSPolicyConditionResolvedRefs) && c.Status == metav1.ConditionTrue {
					resolved = true
				}
			}
			if accepted && resolved {
				return true, nil
			}
		}
		return false, nil
	})
	if err != nil {
		t.Fatalf("timed out waiting for ClusterTrustBundle reconciliation to succeed: %v", err)
	}
}
