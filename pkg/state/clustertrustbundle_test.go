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
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func TestClusterTrustBundle_BackendTLSPolicy(t *testing.T) {
	certPEM, _ := generateTestCertPEM(t, "backend.example.com")

	tests := []struct {
		name               string
		bundleName         string
		bundles            map[string]string
		apiUnavailable     bool
		wantAccepted       metav1.ConditionStatus
		wantAcceptedReason string
		wantRefs           metav1.ConditionStatus
		wantRefsReason     string
		wantMessageSubstr  string
		wantBackendCert    bool
	}{
		{
			name:               "valid ClusterTrustBundle",
			bundleName:         "example.com:backend-ca",
			bundles:            map[string]string{"example.com:backend-ca": string(certPEM)},
			wantAccepted:       metav1.ConditionTrue,
			wantAcceptedReason: string(gatewayv1.PolicyReasonAccepted),
			wantRefs:           metav1.ConditionTrue,
			wantRefsReason:     string(gatewayv1.BackendTLSPolicyReasonResolvedRefs),
			wantBackendCert:    true,
		},
		{
			name:               "missing ClusterTrustBundle",
			bundleName:         "example.com:missing-ca",
			bundles:            map[string]string{},
			wantAccepted:       metav1.ConditionFalse,
			wantAcceptedReason: string(gatewayv1.BackendTLSPolicyReasonNoValidCACertificate),
			wantRefs:           metav1.ConditionFalse,
			wantRefsReason:     string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef),
		},
		{
			name:               "invalid PEM in ClusterTrustBundle",
			bundleName:         "example.com:bad-pem",
			bundles:            map[string]string{"example.com:bad-pem": "not-a-cert"},
			wantAccepted:       metav1.ConditionFalse,
			wantAcceptedReason: string(gatewayv1.BackendTLSPolicyReasonNoValidCACertificate),
			wantRefs:           metav1.ConditionFalse,
			wantRefsReason:     string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef),
		},
		{
			name:               "ClusterTrustBundle API unavailable",
			bundleName:         "example.com:backend-ca",
			apiUnavailable:     true,
			wantAccepted:       metav1.ConditionFalse,
			wantAcceptedReason: string(gatewayv1.BackendTLSPolicyReasonNoValidCACertificate),
			wantRefs:           metav1.ConditionFalse,
			wantRefsReason:     string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef),
			wantMessageSubstr:  "not served by the cluster",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "backend-svc"},
				Spec: corev1.ServiceSpec{
					Ports: []corev1.ServicePort{{Name: "https", Port: 443}},
				},
			}
			gw := &gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw"},
				Spec: gatewayv1.GatewaySpec{
					GatewayClassName: "test-class",
					Listeners:        []gatewayv1.Listener{{Name: "http", Port: 80, Protocol: gatewayv1.HTTPProtocolType}},
				},
			}
			route := &gatewayv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "route"},
				Spec: gatewayv1.HTTPRouteSpec{
					CommonRouteSpec: gatewayv1.CommonRouteSpec{
						ParentRefs: []gatewayv1.ParentReference{{Name: "gw"}},
					},
					Rules: []gatewayv1.HTTPRouteRule{{
						BackendRefs: []gatewayv1.HTTPBackendRef{{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: "backend-svc",
									Port: Ptr(gatewayv1.PortNumber(443)),
								},
							},
						}},
					}},
				},
			}
			policy := &gatewayv1.BackendTLSPolicy{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "btls", Generation: 1},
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
							Group: ClusterTrustBundleGroup,
							Kind:  ClusterTrustBundleKind,
							Name:  gatewayv1.ObjectName(tc.bundleName),
						}},
					},
				},
			}

			compiled := CompileModel(ModelInputs{
				Gateways:                      []*gatewayv1.Gateway{gw},
				HTTPRoutes:                    []*gatewayv1.HTTPRoute{route},
				Services:                      map[types.NamespacedName]*corev1.Service{{Namespace: "default", Name: "backend-svc"}: svc},
				BackendTLSPolicies:            []*gatewayv1.BackendTLSPolicy{policy},
				ClusterTrustBundles:           tc.bundles,
				ClusterTrustBundleUnavailable: tc.apiUnavailable,
			})

			status := ComputeDesiredBackendTLSPolicyStatus(policy, compiled, nil, "test-controller")
			if len(status.Ancestors) != 1 {
				t.Fatalf("expected 1 ancestor, got %d", len(status.Ancestors))
			}

			var accepted, resolved *metav1.Condition
			for i := range status.Ancestors[0].Conditions {
				c := &status.Ancestors[0].Conditions[i]
				switch c.Type {
				case string(gatewayv1.PolicyConditionAccepted):
					accepted = c
				case string(gatewayv1.BackendTLSPolicyConditionResolvedRefs):
					resolved = c
				}
			}
			if accepted == nil || accepted.Status != tc.wantAccepted || accepted.Reason != tc.wantAcceptedReason {
				t.Errorf("Accepted = %+v, want status=%s reason=%s", accepted, tc.wantAccepted, tc.wantAcceptedReason)
			}
			if resolved == nil || resolved.Status != tc.wantRefs || resolved.Reason != tc.wantRefsReason {
				t.Errorf("ResolvedRefs = %+v, want status=%s reason=%s", resolved, tc.wantRefs, tc.wantRefsReason)
			}
			if tc.wantMessageSubstr != "" && (resolved == nil || !strings.Contains(resolved.Message, tc.wantMessageSubstr)) {
				t.Errorf("expected ResolvedRefs message containing %q, got %v", tc.wantMessageSubstr, resolved)
			}

			cr := compiled.HTTPRoutes[types.NamespacedName{Namespace: "default", Name: "route"}]
			if cr == nil || cr.RouteState == nil || cr.RouteState.Internal == nil || len(cr.RouteState.Internal.Rules) != 1 || len(cr.RouteState.Internal.Rules[0].Backends) != 1 {
				t.Fatalf("expected compiled HTTPRoute with 1 backend, got %+v", cr)
			}
			backend := cr.RouteState.Internal.Rules[0].Backends[0]
			if tc.wantBackendCert {
				if backend.Error != nil {
					t.Fatalf("unexpected backend error: %+v", backend.Error)
				}
				if backend.TLSConfig == nil || len(backend.TLSConfig.CACerts) != 1 || string(backend.TLSConfig.CACerts[0]) != string(certPEM) {
					t.Errorf("expected backend TLSConfig.CACerts to match ClusterTrustBundle PEM, got %+v", backend.TLSConfig)
				}
			} else if backend.Error == nil {
				t.Errorf("expected backend error for unresolved ClusterTrustBundle, got nil")
			}
		})
	}
}

func TestClusterTrustBundle_FrontendValidation(t *testing.T) {
	serverCertPEM, serverKeyPEM := generateTestCertPEM(t, "server.example.com")
	caCertPEM, _ := generateTestCertPEM(t, "client-ca.example.com")

	secrets := map[types.NamespacedName]*corev1.Secret{
		{Namespace: "default", Name: "server-cert"}: {
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "server-cert"},
			Data: map[string][]byte{
				corev1.TLSCertKey:       serverCertPEM,
				corev1.TLSPrivateKeyKey: serverKeyPEM,
			},
		},
	}

	tests := []struct {
		name              string
		caRef             gatewayv1.ObjectReference
		bundles           map[string]string
		apiUnavailable    bool
		wantRefsStatus    metav1.ConditionStatus
		wantRefsReason    gatewayv1.ListenerConditionReason
		wantAccStatus     metav1.ConditionStatus
		wantAccReason     gatewayv1.ListenerConditionReason
		wantMessageSubstr string
		wantClientCA      bool
	}{
		{
			name: "valid ClusterTrustBundle",
			caRef: gatewayv1.ObjectReference{
				Group: ClusterTrustBundleGroup,
				Kind:  ClusterTrustBundleKind,
				Name:  "example.com:client-ca",
			},
			bundles:        map[string]string{"example.com:client-ca": string(caCertPEM)},
			wantRefsStatus: metav1.ConditionTrue,
			wantRefsReason: gatewayv1.ListenerReasonResolvedRefs,
			wantAccStatus:  metav1.ConditionTrue,
			wantAccReason:  gatewayv1.ListenerReasonAccepted,
			wantClientCA:   true,
		},
		{
			name: "missing ClusterTrustBundle",
			caRef: gatewayv1.ObjectReference{
				Group: ClusterTrustBundleGroup,
				Kind:  ClusterTrustBundleKind,
				Name:  "example.com:missing",
			},
			bundles:        map[string]string{},
			wantRefsStatus: metav1.ConditionFalse,
			wantRefsReason: gatewayv1.ListenerReasonInvalidCACertificateRef,
			wantAccStatus:  metav1.ConditionFalse,
			wantAccReason:  gatewayv1.ListenerReasonNoValidCACertificate,
		},
		{
			name: "invalid PEM in ClusterTrustBundle",
			caRef: gatewayv1.ObjectReference{
				Group: ClusterTrustBundleGroup,
				Kind:  ClusterTrustBundleKind,
				Name:  "example.com:bad",
			},
			bundles:        map[string]string{"example.com:bad": "not-valid-pem"},
			wantRefsStatus: metav1.ConditionFalse,
			wantRefsReason: gatewayv1.ListenerReasonInvalidCACertificateRef,
			wantAccStatus:  metav1.ConditionFalse,
			wantAccReason:  gatewayv1.ListenerReasonNoValidCACertificate,
		},
		{
			name: "ClusterTrustBundle with namespace specified is rejected",
			caRef: gatewayv1.ObjectReference{
				Group:     ClusterTrustBundleGroup,
				Kind:      ClusterTrustBundleKind,
				Namespace: Ptr(gatewayv1.Namespace("default")),
				Name:      "example.com:client-ca",
			},
			bundles:           map[string]string{"example.com:client-ca": string(caCertPEM)},
			wantRefsStatus:    metav1.ConditionFalse,
			wantRefsReason:    gatewayv1.ListenerReasonInvalidCACertificateRef,
			wantAccStatus:     metav1.ConditionFalse,
			wantAccReason:     gatewayv1.ListenerReasonNoValidCACertificate,
			wantMessageSubstr: "must not specify namespace",
		},
		{
			name: "ClusterTrustBundle API unavailable",
			caRef: gatewayv1.ObjectReference{
				Group: ClusterTrustBundleGroup,
				Kind:  ClusterTrustBundleKind,
				Name:  "example.com:client-ca",
			},
			apiUnavailable:    true,
			wantRefsStatus:    metav1.ConditionFalse,
			wantRefsReason:    gatewayv1.ListenerReasonInvalidCACertificateRef,
			wantAccStatus:     metav1.ConditionFalse,
			wantAccReason:     gatewayv1.ListenerReasonNoValidCACertificate,
			wantMessageSubstr: "not served by the cluster",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gw := &gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw-test"},
				Spec: gatewayv1.GatewaySpec{
					GatewayClassName: "test-class",
					Listeners: []gatewayv1.Listener{{
						Name:     "https",
						Port:     443,
						Protocol: gatewayv1.HTTPSProtocolType,
						TLS: &gatewayv1.ListenerTLSConfig{
							Mode:            Ptr(gatewayv1.TLSModeTerminate),
							CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "server-cert"}},
						},
					}},
					TLS: &gatewayv1.GatewayTLSConfig{
						Frontend: &gatewayv1.FrontendTLSConfig{
							Default: gatewayv1.TLSConfig{
								Validation: &gatewayv1.FrontendTLSValidation{
									CACertificateRefs: []gatewayv1.ObjectReference{tc.caRef},
								},
							},
						},
					},
				},
			}

			compiled := CompileModel(ModelInputs{
				Gateways:                      []*gatewayv1.Gateway{gw},
				Secrets:                       compileSecrets(secrets),
				ClusterTrustBundles:           tc.bundles,
				ClusterTrustBundleUnavailable: tc.apiUnavailable,
			})

			cg := compiled.Gateways[types.NamespacedName{Namespace: "default", Name: "gw-test"}]
			if cg == nil || len(cg.EffectiveListeners) != 1 {
				t.Fatalf("expected 1 effective listener, got %+v", cg)
			}
			info := cg.EffectiveListeners[0].ListenerInfo
			var resolved, accepted *metav1.Condition
			for i := range info.Conditions {
				c := &info.Conditions[i]
				switch c.Type {
				case string(gatewayv1.ListenerConditionResolvedRefs):
					resolved = c
				case string(gatewayv1.ListenerConditionAccepted):
					accepted = c
				}
			}
			if resolved == nil || resolved.Status != tc.wantRefsStatus || resolved.Reason != string(tc.wantRefsReason) {
				t.Errorf("ResolvedRefs = %+v, want status=%s reason=%s", resolved, tc.wantRefsStatus, tc.wantRefsReason)
			}
			if accepted == nil || accepted.Status != tc.wantAccStatus || accepted.Reason != string(tc.wantAccReason) {
				t.Errorf("Accepted = %+v, want status=%s reason=%s", accepted, tc.wantAccStatus, tc.wantAccReason)
			}
			if tc.wantMessageSubstr != "" && (resolved == nil || !strings.Contains(resolved.Message, tc.wantMessageSubstr)) {
				t.Errorf("expected ResolvedRefs message containing %q, got %v", tc.wantMessageSubstr, resolved)
			}
			if tc.wantClientCA {
				if info.ClientValidation == nil || len(info.ClientValidation.CACertPEMs) != 1 || string(info.ClientValidation.CACertPEMs[0]) != string(caCertPEM) {
					t.Errorf("expected ClientValidation.CACertPEMs to match ClusterTrustBundle PEM, got %+v", info.ClientValidation)
				}
			} else if info.ClientValidation != nil {
				t.Errorf("expected nil ClientValidation on error, got %+v", info.ClientValidation)
			}
		})
	}
}

func TestState_ClusterTrustBundleUpdatesTriggerRecompute(t *testing.T) {
	caCertPEM, _ := generateTestCertPEM(t, "ca.example.com")
	serverCertPEM, serverKeyPEM := generateTestCertPEM(t, "server.example.com")

	st := NewState()
	st.SetControllerName("test-controller")
	st.UpsertGatewayClass(&gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "test-class"},
		Spec:       gatewayv1.GatewayClassSpec{ControllerName: "test-controller"},
	})
	st.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "server-cert"},
		Data:       map[string][]byte{corev1.TLSCertKey: serverCertPEM, corev1.TLSPrivateKeyKey: serverKeyPEM},
	})
	st.UpsertGateway(&gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw"},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "test-class",
			Listeners: []gatewayv1.Listener{{
				Name:     "https",
				Port:     443,
				Protocol: gatewayv1.HTTPSProtocolType,
				TLS: &gatewayv1.ListenerTLSConfig{
					Mode:            Ptr(gatewayv1.TLSModeTerminate),
					CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "server-cert"}},
				},
			}},
			TLS: &gatewayv1.GatewayTLSConfig{
				Frontend: &gatewayv1.FrontendTLSConfig{
					Default: gatewayv1.TLSConfig{
						Validation: &gatewayv1.FrontendTLSValidation{
							CACertificateRefs: []gatewayv1.ObjectReference{{
								Group: ClusterTrustBundleGroup,
								Kind:  ClusterTrustBundleKind,
								Name:  "example.com:ca",
							}},
						},
					},
				},
			},
		},
	})

	st.Recompute()
	if status, ok := st.GetDesiredGatewayStatus(types.NamespacedName{Namespace: "default", Name: "gw"}); !ok || len(status.Listeners) != 1 {
		t.Fatalf("expected gateway status with 1 listener, got %+v (ok=%v)", status, ok)
	} else if c := findCondition(status.Listeners[0].Conditions, string(gatewayv1.ListenerConditionResolvedRefs)); c == nil || c.Status != metav1.ConditionFalse {
		t.Fatalf("expected ResolvedRefs=False before bundle exists, got %+v", c)
	}

	st.UpsertClusterTrustBundle("example.com:ca", string(caCertPEM))
	st.Recompute()
	if status, ok := st.GetDesiredGatewayStatus(types.NamespacedName{Namespace: "default", Name: "gw"}); !ok || len(status.Listeners) != 1 {
		t.Fatalf("expected gateway status with 1 listener, got %+v (ok=%v)", status, ok)
	} else if c := findCondition(status.Listeners[0].Conditions, string(gatewayv1.ListenerConditionResolvedRefs)); c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("expected ResolvedRefs=True after UpsertClusterTrustBundle, got %+v", c)
	}

	st.DeleteClusterTrustBundle("example.com:ca")
	st.Recompute()
	if status, ok := st.GetDesiredGatewayStatus(types.NamespacedName{Namespace: "default", Name: "gw"}); !ok || len(status.Listeners) != 1 {
		t.Fatalf("expected gateway status with 1 listener, got %+v (ok=%v)", status, ok)
	} else if c := findCondition(status.Listeners[0].Conditions, string(gatewayv1.ListenerConditionResolvedRefs)); c == nil || c.Status != metav1.ConditionFalse {
		t.Fatalf("expected ResolvedRefs=False after DeleteClusterTrustBundle, got %+v", c)
	}
}
