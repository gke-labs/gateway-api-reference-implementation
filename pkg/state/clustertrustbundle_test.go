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
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "backend-svc"},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "https", Port: 443}}},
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
			CommonRouteSpec: gatewayv1.CommonRouteSpec{ParentRefs: []gatewayv1.ParentReference{{Name: "gw"}}},
			Rules: []gatewayv1.HTTPRouteRule{{BackendRefs: []gatewayv1.HTTPBackendRef{{BackendRef: gatewayv1.BackendRef{
				BackendObjectReference: gatewayv1.BackendObjectReference{Name: "backend-svc", Port: Ptr(gatewayv1.PortNumber(443))},
			}}}}},
		},
	}
	policy := &gatewayv1.BackendTLSPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "btls", Generation: 1},
		Spec: gatewayv1.BackendTLSPolicySpec{
			TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{{LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{Kind: "Service", Name: "backend-svc"}}},
			Validation: gatewayv1.BackendTLSPolicyValidation{
				Hostname:          "backend.example.com",
				CACertificateRefs: []gatewayv1.LocalObjectReference{{Group: ClusterTrustBundleGroup, Kind: ClusterTrustBundleKind, Name: "example.com:backend-ca"}},
			},
		},
	}

	for _, tc := range []struct {
		name, trustBundle string
		wantValid         bool
	}{
		{name: "valid", trustBundle: string(certPEM), wantValid: true},
		{name: "invalid PEM", trustBundle: "not-a-cert", wantValid: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			compiled := CompileModel(ModelInputs{
				Gateways:            []*gatewayv1.Gateway{gw},
				HTTPRoutes:          []*gatewayv1.HTTPRoute{route},
				Services:            map[types.NamespacedName]*corev1.Service{{Namespace: "default", Name: "backend-svc"}: svc},
				BackendTLSPolicies:  []*gatewayv1.BackendTLSPolicy{policy},
				ClusterTrustBundles: map[string]string{"example.com:backend-ca": tc.trustBundle},
			})

			status := ComputeDesiredBackendTLSPolicyStatus(policy, compiled, nil, "test-controller")
			if len(status.Ancestors) != 1 {
				t.Fatalf("expected 1 ancestor, got %d", len(status.Ancestors))
			}
			accepted := FindCondition(status.Ancestors[0].Conditions, string(gatewayv1.PolicyConditionAccepted))
			resolved := FindCondition(status.Ancestors[0].Conditions, string(gatewayv1.BackendTLSPolicyConditionResolvedRefs))
			backend := compiled.HTTPRoutes[types.NamespacedName{Namespace: "default", Name: "route"}].RouteState.Internal.Rules[0].Backends[0]

			if tc.wantValid {
				if accepted == nil || accepted.Status != metav1.ConditionTrue || resolved == nil || resolved.Status != metav1.ConditionTrue {
					t.Fatalf("expected Accepted=True and ResolvedRefs=True, got accepted=%+v resolved=%+v", accepted, resolved)
				}
				if backend.Error != nil || backend.TLSConfig == nil || len(backend.TLSConfig.CACerts) != 1 || string(backend.TLSConfig.CACerts[0]) != string(certPEM) {
					t.Errorf("expected backend TLSConfig.CACerts to match ClusterTrustBundle PEM, got err=%+v tls=%+v", backend.Error, backend.TLSConfig)
				}
				return
			}
			if accepted == nil || accepted.Status != metav1.ConditionFalse || accepted.Reason != string(gatewayv1.BackendTLSPolicyReasonNoValidCACertificate) ||
				resolved == nil || resolved.Status != metav1.ConditionFalse || resolved.Reason != string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef) {
				t.Errorf("expected invalid CA conditions, got accepted=%+v resolved=%+v", accepted, resolved)
			}
			if backend.Error == nil {
				t.Errorf("expected backend error for invalid PEM, got nil")
			}
		})
	}
}

func TestClusterTrustBundle_FrontendValidation(t *testing.T) {
	serverCertPEM, serverKeyPEM := generateTestCertPEM(t, "server.example.com")
	caCertPEM, _ := generateTestCertPEM(t, "client-ca.example.com")
	secrets := compileSecrets(map[types.NamespacedName]*corev1.Secret{
		{Namespace: "default", Name: "server-cert"}: {
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "server-cert"},
			Data:       map[string][]byte{corev1.TLSCertKey: serverCertPEM, corev1.TLSPrivateKeyKey: serverKeyPEM},
		},
	})

	for _, tc := range []struct {
		name, trustBundle, wantMsgSubstr string
		namespace                        *gatewayv1.Namespace
		wantValid                        bool
	}{
		{name: "valid", trustBundle: string(caCertPEM), wantValid: true},
		{name: "invalid PEM", trustBundle: "not-valid-pem"},
		{name: "non-empty namespace rejected", trustBundle: string(caCertPEM), namespace: Ptr(gatewayv1.Namespace("default")), wantMsgSubstr: "must not specify namespace"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw := &gatewayv1.Gateway{
				ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "gw-test"},
				Spec: gatewayv1.GatewaySpec{
					GatewayClassName: "test-class",
					Listeners: []gatewayv1.Listener{{
						Name: "https", Port: 443, Protocol: gatewayv1.HTTPSProtocolType,
						TLS: &gatewayv1.ListenerTLSConfig{
							Mode:            Ptr(gatewayv1.TLSModeTerminate),
							CertificateRefs: []gatewayv1.SecretObjectReference{{Name: "server-cert"}},
						},
					}},
					TLS: &gatewayv1.GatewayTLSConfig{
						Frontend: &gatewayv1.FrontendTLSConfig{
							Default: gatewayv1.TLSConfig{Validation: &gatewayv1.FrontendTLSValidation{
								CACertificateRefs: []gatewayv1.ObjectReference{{
									Group: ClusterTrustBundleGroup, Kind: ClusterTrustBundleKind, Namespace: tc.namespace, Name: "example.com:client-ca",
								}},
							}},
						},
					},
				},
			}

			compiled := CompileModel(ModelInputs{
				Gateways:            []*gatewayv1.Gateway{gw},
				Secrets:             secrets,
				ClusterTrustBundles: map[string]string{"example.com:client-ca": tc.trustBundle},
			})

			info := compiled.Gateways[types.NamespacedName{Namespace: "default", Name: "gw-test"}].EffectiveListeners[0].ListenerInfo
			resolved := FindCondition(info.Conditions, string(gatewayv1.ListenerConditionResolvedRefs))
			accepted := FindCondition(info.Conditions, string(gatewayv1.ListenerConditionAccepted))

			if tc.wantValid {
				if resolved == nil || resolved.Status != metav1.ConditionTrue || accepted == nil || accepted.Status != metav1.ConditionTrue {
					t.Fatalf("expected ResolvedRefs=True and Accepted=True, got resolved=%+v accepted=%+v", resolved, accepted)
				}
				if info.ClientValidation == nil || len(info.ClientValidation.CACertPEMs) != 1 || string(info.ClientValidation.CACertPEMs[0]) != string(caCertPEM) {
					t.Errorf("expected ClientValidation.CACertPEMs to match ClusterTrustBundle PEM, got %+v", info.ClientValidation)
				}
				return
			}
			if resolved == nil || resolved.Status != metav1.ConditionFalse || resolved.Reason != string(gatewayv1.ListenerReasonInvalidCACertificateRef) ||
				accepted == nil || accepted.Status != metav1.ConditionFalse || accepted.Reason != string(gatewayv1.ListenerReasonNoValidCACertificate) {
				t.Errorf("expected invalid CA conditions, got resolved=%+v accepted=%+v", resolved, accepted)
			}
			if tc.wantMsgSubstr != "" && (resolved == nil || !strings.Contains(resolved.Message, tc.wantMsgSubstr)) {
				t.Errorf("expected ResolvedRefs message containing %q, got %+v", tc.wantMsgSubstr, resolved)
			}
			if info.ClientValidation != nil {
				t.Errorf("expected nil ClientValidation on error, got %+v", info.ClientValidation)
			}
		})
	}
}
