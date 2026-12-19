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
	"net/http"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func TestParseExtProcServiceAnnotation(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantNS   string
		wantSvc  string
		wantPort int32
		wantErr  bool
	}{
		{
			name:     "valid service and port",
			input:    "redirect-system/k8s-redirect-extproc:9001",
			wantNS:   "redirect-system",
			wantSvc:  "k8s-redirect-extproc",
			wantPort: 9001,
		},
		{
			name:     "valid minimum port",
			input:    "default/svc:1",
			wantNS:   "default",
			wantSvc:  "svc",
			wantPort: 1,
		},
		{
			name:     "valid maximum port",
			input:    "123-ns/a:65535",
			wantNS:   "123-ns",
			wantSvc:  "a",
			wantPort: 65535,
		},
		{name: "empty string", input: "", wantErr: true},
		{name: "missing slash", input: "svc:9001", wantErr: true},
		{name: "extra slash", input: "ns/svc/extra:9001", wantErr: true},
		{name: "url scheme rejected", input: "http://ns/svc:9001", wantErr: true},
		{name: "missing port", input: "ns/svc", wantErr: true},
		{name: "empty port", input: "ns/svc:", wantErr: true},
		{name: "extra colon", input: "ns/svc:9001:9002", wantErr: true},
		{name: "ipv4 rejected", input: "default/127.0.0.1:9001", wantErr: true},
		{name: "ipv6 rejected", input: "default/[::1]:9001", wantErr: true},
		{name: "fqdn rejected", input: "default/svc.default.svc.cluster.local:9001", wantErr: true},
		{name: "uppercase namespace rejected", input: "Default/svc:9001", wantErr: true},
		{name: "uppercase service rejected", input: "default/Svc:9001", wantErr: true},
		{name: "numeric leading service rejected", input: "default/123svc:9001", wantErr: true},
		{name: "port zero rejected", input: "default/svc:0", wantErr: true},
		{name: "port out of range rejected", input: "default/svc:65536", wantErr: true},
		{name: "negative port rejected", input: "default/svc:-1", wantErr: true},
		{name: "plus sign port rejected", input: "default/svc:+9001", wantErr: true},
		{name: "leading zero port rejected", input: "default/svc:09001", wantErr: true},
		{name: "non-numeric port rejected", input: "default/svc:grpc", wantErr: true},
		{name: "leading whitespace rejected", input: " default/svc:9001", wantErr: true},
		{name: "trailing whitespace rejected", input: "default/svc:9001 ", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ns, svc, port, err := ParseExtProcServiceAnnotation(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseExtProcServiceAnnotation(%q) succeeded (%s/%s:%d), want error", tc.input, ns, svc, port)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseExtProcServiceAnnotation(%q) returned unexpected error: %v", tc.input, err)
			}
			if ns != tc.wantNS || svc != tc.wantSvc || port != tc.wantPort {
				t.Errorf("ParseExtProcServiceAnnotation(%q) = (%q, %q, %d), want (%q, %q, %d)",
					tc.input, ns, svc, port, tc.wantNS, tc.wantSvc, tc.wantPort)
			}
		})
	}
}

func makeExtProcTestGateway(ns, name string, clientCertRef *gatewayv1.SecretObjectReference) *gatewayv1.Gateway {
	gw := &gatewayv1.Gateway{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
		},
		Spec: gatewayv1.GatewaySpec{
			GatewayClassName: "test-class",
			Listeners: []gatewayv1.Listener{
				{
					Name:     "http",
					Protocol: gatewayv1.HTTPProtocolType,
					Port:     80,
				},
			},
		},
	}
	if clientCertRef != nil {
		gw.Spec.TLS = &gatewayv1.GatewayTLSConfig{
			Backend: &gatewayv1.GatewayBackendTLS{
				ClientCertificateRef: clientCertRef,
			},
		}
	}
	return gw
}

func makeExtProcTestGatewayClass() *gatewayv1.GatewayClass {
	return &gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "test-class"},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: "example.io/controller",
		},
	}
}

func findRouteCondition(conditions []metav1.Condition, condType string) *metav1.Condition {
	for i := range conditions {
		if conditions[i].Type == condType {
			return &conditions[i]
		}
	}
	return nil
}

func TestCompileHTTPRoute_ExtensionRef_Section13Conditions(t *testing.T) {
	const controllerName = "example.io/controller"
	vanityGK := schema.GroupKind{Group: "redirect.k8s.io", Kind: "VanityRedirect"}
	goGetGK := schema.GroupKind{Group: "redirect.k8s.io", Kind: "GoGetResponder"}
	extSvcKey := types.NamespacedName{Namespace: "redirect-system", Name: "k8s-redirect-extproc"}
	appSvcKey := types.NamespacedName{Namespace: "k8s-io", Name: "static-files"}

	validCertPEM, _ := generateTestCertPEM(t, "extproc.redirect-system.svc")
	validCAConfigMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "redirect-system",
			Name:      "extproc-ca",
		},
		Data: map[string]string{
			"ca.crt": string(validCertPEM),
		},
	}
	invalidCAConfigMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "redirect-system",
			Name:      "bad-ca",
		},
		Data: map[string]string{
			"ca.crt": "not-valid-pem",
		},
	}

	baseExtService := func() *corev1.Service {
		return &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: extSvcKey.Namespace,
				Name:      extSvcKey.Name,
			},
			Spec: corev1.ServiceSpec{
				Type: corev1.ServiceTypeClusterIP,
				Ports: []corev1.ServicePort{
					{Name: "grpc", Port: 9001},
					{Name: "grpc-tls", Port: 9443},
				},
			},
		}
	}

	baseAppService := func() *corev1.Service {
		return &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: appSvcKey.Namespace,
				Name:      appSvcKey.Name,
			},
			Spec: corev1.ServiceSpec{
				Type:  corev1.ServiceTypeClusterIP,
				Ports: []corev1.ServicePort{{Name: "http", Port: 8080}},
			},
		}
	}

	baseRoute := func(rules ...gatewayv1.HTTPRouteRule) *gatewayv1.HTTPRoute {
		return &gatewayv1.HTTPRoute{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:  "k8s-io",
				Name:       "git-k8s-io",
				Generation: 3,
			},
			Spec: gatewayv1.HTTPRouteSpec{
				CommonRouteSpec: gatewayv1.CommonRouteSpec{
					ParentRefs: []gatewayv1.ParentReference{
						{Name: "test-gw"},
					},
				},
				Rules: rules,
			},
		}
	}

	vanityExtFilter := gatewayv1.HTTPRouteFilter{
		Type: gatewayv1.HTTPRouteFilterExtensionRef,
		ExtensionRef: &gatewayv1.LocalObjectReference{
			Group: "redirect.k8s.io",
			Kind:  "VanityRedirect",
			Name:  "git-k8s-io",
		},
	}
	redirectFilter := gatewayv1.HTTPRouteFilter{
		Type: gatewayv1.HTTPRouteFilterRequestRedirect,
		RequestRedirect: &gatewayv1.HTTPRequestRedirectFilter{
			StatusCode: Ptr(302),
		},
	}

	tests := []struct {
		name               string
		route              *gatewayv1.HTTPRoute
		extProcServices    map[schema.GroupKind]string
		services           map[types.NamespacedName]*corev1.Service
		backendTLSPolicies []*gatewayv1.BackendTLSPolicy
		configMaps         map[types.NamespacedName]*corev1.ConfigMap
		wantAccepted       metav1.ConditionStatus
		wantAcceptedReason string
		wantResolved       metav1.ConditionStatus
		wantResolvedReason string
		wantRuleError500   bool
		checkCompiled      func(t *testing.T, compiled *CompiledModel, rule InternalRule)
	}{
		{
			name: "row 1a: missing extensionRef object",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{
					{Type: gatewayv1.HTTPRouteFilterExtensionRef},
				},
			}),
			wantAccepted:       metav1.ConditionFalse,
			wantAcceptedReason: string(gatewayv1.RouteReasonUnsupportedValue),
			wantResolved:       metav1.ConditionTrue,
			wantResolvedReason: string(gatewayv1.RouteReasonResolvedRefs),
			wantRuleError500:   true,
		},
		{
			name: "row 1b: missing extensionRef kind",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{
					{
						Type: gatewayv1.HTTPRouteFilterExtensionRef,
						ExtensionRef: &gatewayv1.LocalObjectReference{
							Group: "redirect.k8s.io",
							Name:  "git-k8s-io",
						},
					},
				},
			}),
			wantAccepted:       metav1.ConditionFalse,
			wantAcceptedReason: string(gatewayv1.RouteReasonUnsupportedValue),
			wantResolved:       metav1.ConditionTrue,
			wantResolvedReason: string(gatewayv1.RouteReasonResolvedRefs),
			wantRuleError500:   true,
		},
		{
			name: "row 1c: missing extensionRef name",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{
					{
						Type: gatewayv1.HTTPRouteFilterExtensionRef,
						ExtensionRef: &gatewayv1.LocalObjectReference{
							Group: "redirect.k8s.io",
							Kind:  "VanityRedirect",
						},
					},
				},
			}),
			wantAccepted:       metav1.ConditionFalse,
			wantAcceptedReason: string(gatewayv1.RouteReasonUnsupportedValue),
			wantResolved:       metav1.ConditionTrue,
			wantResolvedReason: string(gatewayv1.RouteReasonResolvedRefs),
			wantRuleError500:   true,
		},
		{
			name: "row 2a: ExtensionRef before RequestRedirect in same rule",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{vanityExtFilter, redirectFilter},
			}),
			extProcServices:    map[schema.GroupKind]string{vanityGK: "redirect-system/k8s-redirect-extproc:9001"},
			services:           map[types.NamespacedName]*corev1.Service{extSvcKey: baseExtService()},
			wantAccepted:       metav1.ConditionFalse,
			wantAcceptedReason: string(gatewayv1.RouteReasonIncompatibleFilters),
			wantResolved:       metav1.ConditionTrue,
			wantResolvedReason: string(gatewayv1.RouteReasonResolvedRefs),
			wantRuleError500:   true,
			checkCompiled: func(t *testing.T, _ *CompiledModel, rule InternalRule) {
				if rule.Redirect != nil {
					t.Errorf("expected rule.Redirect to be cleared when IncompatibleFilters occurs")
				}
				if len(rule.ExtensionRefs) != 0 {
					t.Errorf("expected rule.ExtensionRefs to be cleared, got %d", len(rule.ExtensionRefs))
				}
			},
		},
		{
			name: "row 2b: RequestRedirect before ExtensionRef with missing CRD leaves ResolvedRefs unchanged",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{redirectFilter, vanityExtFilter},
			}),
			wantAccepted:       metav1.ConditionFalse,
			wantAcceptedReason: string(gatewayv1.RouteReasonIncompatibleFilters),
			wantResolved:       metav1.ConditionTrue,
			wantResolvedReason: string(gatewayv1.RouteReasonResolvedRefs),
			wantRuleError500:   true,
			checkCompiled: func(t *testing.T, _ *CompiledModel, rule InternalRule) {
				if rule.Redirect != nil {
					t.Errorf("expected rule.Redirect to be nil so proxy returns 500 rather than redirecting")
				}
			},
		},
		{
			name: "row 3a: CRD not installed or missing annotation",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{vanityExtFilter},
			}),
			wantAccepted:       metav1.ConditionTrue,
			wantAcceptedReason: string(gatewayv1.RouteReasonAccepted),
			wantResolved:       metav1.ConditionFalse,
			wantResolvedReason: string(gatewayv1.RouteReasonInvalidKind),
			wantRuleError500:   true,
		},
		{
			name: "row 3b: core group ExtensionRef without CRD annotation",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{
					{
						Type: gatewayv1.HTTPRouteFilterExtensionRef,
						ExtensionRef: &gatewayv1.LocalObjectReference{
							Group: "",
							Kind:  "ConfigMap",
							Name:  "my-cm",
						},
					},
				},
			}),
			wantAccepted:       metav1.ConditionTrue,
			wantAcceptedReason: string(gatewayv1.RouteReasonAccepted),
			wantResolved:       metav1.ConditionFalse,
			wantResolvedReason: string(gatewayv1.RouteReasonInvalidKind),
			wantRuleError500:   true,
		},
		{
			name: "row 4a: malformed ext-proc-service annotation",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{vanityExtFilter},
			}),
			extProcServices:    map[schema.GroupKind]string{vanityGK: "http://169.254.169.254:80"},
			services:           map[types.NamespacedName]*corev1.Service{extSvcKey: baseExtService()},
			wantAccepted:       metav1.ConditionTrue,
			wantAcceptedReason: string(gatewayv1.RouteReasonAccepted),
			wantResolved:       metav1.ConditionFalse,
			wantResolvedReason: RouteReasonInvalidExtensionRef,
			wantRuleError500:   true,
		},
		{
			name: "row 4b: empty ext-proc-service annotation",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{vanityExtFilter},
			}),
			extProcServices:    map[schema.GroupKind]string{vanityGK: ""},
			wantAccepted:       metav1.ConditionTrue,
			wantAcceptedReason: string(gatewayv1.RouteReasonAccepted),
			wantResolved:       metav1.ConditionFalse,
			wantResolvedReason: RouteReasonInvalidExtensionRef,
			wantRuleError500:   true,
		},
		{
			name: "row 4c: ExternalName Service rejected with InvalidExtensionRef",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{vanityExtFilter},
			}),
			extProcServices: map[schema.GroupKind]string{vanityGK: "redirect-system/k8s-redirect-extproc:9001"},
			services: map[types.NamespacedName]*corev1.Service{
				extSvcKey: {
					ObjectMeta: metav1.ObjectMeta{
						Namespace: extSvcKey.Namespace,
						Name:      extSvcKey.Name,
					},
					Spec: corev1.ServiceSpec{
						Type:         corev1.ServiceTypeExternalName,
						ExternalName: "metadata.google.internal",
					},
				},
			},
			wantAccepted:       metav1.ConditionTrue,
			wantAcceptedReason: string(gatewayv1.RouteReasonAccepted),
			wantResolved:       metav1.ConditionFalse,
			wantResolvedReason: RouteReasonInvalidExtensionRef,
			wantRuleError500:   true,
		},
		{
			name: "row 5a: target Service missing",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{vanityExtFilter},
			}),
			extProcServices:    map[schema.GroupKind]string{vanityGK: "redirect-system/k8s-redirect-extproc:9001"},
			services:           map[types.NamespacedName]*corev1.Service{},
			wantAccepted:       metav1.ConditionTrue,
			wantAcceptedReason: string(gatewayv1.RouteReasonAccepted),
			wantResolved:       metav1.ConditionFalse,
			wantResolvedReason: string(gatewayv1.RouteReasonBackendNotFound),
			wantRuleError500:   true,
		},
		{
			name: "row 5b: target Service missing declared port",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{vanityExtFilter},
			}),
			extProcServices:    map[schema.GroupKind]string{vanityGK: "redirect-system/k8s-redirect-extproc:9999"},
			services:           map[types.NamespacedName]*corev1.Service{extSvcKey: baseExtService()},
			wantAccepted:       metav1.ConditionTrue,
			wantAcceptedReason: string(gatewayv1.RouteReasonAccepted),
			wantResolved:       metav1.ConditionFalse,
			wantResolvedReason: string(gatewayv1.RouteReasonBackendNotFound),
			wantRuleError500:   true,
		},
		{
			name: "row 6a: invalid BackendTLSPolicy (missing CA ConfigMap)",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{vanityExtFilter},
			}),
			extProcServices: map[schema.GroupKind]string{vanityGK: "redirect-system/k8s-redirect-extproc:9443"},
			services:        map[types.NamespacedName]*corev1.Service{extSvcKey: baseExtService()},
			backendTLSPolicies: []*gatewayv1.BackendTLSPolicy{
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "redirect-system", Name: "extproc-tls"},
					Spec: gatewayv1.BackendTLSPolicySpec{
						TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
							{
								LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
									Kind: "Service",
									Name: "k8s-redirect-extproc",
								},
							},
						},
						Validation: gatewayv1.BackendTLSPolicyValidation{
							Hostname: "extproc.redirect-system.svc",
							CACertificateRefs: []gatewayv1.LocalObjectReference{
								{Kind: "ConfigMap", Name: "missing-ca"},
							},
						},
					},
				},
			},
			wantAccepted:       metav1.ConditionTrue,
			wantAcceptedReason: string(gatewayv1.RouteReasonAccepted),
			wantResolved:       metav1.ConditionFalse,
			wantResolvedReason: string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef),
			wantRuleError500:   true,
			checkCompiled: func(t *testing.T, compiled *CompiledModel, rule InternalRule) {
				if len(rule.ExtensionRefs) != 0 {
					t.Errorf("expected rule.ExtensionRefs to be cleared on invalid BackendTLSPolicy, got %d", len(rule.ExtensionRefs))
				}
				policy := compiled.BackendTLSPolicies.PolicyForService(extSvcKey, "grpc-tls")
				if policy == nil {
					t.Fatalf("expected BackendTLSPolicy for %v", extSvcKey)
				}
				policyStatus := ComputeDesiredBackendTLSPolicyStatus(policy, compiled, nil, controllerName)
				if len(policyStatus.Ancestors) != 1 || string(policyStatus.Ancestors[0].AncestorRef.Name) != "test-gw" {
					t.Fatalf("expected invalid BackendTLSPolicy to retain Gateway ancestor status for test-gw, got %+v", policyStatus.Ancestors)
				}
				resolvedCondition := findRouteCondition(policyStatus.Ancestors[0].Conditions, string(gatewayv1.BackendTLSPolicyConditionResolvedRefs))
				if resolvedCondition == nil || resolvedCondition.Status != metav1.ConditionFalse || resolvedCondition.Reason != string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef) {
					t.Errorf("expected policy ancestor ResolvedRefs=False (InvalidCACertificateRef), got %+v", resolvedCondition)
				}
			},
		},
		{
			name: "row 6b: invalid BackendTLSPolicy (malformed CA PEM)",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{vanityExtFilter},
			}),
			extProcServices: map[schema.GroupKind]string{vanityGK: "redirect-system/k8s-redirect-extproc:9443"},
			services:        map[types.NamespacedName]*corev1.Service{extSvcKey: baseExtService()},
			configMaps: map[types.NamespacedName]*corev1.ConfigMap{
				{Namespace: "redirect-system", Name: "bad-ca"}: invalidCAConfigMap,
			},
			backendTLSPolicies: []*gatewayv1.BackendTLSPolicy{
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "redirect-system", Name: "extproc-tls"},
					Spec: gatewayv1.BackendTLSPolicySpec{
						TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
							{
								LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
									Kind: "Service",
									Name: "k8s-redirect-extproc",
								},
							},
						},
						Validation: gatewayv1.BackendTLSPolicyValidation{
							Hostname: "extproc.redirect-system.svc",
							CACertificateRefs: []gatewayv1.LocalObjectReference{
								{Kind: "ConfigMap", Name: "bad-ca"},
							},
						},
					},
				},
			},
			wantAccepted:       metav1.ConditionTrue,
			wantAcceptedReason: string(gatewayv1.RouteReasonAccepted),
			wantResolved:       metav1.ConditionFalse,
			wantResolvedReason: string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef),
			wantRuleError500:   true,
		},
		{
			name: "row 6c: invalid BackendTLSPolicy (unsupported CA ref kind)",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{vanityExtFilter},
			}),
			extProcServices: map[schema.GroupKind]string{vanityGK: "redirect-system/k8s-redirect-extproc:9443"},
			services:        map[types.NamespacedName]*corev1.Service{extSvcKey: baseExtService()},
			backendTLSPolicies: []*gatewayv1.BackendTLSPolicy{
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "redirect-system", Name: "extproc-tls"},
					Spec: gatewayv1.BackendTLSPolicySpec{
						TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
							{
								LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
									Kind: "Service",
									Name: "k8s-redirect-extproc",
								},
							},
						},
						Validation: gatewayv1.BackendTLSPolicyValidation{
							Hostname: "extproc.redirect-system.svc",
							CACertificateRefs: []gatewayv1.LocalObjectReference{
								{Kind: "Secret", Name: "unsupported-secret"},
							},
						},
					},
				},
			},
			wantAccepted:       metav1.ConditionTrue,
			wantAcceptedReason: string(gatewayv1.RouteReasonAccepted),
			wantResolved:       metav1.ConditionFalse,
			wantResolvedReason: string(gatewayv1.BackendTLSPolicyReasonInvalidKind),
			wantRuleError500:   true,
		},
		{
			name: "row 6d: invalid BackendTLSPolicy (unsupported wellKnownCACertificates)",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{vanityExtFilter},
			}),
			extProcServices: map[schema.GroupKind]string{vanityGK: "redirect-system/k8s-redirect-extproc:9443"},
			services:        map[types.NamespacedName]*corev1.Service{extSvcKey: baseExtService()},
			backendTLSPolicies: []*gatewayv1.BackendTLSPolicy{
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "redirect-system", Name: "extproc-tls"},
					Spec: gatewayv1.BackendTLSPolicySpec{
						TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
							{
								LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
									Kind: "Service",
									Name: "k8s-redirect-extproc",
								},
							},
						},
						Validation: gatewayv1.BackendTLSPolicyValidation{
							Hostname:                "extproc.redirect-system.svc",
							WellKnownCACertificates: Ptr(gatewayv1.WellKnownCACertificatesType("CustomUnknown")),
						},
					},
				},
			},
			wantAccepted:       metav1.ConditionTrue,
			wantAcceptedReason: string(gatewayv1.RouteReasonAccepted),
			wantResolved:       metav1.ConditionFalse,
			wantResolvedReason: string(gatewayv1.BackendTLSPolicyReasonInvalidKind),
			wantRuleError500:   true,
		},
		{
			name: "row 7a: valid ExtensionRef without backendRefs (plaintext h2c)",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Name:    Ptr(gatewayv1.SectionName("vanity-redirects")),
				Filters: []gatewayv1.HTTPRouteFilter{vanityExtFilter},
			}),
			extProcServices:    map[schema.GroupKind]string{vanityGK: "redirect-system/k8s-redirect-extproc:9001"},
			services:           map[types.NamespacedName]*corev1.Service{extSvcKey: baseExtService()},
			wantAccepted:       metav1.ConditionTrue,
			wantAcceptedReason: string(gatewayv1.RouteReasonAccepted),
			wantResolved:       metav1.ConditionTrue,
			wantResolvedReason: string(gatewayv1.RouteReasonResolvedRefs),
			checkCompiled: func(t *testing.T, _ *CompiledModel, rule InternalRule) {
				if len(rule.Backends) != 0 {
					t.Errorf("expected 0 backends for ExtensionRef-only rule, got %d", len(rule.Backends))
				}
				if len(rule.ExtensionRefs) != 1 {
					t.Fatalf("expected 1 ExtensionRef, got %d", len(rule.ExtensionRefs))
				}
				got := rule.ExtensionRefs[0]
				if got.Group != "redirect.k8s.io" || got.Kind != "VanityRedirect" ||
					got.Namespace != "k8s-io" || got.Name != "git-k8s-io" {
					t.Errorf("unexpected extension identity: %+v", got)
				}
				if got.RouteNamespace != "k8s-io" || got.RouteName != "git-k8s-io" || got.RouteRuleName != "vanity-redirects" {
					t.Errorf("unexpected route identity: %+v", got)
				}
				if got.ServiceNamespace != "redirect-system" || got.ServiceName != "k8s-redirect-extproc" ||
					got.Host != "k8s-redirect-extproc.redirect-system.svc.cluster.local" || got.Port != 9001 {
					t.Errorf("unexpected target: %+v", got)
				}
				if got.TLSConfig != nil {
					t.Errorf("expected nil TLSConfig (plaintext h2c), got %+v", got.TLSConfig)
				}
			},
		},
		{
			name: "row 7b: valid ExtensionRef with fallback backendRefs and multiple filters in declaration order",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{
					{
						Type: gatewayv1.HTTPRouteFilterExtensionRef,
						ExtensionRef: &gatewayv1.LocalObjectReference{
							Group: "redirect.k8s.io",
							Kind:  "GoGetResponder",
							Name:  "k8s-go-get",
						},
					},
					vanityExtFilter,
					{
						Type: gatewayv1.HTTPRouteFilterRequestHeaderModifier,
						RequestHeaderModifier: &gatewayv1.HTTPHeaderFilter{
							Set: []gatewayv1.HTTPHeader{{Name: "X-Added", Value: "true"}},
						},
					},
				},
				BackendRefs: []gatewayv1.HTTPBackendRef{
					{
						BackendRef: gatewayv1.BackendRef{
							BackendObjectReference: gatewayv1.BackendObjectReference{
								Name: "static-files",
								Port: Ptr(gatewayv1.PortNumber(8080)),
							},
						},
					},
				},
			}),
			extProcServices: map[schema.GroupKind]string{
				goGetGK:  "redirect-system/k8s-redirect-extproc:9001",
				vanityGK: "redirect-system/k8s-redirect-extproc:9443",
			},
			services: map[types.NamespacedName]*corev1.Service{
				extSvcKey: baseExtService(),
				appSvcKey: baseAppService(),
			},
			wantAccepted:       metav1.ConditionTrue,
			wantAcceptedReason: string(gatewayv1.RouteReasonAccepted),
			wantResolved:       metav1.ConditionTrue,
			wantResolvedReason: string(gatewayv1.RouteReasonResolvedRefs),
			checkCompiled: func(t *testing.T, _ *CompiledModel, rule InternalRule) {
				if len(rule.Backends) != 1 || rule.Backends[0].Port != 8080 {
					t.Errorf("expected fallback backend on port 8080, got %+v", rule.Backends)
				}
				if len(rule.ExtensionRefs) != 2 {
					t.Fatalf("expected 2 ExtensionRefs in declaration order, got %d", len(rule.ExtensionRefs))
				}
				if rule.ExtensionRefs[0].Kind != "GoGetResponder" || rule.ExtensionRefs[0].Port != 9001 {
					t.Errorf("unexpected first ExtensionRef: %+v", rule.ExtensionRefs[0])
				}
				if rule.ExtensionRefs[1].Kind != "VanityRedirect" || rule.ExtensionRefs[1].Port != 9443 {
					t.Errorf("unexpected second ExtensionRef: %+v", rule.ExtensionRefs[1])
				}
				if rule.RequestHeaderModifier == nil {
					t.Errorf("expected RequestHeaderModifier to remain compiled alongside ExtensionRef")
				}
			},
		},
		{
			name: "row 7c: headless Service resolves TargetPort",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{vanityExtFilter},
			}),
			extProcServices: map[schema.GroupKind]string{vanityGK: "redirect-system/k8s-redirect-extproc:9001"},
			services: map[types.NamespacedName]*corev1.Service{
				extSvcKey: {
					ObjectMeta: metav1.ObjectMeta{Namespace: extSvcKey.Namespace, Name: extSvcKey.Name},
					Spec: corev1.ServiceSpec{
						ClusterIP: corev1.ClusterIPNone,
						Ports: []corev1.ServicePort{
							{Name: "grpc", Port: 9001, TargetPort: intstr.FromInt32(19001)},
						},
					},
				},
			},
			wantAccepted:       metav1.ConditionTrue,
			wantAcceptedReason: string(gatewayv1.RouteReasonAccepted),
			wantResolved:       metav1.ConditionTrue,
			wantResolvedReason: string(gatewayv1.RouteReasonResolvedRefs),
			checkCompiled: func(t *testing.T, _ *CompiledModel, rule InternalRule) {
				if len(rule.ExtensionRefs) != 1 || rule.ExtensionRefs[0].Port != 19001 {
					t.Errorf("expected headless Service targetPort 19001, got %+v", rule.ExtensionRefs)
				}
			},
		},
		{
			name: "row 7d: valid BackendTLSPolicy with port sectionName precedence and Gateway ancestor status",
			route: baseRoute(gatewayv1.HTTPRouteRule{
				Filters: []gatewayv1.HTTPRouteFilter{vanityExtFilter},
			}),
			extProcServices: map[schema.GroupKind]string{vanityGK: "redirect-system/k8s-redirect-extproc:9443"},
			services:        map[types.NamespacedName]*corev1.Service{extSvcKey: baseExtService()},
			configMaps: map[types.NamespacedName]*corev1.ConfigMap{
				{Namespace: "redirect-system", Name: "extproc-ca"}: validCAConfigMap,
			},
			backendTLSPolicies: []*gatewayv1.BackendTLSPolicy{
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "redirect-system", Name: "whole-svc-tls"},
					Spec: gatewayv1.BackendTLSPolicySpec{
						TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
							{
								LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
									Kind: "Service",
									Name: "k8s-redirect-extproc",
								},
							},
						},
						Validation: gatewayv1.BackendTLSPolicyValidation{
							Hostname:                "whole.redirect-system.svc",
							WellKnownCACertificates: Ptr(gatewayv1.WellKnownCACertificatesSystem),
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "redirect-system", Name: "port-tls"},
					Spec: gatewayv1.BackendTLSPolicySpec{
						TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
							{
								LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
									Kind: "Service",
									Name: "k8s-redirect-extproc",
								},
								SectionName: Ptr(gatewayv1.SectionName("grpc-tls")),
							},
						},
						Validation: gatewayv1.BackendTLSPolicyValidation{
							Hostname: "extproc.redirect-system.svc",
							CACertificateRefs: []gatewayv1.LocalObjectReference{
								{Kind: "ConfigMap", Name: "extproc-ca"},
							},
							SubjectAltNames: []gatewayv1.SubjectAltName{
								{
									Type: gatewayv1.URISubjectAltNameType,
									URI:  "spiffe://cluster.local/ns/redirect-system/sa/extproc",
								},
							},
						},
					},
				},
			},
			wantAccepted:       metav1.ConditionTrue,
			wantAcceptedReason: string(gatewayv1.RouteReasonAccepted),
			wantResolved:       metav1.ConditionTrue,
			wantResolvedReason: string(gatewayv1.RouteReasonResolvedRefs),
			checkCompiled: func(t *testing.T, compiled *CompiledModel, rule InternalRule) {
				if len(rule.ExtensionRefs) != 1 || rule.ExtensionRefs[0].TLSConfig == nil {
					t.Fatalf("expected TLSConfig on compiled ExtensionRef, got %+v", rule.ExtensionRefs)
				}
				tlsCfg := rule.ExtensionRefs[0].TLSConfig
				if tlsCfg.Hostname != "extproc.redirect-system.svc" {
					t.Errorf("expected section-specific policy hostname, got %q", tlsCfg.Hostname)
				}
				if len(tlsCfg.CACerts) != 1 {
					t.Errorf("expected 1 CA cert from ConfigMap, got %d", len(tlsCfg.CACerts))
				}
				if len(tlsCfg.SubjectAltNames) != 1 || string(tlsCfg.SubjectAltNames[0].URI) != "spiffe://cluster.local/ns/redirect-system/sa/extproc" {
					t.Errorf("unexpected SubjectAltNames: %+v", tlsCfg.SubjectAltNames)
				}
				// Verify BackendTLSPolicy status sees the Gateway as an ancestor via ExtensionRef.
				policyStatus := ComputeDesiredBackendTLSPolicyStatus(
					compiled.BackendTLSPolicies.PolicyForService(extSvcKey, "grpc-tls"),
					compiled,
					compileConfigMaps(map[types.NamespacedName]*corev1.ConfigMap{
						{Namespace: "redirect-system", Name: "extproc-ca"}: validCAConfigMap,
					}),
					controllerName,
				)
				if len(policyStatus.Ancestors) != 1 || string(policyStatus.Ancestors[0].AncestorRef.Name) != "test-gw" {
					t.Errorf("expected BackendTLSPolicy ancestor status for test-gw, got %+v", policyStatus.Ancestors)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gw := makeExtProcTestGateway("k8s-io", "test-gw", nil)
			compiled := CompileModel(ModelInputs{
				Gateways:           []*gatewayv1.Gateway{gw},
				GatewayClasses:     []*gatewayv1.GatewayClass{makeExtProcTestGatewayClass()},
				HTTPRoutes:         []*gatewayv1.HTTPRoute{tc.route},
				Services:           tc.services,
				BackendTLSPolicies: tc.backendTLSPolicies,
				ConfigMaps:         compileConfigMaps(tc.configMaps),
				ExtProcServices:    tc.extProcServices,
				ControllerName:     controllerName,
			})

			routeKey := types.NamespacedName{Namespace: tc.route.Namespace, Name: tc.route.Name}
			compiledRoute := compiled.HTTPRoutes[routeKey]
			if compiledRoute == nil {
				t.Fatalf("compiled HTTPRoute not found")
			}

			status := ComputeDesiredHTTPRouteStatus(tc.route, compiledRoute, controllerName)
			if len(status.Parents) != 1 {
				t.Fatalf("expected 1 parent status, got %d", len(status.Parents))
			}

			accepted := findRouteCondition(status.Parents[0].Conditions, string(gatewayv1.RouteConditionAccepted))
			if accepted == nil {
				t.Fatalf("Accepted condition missing")
			}
			if accepted.Status != tc.wantAccepted || accepted.Reason != tc.wantAcceptedReason {
				t.Errorf("Accepted = (%s, %s, %q), want (%s, %s)",
					accepted.Status, accepted.Reason, accepted.Message, tc.wantAccepted, tc.wantAcceptedReason)
			}

			resolved := findRouteCondition(status.Parents[0].Conditions, string(gatewayv1.RouteConditionResolvedRefs))
			if resolved == nil {
				t.Fatalf("ResolvedRefs condition missing")
			}
			if resolved.Status != tc.wantResolved || resolved.Reason != tc.wantResolvedReason {
				t.Errorf("ResolvedRefs = (%s, %s, %q), want (%s, %s)",
					resolved.Status, resolved.Reason, resolved.Message, tc.wantResolved, tc.wantResolvedReason)
			}

			rule := compiledRoute.RouteState.Internal.Rules[0]
			if tc.wantRuleError500 {
				if rule.Error == nil || rule.Error.HTTPStatusCode != http.StatusInternalServerError {
					t.Errorf("expected rule.Error with HTTP 500, got %+v", rule.Error)
				}
			} else if rule.Error != nil {
				t.Errorf("expected nil rule.Error, got %+v", rule.Error)
			}

			if tc.checkCompiled != nil {
				tc.checkCompiled(t, compiled, rule)
			}
		})
	}
}

func TestExtensionRef_MultiRuleIsolation(t *testing.T) {
	const controllerName = "example.io/controller"
	vanityGK := schema.GroupKind{Group: "redirect.k8s.io", Kind: "VanityRedirect"}
	extSvcKey := types.NamespacedName{Namespace: "redirect-system", Name: "extproc"}

	route := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "multi-rule"},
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
								Name:  "good",
							},
						},
					},
				},
				{
					Filters: []gatewayv1.HTTPRouteFilter{
						{
							Type: gatewayv1.HTTPRouteFilterExtensionRef,
							ExtensionRef: &gatewayv1.LocalObjectReference{
								Group: "redirect.k8s.io",
								Kind:  "MissingKind",
								Name:  "bad",
							},
						},
					},
				},
			},
		},
	}

	compiled := CompileModel(ModelInputs{
		Gateways:       []*gatewayv1.Gateway{makeExtProcTestGateway("default", "gw", nil)},
		GatewayClasses: []*gatewayv1.GatewayClass{makeExtProcTestGatewayClass()},
		HTTPRoutes:     []*gatewayv1.HTTPRoute{route},
		Services: map[types.NamespacedName]*corev1.Service{
			extSvcKey: {
				ObjectMeta: metav1.ObjectMeta{Namespace: extSvcKey.Namespace, Name: extSvcKey.Name},
				Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 9001}}},
			},
		},
		ExtProcServices: map[schema.GroupKind]string{vanityGK: "redirect-system/extproc:9001"},
		ControllerName:  controllerName,
	})

	cr := compiled.HTTPRoutes[types.NamespacedName{Namespace: "default", Name: "multi-rule"}]
	status := ComputeDesiredHTTPRouteStatus(route, cr, controllerName)
	accepted := findRouteCondition(status.Parents[0].Conditions, string(gatewayv1.RouteConditionAccepted))
	resolved := findRouteCondition(status.Parents[0].Conditions, string(gatewayv1.RouteConditionResolvedRefs))
	if accepted.Status != metav1.ConditionTrue {
		t.Errorf("expected Accepted=True, got %+v", accepted)
	}
	if resolved.Status != metav1.ConditionFalse || resolved.Reason != string(gatewayv1.RouteReasonInvalidKind) {
		t.Errorf("expected ResolvedRefs=False (InvalidKind), got %+v", resolved)
	}

	rules := cr.RouteState.Internal.Rules
	if rules[0].Error != nil || len(rules[0].ExtensionRefs) != 1 {
		t.Errorf("expected rule 0 to compile cleanly, got error=%v extRefs=%v", rules[0].Error, rules[0].ExtensionRefs)
	}
	if rules[1].Error == nil || rules[1].Error.HTTPStatusCode != http.StatusInternalServerError || len(rules[1].ExtensionRefs) != 0 {
		t.Errorf("expected rule 1 to fail closed with 500, got error=%v extRefs=%v", rules[1].Error, rules[1].ExtensionRefs)
	}
}

type captureExtProcUpdater struct {
	listeners []InternalListener
	routes    []InternalRoute
}

func (u *captureExtProcUpdater) UpdateConfig(listeners []InternalListener, routes []InternalRoute) error {
	u.listeners = listeners
	u.routes = routes
	return nil
}
func (u *captureExtProcUpdater) UpdateCertificates(_ map[string]*tls.Certificate, _ *tls.Certificate) {
}
func (u *captureExtProcUpdater) UpdateChallenges(_ []HTTP01Challenge) {}

func TestExtensionRef_GatewayBackendClientCert(t *testing.T) {
	const controllerName = "example.io/controller"
	vanityGK := schema.GroupKind{Group: "redirect.k8s.io", Kind: "VanityRedirect"}
	plainGK := schema.GroupKind{Group: "redirect.k8s.io", Kind: "PlainExt"}
	tlsSvcKey := types.NamespacedName{Namespace: "redirect-system", Name: "extproc-tls"}
	plainSvcKey := types.NamespacedName{Namespace: "redirect-system", Name: "extproc-plain"}

	clientCertSecret := generatePEMSecret(t, "gw-client-cert", "default", "gw-client.example.com")
	caCertPEM, _ := generateTestCertPEM(t, "extproc.redirect-system.svc")
	caConfigMap := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "redirect-system", Name: "extproc-ca"},
		Data:       map[string]string{"ca.crt": string(caCertPEM)},
	}

	gwWithClientCert := makeExtProcTestGateway("default", "gw-mtls", &gatewayv1.SecretObjectReference{
		Name: "gw-client-cert",
	})
	gwWithoutClientCert := makeExtProcTestGateway("default", "gw-plain", nil)

	route := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "shared-route"},
		Spec: gatewayv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayv1.CommonRouteSpec{
				ParentRefs: []gatewayv1.ParentReference{
					{Name: "gw-mtls"},
					{Name: "gw-plain"},
				},
			},
			Rules: []gatewayv1.HTTPRouteRule{
				{
					Filters: []gatewayv1.HTTPRouteFilter{
						{
							Type: gatewayv1.HTTPRouteFilterExtensionRef,
							ExtensionRef: &gatewayv1.LocalObjectReference{
								Group: "redirect.k8s.io",
								Kind:  "VanityRedirect",
								Name:  "tls-ext",
							},
						},
						{
							Type: gatewayv1.HTTPRouteFilterExtensionRef,
							ExtensionRef: &gatewayv1.LocalObjectReference{
								Group: "redirect.k8s.io",
								Kind:  "PlainExt",
								Name:  "h2c-ext",
							},
						},
					},
				},
			},
		},
	}

	outputs := ComputeOutputs(ModelInputs{
		Gateways:       []*gatewayv1.Gateway{gwWithClientCert, gwWithoutClientCert},
		GatewayClasses: []*gatewayv1.GatewayClass{makeExtProcTestGatewayClass()},
		HTTPRoutes:     []*gatewayv1.HTTPRoute{route},
		Services: map[types.NamespacedName]*corev1.Service{
			tlsSvcKey: {
				ObjectMeta: metav1.ObjectMeta{Namespace: tlsSvcKey.Namespace, Name: tlsSvcKey.Name},
				Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "grpc", Port: 9443}}},
			},
			plainSvcKey: {
				ObjectMeta: metav1.ObjectMeta{Namespace: plainSvcKey.Namespace, Name: plainSvcKey.Name},
				Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "grpc", Port: 9001}}},
			},
		},
		BackendTLSPolicies: []*gatewayv1.BackendTLSPolicy{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "redirect-system", Name: "extproc-tls-policy"},
				Spec: gatewayv1.BackendTLSPolicySpec{
					TargetRefs: []gatewayv1.LocalPolicyTargetReferenceWithSectionName{
						{
							LocalPolicyTargetReference: gatewayv1.LocalPolicyTargetReference{
								Kind: "Service",
								Name: "extproc-tls",
							},
						},
					},
					Validation: gatewayv1.BackendTLSPolicyValidation{
						Hostname: "extproc.redirect-system.svc",
						CACertificateRefs: []gatewayv1.LocalObjectReference{
							{Kind: "ConfigMap", Name: "extproc-ca"},
						},
					},
				},
			},
		},
		ConfigMaps: compileConfigMaps(map[types.NamespacedName]*corev1.ConfigMap{
			{Namespace: "redirect-system", Name: "extproc-ca"}: caConfigMap,
		}),
		Secrets: compileSecrets(map[types.NamespacedName]*corev1.Secret{
			{Namespace: "default", Name: "gw-client-cert"}: clientCertSecret,
		}),
		ExtProcServices: map[schema.GroupKind]string{
			vanityGK: "redirect-system/extproc-tls:9443",
			plainGK:  "redirect-system/extproc-plain:9001",
		},
		ControllerName: controllerName,
	})

	mtlsCfg := outputs.DataplaneConfigs[types.NamespacedName{Namespace: "default", Name: "gw-mtls"}]
	plainCfg := outputs.DataplaneConfigs[types.NamespacedName{Namespace: "default", Name: "gw-plain"}]
	if mtlsCfg == nil || plainCfg == nil {
		t.Fatalf("expected DataplaneConfigs for both gateways, got mtls=%v plain=%v", mtlsCfg, plainCfg)
	}
	if mtlsCfg.BackendClientCertID == "" {
		t.Fatalf("expected gw-mtls to have non-empty BackendClientCertID")
	}

	// Marshal and apply gw-mtls config to verify client cert resolution on ExtensionRefs.
	data, err := mtlsCfg.Marshal()
	if err != nil {
		t.Fatalf("Marshal failed: %v", err)
	}
	updater := &captureExtProcUpdater{}
	if err := ApplyDataplaneConfig(updater, data); err != nil {
		t.Fatalf("ApplyDataplaneConfig failed: %v", err)
	}

	if len(updater.routes) != 1 || len(updater.routes[0].Rules) != 1 || len(updater.routes[0].Rules[0].ExtensionRefs) != 2 {
		t.Fatalf("expected 2 ExtensionRefs in applied route, got %+v", updater.routes)
	}
	tlsExt := updater.routes[0].Rules[0].ExtensionRefs[0]
	if tlsExt.TLSConfig == nil || tlsExt.TLSConfig.ClientCertID != mtlsCfg.BackendClientCertID || tlsExt.TLSConfig.ClientCert == nil {
		t.Errorf("expected TLS ExtensionRef on gw-mtls to have resolved ClientCert, got %+v", tlsExt.TLSConfig)
	}
	// Plaintext h2c ExtensionRef must stay nil TLSConfig even when Gateway configures clientCertificateRef.
	plainExt := updater.routes[0].Rules[0].ExtensionRefs[1]
	if plainExt.TLSConfig != nil {
		t.Errorf("expected plaintext ExtensionRef to have nil TLSConfig, got %+v", plainExt.TLSConfig)
	}

	// Verify gw-plain did not inherit gw-mtls's ClientCertID through shared rules.
	plainExtOnPlainGW := plainCfg.Routes[0].Rules[0].ExtensionRefs[0]
	if plainExtOnPlainGW.TLSConfig == nil {
		t.Fatalf("expected TLSConfig on gw-plain TLS ExtensionRef")
	}
	if plainExtOnPlainGW.TLSConfig.ClientCertID != "" {
		t.Errorf("expected gw-plain to have empty ClientCertID, got %q (cross-Gateway leak)", plainExtOnPlainGW.TLSConfig.ClientCertID)
	}
}

func TestState_ExtProcServiceUpdateTriggersRecompute(t *testing.T) {
	st := NewState()
	st.SetControllerName("example.io/controller")

	httpRouteQueue := newTestQueue()
	if err := st.HTTPRouteSource().Start(t.Context(), httpRouteQueue); err != nil {
		t.Fatalf("failed to start HTTPRouteSource: %v", err)
	}

	st.UpsertGatewayClass(makeExtProcTestGatewayClass())
	st.UpsertGateway(makeExtProcTestGateway("default", "gw", nil))
	st.UpsertService(&corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "redirect-system", Name: "extproc"},
		Spec:       corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: 9001}}},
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

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- st.Start(ctx)
	}()

	waitForResolvedRefs := func(wantStatus metav1.ConditionStatus, wantReason string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			status, ok := st.GetDesiredHTTPRouteStatus(routeKey)
			if ok && len(status.Parents) == 1 {
				cond := findRouteCondition(status.Parents[0].Conditions, string(gatewayv1.RouteConditionResolvedRefs))
				if cond != nil && cond.Status == wantStatus && cond.Reason == wantReason {
					return
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		status, _ := st.GetDesiredHTTPRouteStatus(routeKey)
		t.Fatalf("timed out waiting for ResolvedRefs=(%s, %s); last status: %+v", wantStatus, wantReason, status)
	}

	vanityGK := schema.GroupKind{Group: "redirect.k8s.io", Kind: "VanityRedirect"}

	// Initially CRD annotation is absent -> InvalidKind.
	waitForResolvedRefs(metav1.ConditionFalse, string(gatewayv1.RouteReasonInvalidKind))

	// Adding valid CRD annotation triggers recompute -> ResolvedRefs=True.
	st.SetExtProcService(vanityGK, "redirect-system/extproc:9001")
	waitForResolvedRefs(metav1.ConditionTrue, string(gatewayv1.RouteReasonResolvedRefs))

	// Updating annotation to malformed value triggers recompute -> InvalidExtensionRef.
	st.SetExtProcService(vanityGK, "invalid-endpoint")
	waitForResolvedRefs(metav1.ConditionFalse, RouteReasonInvalidExtensionRef)

	// Deleting annotation triggers recompute -> InvalidKind.
	st.DeleteExtProcService(vanityGK)
	waitForResolvedRefs(metav1.ConditionFalse, string(gatewayv1.RouteReasonInvalidKind))

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("State.Start returned error: %v", err)
	}
}
