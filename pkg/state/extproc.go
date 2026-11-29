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
	"fmt"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// Beyond the Gateway API specification: Gateway API leaves ExtensionRef discovery
// implementation-specific and defines no standard annotation or reason for malformed
// extension endpoint annotations. GARI discovers out-of-process ext_proc Services
// from this CRD annotation and reports RouteReasonInvalidExtensionRef when the
// annotation value is malformed or targets an ExternalName Service.
const (
	// ExtProcServiceAnnotation is the CRD metadata annotation identifying the
	// Kubernetes Service (<namespace>/<service>:<port>) implementing Envoy's
	// ext_proc v3 protocol for HTTPRoute ExtensionRef filters targeting that CRD.
	ExtProcServiceAnnotation = "gateway.gke-labs.io/ext-proc-service"

	// RouteReasonInvalidExtensionRef is used with ResolvedRefs=False when an
	// ExtensionRef's CRD carries a malformed ext-proc-service annotation or
	// points to an ExternalName Service.
	RouteReasonInvalidExtensionRef = "InvalidExtensionRef"
)

// InternalExtensionRef represents a compiled HTTPRoute rule-level ExtensionRef
// filter resolved to an out-of-process ext_proc Service target.
type InternalExtensionRef struct {
	Group            string             `json:"group"`
	Kind             string             `json:"kind"`
	Namespace        string             `json:"namespace"`
	Name             string             `json:"name"`
	RouteNamespace   string             `json:"routeNamespace"`
	RouteName        string             `json:"routeName"`
	RouteRuleName    string             `json:"routeRuleName,omitempty"`
	ServiceNamespace string             `json:"serviceNamespace"`
	ServiceName      string             `json:"serviceName"`
	Host             string             `json:"host"`
	Port             int32              `json:"port"`
	TLSConfig        *InternalTLSConfig `json:"tlsConfig,omitempty"`
}

// ParseExtProcServiceAnnotation parses and validates a CRD ext-proc-service
// annotation value in "<namespace>/<service>:<port>" form.
func ParseExtProcServiceAnnotation(raw string) (string, string, int32, error) {
	namespace, rest, ok := strings.Cut(raw, "/")
	if !ok || strings.Contains(rest, "/") {
		return "", "", 0, fmt.Errorf("expected <namespace>/<service>:<port>")
	}
	serviceName, portStr, ok := strings.Cut(rest, ":")
	if !ok || strings.Contains(portStr, ":") {
		return "", "", 0, fmt.Errorf("expected <namespace>/<service>:<port>")
	}

	if errs := validation.IsDNS1123Label(namespace); len(errs) > 0 {
		return "", "", 0, fmt.Errorf("invalid namespace %q: %s", namespace, strings.Join(errs, "; "))
	}
	if errs := validation.IsDNS1035Label(serviceName); len(errs) > 0 {
		return "", "", 0, fmt.Errorf("invalid service name %q: %s", serviceName, strings.Join(errs, "; "))
	}
	if portStr == "" || portStr[0] == '0' {
		return "", "", 0, fmt.Errorf("invalid port %q: must be an integer between 1 and 65535", portStr)
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return "", "", 0, fmt.Errorf("invalid port %q: must be an integer between 1 and 65535", portStr)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", "", 0, fmt.Errorf("invalid port %q: must be an integer between 1 and 65535", portStr)
	}

	return namespace, serviceName, int32(port), nil
}

// validateBackendTLSPolicyWithReason validates a BackendTLSPolicy's CA configuration
// and returns the specific BackendTLSPolicy ResolvedRefs error reason on failure.
func validateBackendTLSPolicyWithReason(
	policy *gatewayv1.BackendTLSPolicy,
	configMaps map[types.NamespacedName]*corev1.ConfigMap,
) ([][]byte, *ConditionError) {
	if policy == nil {
		return nil, nil
	}

	if policy.Spec.Validation.WellKnownCACertificates != nil {
		if *policy.Spec.Validation.WellKnownCACertificates != gatewayv1.WellKnownCACertificatesSystem {
			return nil, &ConditionError{
				Type:    string(gatewayv1.RouteConditionResolvedRefs),
				Reason:  string(gatewayv1.BackendTLSPolicyReasonInvalidKind),
				Message: fmt.Sprintf("BackendTLSPolicy %s/%s specifies unsupported wellKnownCACertificates %q", policy.Namespace, policy.Name, *policy.Spec.Validation.WellKnownCACertificates),
			}
		}
		return nil, nil
	}

	var caCerts [][]byte
	for _, caRef := range policy.Spec.Validation.CACertificateRefs {
		if string(caRef.Group) != "" || string(caRef.Kind) != "ConfigMap" {
			return nil, &ConditionError{
				Type:    string(gatewayv1.RouteConditionResolvedRefs),
				Reason:  string(gatewayv1.BackendTLSPolicyReasonInvalidKind),
				Message: fmt.Sprintf("BackendTLSPolicy %s/%s references unsupported CA certificate kind %s/%s", policy.Namespace, policy.Name, caRef.Group, caRef.Kind),
			}
		}
		cmKey := types.NamespacedName{Namespace: policy.Namespace, Name: string(caRef.Name)}
		cm, ok := configMaps[cmKey]
		if !ok || cm == nil {
			return nil, &ConditionError{
				Type:    string(gatewayv1.RouteConditionResolvedRefs),
				Reason:  string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef),
				Message: fmt.Sprintf("BackendTLSPolicy %s/%s CA ConfigMap %s/%s not found", policy.Namespace, policy.Name, policy.Namespace, caRef.Name),
			}
		}
		certBytes, err := ExtractCACertFromConfigMap(cm)
		if err != nil {
			return nil, &ConditionError{
				Type:    string(gatewayv1.RouteConditionResolvedRefs),
				Reason:  string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef),
				Message: fmt.Sprintf("BackendTLSPolicy %s/%s CA ConfigMap %s/%s is invalid: %v", policy.Namespace, policy.Name, policy.Namespace, caRef.Name, err),
			}
		}
		caCerts = append(caCerts, certBytes)
	}

	return caCerts, nil
}

// resolveExtensionRef resolves an HTTPRoute rule-level ExtensionRef against the
// discovered CRD ext-proc annotations, Services, and BackendTLSPolicies.
func resolveExtensionRef(
	route *gatewayv1.HTTPRoute,
	ruleName *gatewayv1.SectionName,
	ref *gatewayv1.LocalObjectReference,
	extProcServices map[schema.GroupKind]string,
	services map[types.NamespacedName]*corev1.Service,
	backendTLSPolicies *CompiledBackendTLSPolicies,
	configMaps map[types.NamespacedName]*corev1.ConfigMap,
) (*InternalExtensionRef, *ConditionError) {
	gk := schema.GroupKind{
		Group: string(ref.Group),
		Kind:  string(ref.Kind),
	}

	rawAnnotation, ok := extProcServices[gk]
	if !ok {
		return nil, &ConditionError{
			Type:    string(gatewayv1.RouteConditionResolvedRefs),
			Reason:  string(gatewayv1.RouteReasonInvalidKind),
			Message: fmt.Sprintf("ExtensionRef %s/%s is not supported: CRD not installed or missing %s annotation", ref.Group, ref.Kind, ExtProcServiceAnnotation),
		}
	}

	serviceNamespace, serviceName, port, err := ParseExtProcServiceAnnotation(rawAnnotation)
	if err != nil {
		return nil, &ConditionError{
			Type:    string(gatewayv1.RouteConditionResolvedRefs),
			Reason:  RouteReasonInvalidExtensionRef,
			Message: fmt.Sprintf("ExtensionRef %s/%s has invalid %s annotation %q: %v", ref.Group, ref.Kind, ExtProcServiceAnnotation, rawAnnotation, err),
		}
	}

	serviceKey := types.NamespacedName{Namespace: serviceNamespace, Name: serviceName}
	svc, ok := services[serviceKey]
	if !ok || svc == nil {
		return nil, &ConditionError{
			Type:    string(gatewayv1.RouteConditionResolvedRefs),
			Reason:  string(gatewayv1.RouteReasonBackendNotFound),
			Message: fmt.Sprintf("ExtensionRef %s/%s target Service %s/%s not found", ref.Group, ref.Kind, serviceNamespace, serviceName),
		}
	}

	if svc.Spec.Type == corev1.ServiceTypeExternalName {
		return nil, &ConditionError{
			Type:    string(gatewayv1.RouteConditionResolvedRefs),
			Reason:  RouteReasonInvalidExtensionRef,
			Message: fmt.Sprintf("ExtensionRef %s/%s target Service %s/%s must not be of type ExternalName", ref.Group, ref.Kind, serviceNamespace, serviceName),
		}
	}

	var matchedPort *corev1.ServicePort
	for i := range svc.Spec.Ports {
		if svc.Spec.Ports[i].Port == port {
			matchedPort = &svc.Spec.Ports[i]
			break
		}
	}
	if matchedPort == nil {
		return nil, &ConditionError{
			Type:    string(gatewayv1.RouteConditionResolvedRefs),
			Reason:  string(gatewayv1.RouteReasonBackendNotFound),
			Message: fmt.Sprintf("ExtensionRef %s/%s target Service %s/%s does not declare port %d", ref.Group, ref.Kind, serviceNamespace, serviceName, port),
		}
	}

	resolvedPort := port
	if svc.Spec.ClusterIP == corev1.ClusterIPNone && matchedPort.TargetPort.IntValue() > 0 {
		resolvedPort = int32(matchedPort.TargetPort.IntValue())
	}

	var tlsConfig *InternalTLSConfig
	if selectedPolicy := backendTLSPolicies.PolicyForService(serviceKey, matchedPort.Name); selectedPolicy != nil {
		caCerts, policyErr := validateBackendTLSPolicyWithReason(selectedPolicy, configMaps)
		if policyErr != nil {
			return nil, policyErr
		}
		tlsConfig = &InternalTLSConfig{
			Hostname:                string(selectedPolicy.Spec.Validation.Hostname),
			CACerts:                 caCerts,
			WellKnownCACertificates: selectedPolicy.Spec.Validation.WellKnownCACertificates,
			SubjectAltNames:         selectedPolicy.Spec.Validation.SubjectAltNames,
		}
	}

	return &InternalExtensionRef{
		Group:            string(ref.Group),
		Kind:             string(ref.Kind),
		Namespace:        route.Namespace,
		Name:             string(ref.Name),
		RouteNamespace:   route.Namespace,
		RouteName:        route.Name,
		RouteRuleName:    string(ValueOf(ruleName)),
		ServiceNamespace: serviceNamespace,
		ServiceName:      serviceName,
		Host:             fmt.Sprintf("%s.%s.svc.cluster.local", serviceName, serviceNamespace),
		Port:             resolvedPort,
		TLSConfig:        tlsConfig,
	}, nil
}
