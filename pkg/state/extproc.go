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
	serviceName, portString, ok := strings.Cut(rest, ":")
	if !ok || strings.Contains(portString, ":") {
		return "", "", 0, fmt.Errorf("expected <namespace>/<service>:<port>")
	}

	if errs := validation.IsDNS1123Label(namespace); len(errs) > 0 {
		return "", "", 0, fmt.Errorf("invalid namespace %q: %s", namespace, strings.Join(errs, "; "))
	}
	if errs := validation.IsDNS1035Label(serviceName); len(errs) > 0 {
		return "", "", 0, fmt.Errorf("invalid service name %q: %s", serviceName, strings.Join(errs, "; "))
	}
	if portString == "" || portString[0] == '0' {
		return "", "", 0, fmt.Errorf("invalid port %q: must be an integer between 1 and 65535", portString)
	}
	for i := 0; i < len(portString); i++ {
		if portString[i] < '0' || portString[i] > '9' {
			return "", "", 0, fmt.Errorf("invalid port %q: must be an integer between 1 and 65535", portString)
		}
	}
	port, err := strconv.Atoi(portString)
	if err != nil || port < 1 || port > 65535 {
		return "", "", 0, fmt.Errorf("invalid port %q: must be an integer between 1 and 65535", portString)
	}

	return namespace, serviceName, int32(port), nil
}

// validateBackendTLSPolicyWithReason validates a BackendTLSPolicy's CA configuration
// and returns the specific BackendTLSPolicy ResolvedRefs error reason on failure.
func validateBackendTLSPolicyWithReason(
	policy *gatewayv1.BackendTLSPolicy,
	configMaps map[types.NamespacedName]*CompiledConfigMap,
	backendTLSPolicies *CompiledBackendTLSPolicies,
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

	var bundles map[string]string
	var bundleUnavailable bool
	if backendTLSPolicies != nil {
		bundles = backendTLSPolicies.clusterTrustBundles
		bundleUnavailable = backendTLSPolicies.clusterTrustBundleUnavailable
	}

	var caCerts [][]byte
	for _, caCertificateRef := range policy.Spec.Validation.CACertificateRefs {
		if string(caCertificateRef.Group) == ClusterTrustBundleGroup && string(caCertificateRef.Kind) == ClusterTrustBundleKind {
			certBytes, err := resolveClusterTrustBundle(string(caCertificateRef.Name), bundles, bundleUnavailable)
			if err != nil {
				return nil, &ConditionError{
					Type:    string(gatewayv1.RouteConditionResolvedRefs),
					Reason:  string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef),
					Message: fmt.Sprintf("BackendTLSPolicy %s/%s %v", policy.Namespace, policy.Name, err),
				}
			}
			caCerts = append(caCerts, certBytes)
			continue
		}
		if string(caCertificateRef.Group) != "" || string(caCertificateRef.Kind) != "ConfigMap" {
			return nil, &ConditionError{
				Type:    string(gatewayv1.RouteConditionResolvedRefs),
				Reason:  string(gatewayv1.BackendTLSPolicyReasonInvalidKind),
				Message: fmt.Sprintf("BackendTLSPolicy %s/%s references unsupported CA certificate kind %s/%s", policy.Namespace, policy.Name, caCertificateRef.Group, caCertificateRef.Kind),
			}
		}
		configMapKey := types.NamespacedName{Namespace: policy.Namespace, Name: string(caCertificateRef.Name)}
		configMap, ok := configMaps[configMapKey]
		if !ok || configMap == nil {
			return nil, &ConditionError{
				Type:    string(gatewayv1.RouteConditionResolvedRefs),
				Reason:  string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef),
				Message: fmt.Sprintf("BackendTLSPolicy %s/%s CA ConfigMap %s/%s not found", policy.Namespace, policy.Name, policy.Namespace, caCertificateRef.Name),
			}
		}
		certBytes, err := ExtractCACertFromConfigMap(configMap)
		if err != nil {
			return nil, &ConditionError{
				Type:    string(gatewayv1.RouteConditionResolvedRefs),
				Reason:  string(gatewayv1.BackendTLSPolicyReasonInvalidCACertificateRef),
				Message: fmt.Sprintf("BackendTLSPolicy %s/%s CA ConfigMap %s/%s is invalid: %v", policy.Namespace, policy.Name, policy.Namespace, caCertificateRef.Name, err),
			}
		}
		caCerts = append(caCerts, certBytes)
	}

	return caCerts, nil
}

// resolveExtensionRef resolves an HTTPRoute rule-level ExtensionRef against the
// discovered CRD ext-proc annotations, Services, and BackendTLSPolicies.
// When the target Service and port are resolved, it also returns the corresponding
// BackendObjectReference so BackendTLSPolicy ancestor status is tracked even if
// policy validation fails.
func resolveExtensionRef(
	route *gatewayv1.HTTPRoute,
	ruleName *gatewayv1.SectionName,
	extensionRef *gatewayv1.LocalObjectReference,
	extProcServices map[schema.GroupKind]string,
	services map[types.NamespacedName]*corev1.Service,
	backendTLSPolicies *CompiledBackendTLSPolicies,
	configMaps map[types.NamespacedName]*CompiledConfigMap,
) (*InternalExtensionRef, *gatewayv1.BackendObjectReference, *ConditionError) {
	groupKind := schema.GroupKind{
		Group: string(extensionRef.Group),
		Kind:  string(extensionRef.Kind),
	}

	rawAnnotation, ok := extProcServices[groupKind]
	if !ok {
		return nil, nil, &ConditionError{
			Type:    string(gatewayv1.RouteConditionResolvedRefs),
			Reason:  string(gatewayv1.RouteReasonInvalidKind),
			Message: fmt.Sprintf("ExtensionRef %s/%s is not supported: CRD not installed or missing %s annotation", extensionRef.Group, extensionRef.Kind, ExtProcServiceAnnotation),
		}
	}

	serviceNamespace, serviceName, port, err := ParseExtProcServiceAnnotation(rawAnnotation)
	if err != nil {
		return nil, nil, &ConditionError{
			Type:    string(gatewayv1.RouteConditionResolvedRefs),
			Reason:  RouteReasonInvalidExtensionRef,
			Message: fmt.Sprintf("ExtensionRef %s/%s has invalid %s annotation %q: %v", extensionRef.Group, extensionRef.Kind, ExtProcServiceAnnotation, rawAnnotation, err),
		}
	}

	serviceKey := types.NamespacedName{Namespace: serviceNamespace, Name: serviceName}
	service, ok := services[serviceKey]
	if !ok || service == nil {
		return nil, nil, &ConditionError{
			Type:    string(gatewayv1.RouteConditionResolvedRefs),
			Reason:  string(gatewayv1.RouteReasonBackendNotFound),
			Message: fmt.Sprintf("ExtensionRef %s/%s target Service %s/%s not found", extensionRef.Group, extensionRef.Kind, serviceNamespace, serviceName),
		}
	}

	if service.Spec.Type == corev1.ServiceTypeExternalName {
		return nil, nil, &ConditionError{
			Type:    string(gatewayv1.RouteConditionResolvedRefs),
			Reason:  RouteReasonInvalidExtensionRef,
			Message: fmt.Sprintf("ExtensionRef %s/%s target Service %s/%s must not be of type ExternalName", extensionRef.Group, extensionRef.Kind, serviceNamespace, serviceName),
		}
	}

	var matchedPort *corev1.ServicePort
	for i := range service.Spec.Ports {
		if service.Spec.Ports[i].Port == port {
			matchedPort = &service.Spec.Ports[i]
			break
		}
	}
	if matchedPort == nil {
		return nil, nil, &ConditionError{
			Type:    string(gatewayv1.RouteConditionResolvedRefs),
			Reason:  string(gatewayv1.RouteReasonBackendNotFound),
			Message: fmt.Sprintf("ExtensionRef %s/%s target Service %s/%s does not declare port %d", extensionRef.Group, extensionRef.Kind, serviceNamespace, serviceName, port),
		}
	}

	targetBackendRef := &gatewayv1.BackendObjectReference{
		Kind:      Ptr(gatewayv1.Kind("Service")),
		Namespace: Ptr(gatewayv1.Namespace(serviceNamespace)),
		Name:      gatewayv1.ObjectName(serviceName),
		Port:      Ptr(gatewayv1.PortNumber(port)),
	}

	resolvedPort := port
	if service.Spec.ClusterIP == corev1.ClusterIPNone && matchedPort.TargetPort.IntValue() > 0 {
		resolvedPort = int32(matchedPort.TargetPort.IntValue())
	}

	var tlsConfig *InternalTLSConfig
	if selectedPolicy := backendTLSPolicies.PolicyForService(serviceKey, matchedPort.Name); selectedPolicy != nil {
		caCerts, policyError := validateBackendTLSPolicyWithReason(selectedPolicy, configMaps, backendTLSPolicies)
		if policyError != nil {
			return nil, targetBackendRef, policyError
		}
		tlsConfig = &InternalTLSConfig{
			Hostname:                string(selectedPolicy.Spec.Validation.Hostname),
			CACerts:                 caCerts,
			WellKnownCACertificates: selectedPolicy.Spec.Validation.WellKnownCACertificates,
			SubjectAltNames:         selectedPolicy.Spec.Validation.SubjectAltNames,
		}
	}

	return &InternalExtensionRef{
		Group:            string(extensionRef.Group),
		Kind:             string(extensionRef.Kind),
		Namespace:        route.Namespace,
		Name:             string(extensionRef.Name),
		RouteNamespace:   route.Namespace,
		RouteName:        route.Name,
		RouteRuleName:    string(ValueOf(ruleName)),
		ServiceNamespace: serviceNamespace,
		ServiceName:      serviceName,
		Host:             fmt.Sprintf("%s.%s.svc.cluster.local", serviceName, serviceNamespace),
		Port:             resolvedPort,
		TLSConfig:        tlsConfig,
	}, targetBackendRef, nil
}
