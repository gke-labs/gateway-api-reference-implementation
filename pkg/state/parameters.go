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
	"maps"
	"net"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	"sigs.k8s.io/yaml"
)

// Supported parameter keys in ConfigMap.
const (
	ParameterKeyServiceType               = "serviceType"
	ParameterKeyExternalTrafficPolicy     = "externalTrafficPolicy"
	ParameterKeyServiceAnnotations        = "serviceAnnotations"
	ParameterKeyAllowedSourceCIDRs        = "allowedSourceCIDRs"
	ParameterKeyProxyProtocol             = "proxyProtocol"
	ParameterKeyProxyProtocolTrustedCIDRs = "proxyProtocolTrustedCIDRs"
	ParameterKeyExternalIP                = "externalIP"
	ParameterKeyClusterID                 = "clusterId"
	ParameterKeyGatewayNamespace          = "gatewayNamespace"
	ParameterKeyGatewayName               = "gatewayName"
	ParameterKeyNEGHTTPS                  = "negHTTPS"
	ParameterKeyNEGHTTP                   = "negHTTP"
	ParameterKeyNEGPrefix                 = "negPrefix"
	ParameterKeyBackendService            = "backendService"
)

func isParsedParameterKey(key string) bool {
	switch key {
	case ParameterKeyServiceType,
		ParameterKeyExternalTrafficPolicy,
		ParameterKeyServiceAnnotations,
		ParameterKeyAllowedSourceCIDRs,
		ParameterKeyProxyProtocol,
		ParameterKeyProxyProtocolTrustedCIDRs,
		ParameterKeyExternalIP,
		ParameterKeyClusterID,
		ParameterKeyGatewayNamespace,
		ParameterKeyGatewayName,
		ParameterKeyNEGHTTPS,
		ParameterKeyNEGHTTP,
		ParameterKeyNEGPrefix:
		return true
	default:
		return false
	}
}

func isKnownParameterKey(key string) bool {
	return isParsedParameterKey(key) || key == ParameterKeyBackendService
}

// Parameters represents configuration parsed from a ConfigMap for Gateway/GatewayClass.
type Parameters struct {
	ServiceType               corev1.ServiceType
	ExternalTrafficPolicy     corev1.ServiceExternalTrafficPolicy
	ServiceAnnotations        map[string]string
	AllowedSourceCIDRs        []string
	ProxyProtocol             string
	ProxyProtocolTrustedCIDRs []string
	ExternalIP                string
	ClusterID                 string
	GatewayNamespace          string
	GatewayName               string
	NEGHTTPS                  string
	NEGHTTP                   string
	NEGPrefix                 string
}

// DefaultParameters returns default parameters (LoadBalancer, Cluster).
func DefaultParameters() *Parameters {
	return &Parameters{
		ServiceType:           corev1.ServiceTypeLoadBalancer,
		ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyCluster,
		ServiceAnnotations:    make(map[string]string),
	}
}

func parseCIDRList(val, paramKey string) ([]string, error) {
	if val == "" {
		return nil, nil
	}
	parts := strings.Split(val, ",")
	var result []string
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(trimmed); err != nil {
			return nil, fmt.Errorf("invalid CIDR %q in %s: %w", trimmed, paramKey, err)
		}
		result = append(result, trimmed)
	}
	return result, nil
}

// ParseConfigMapParameters parses and validates parameters from a CompiledConfigMap.
// Unknown keys or invalid values return an error.
func ParseConfigMapParameters(configMap *CompiledConfigMap) (*Parameters, error) {
	if configMap == nil {
		return &Parameters{
			ServiceAnnotations: make(map[string]string),
		}, nil
	}

	if configMap.UnknownBinaryDataKey != "" {
		return nil, fmt.Errorf("unknown key %q in ConfigMap binaryData", configMap.UnknownBinaryDataKey)
	}

	if configMap.UnknownDataKey != "" {
		return nil, fmt.Errorf("unknown key %q in ConfigMap", configMap.UnknownDataKey)
	}

	for key := range configMap.Parameters {
		if !isKnownParameterKey(key) {
			return nil, fmt.Errorf("unknown key %q in ConfigMap", key)
		}
	}

	parameters := &Parameters{
		ServiceAnnotations: make(map[string]string),
	}

	if value, ok := configMap.Parameters[ParameterKeyServiceType]; ok && value != "" {
		switch value {
		case string(corev1.ServiceTypeLoadBalancer):
			parameters.ServiceType = corev1.ServiceTypeLoadBalancer
		case string(corev1.ServiceTypeClusterIP):
			parameters.ServiceType = corev1.ServiceTypeClusterIP
		default:
			return nil, fmt.Errorf("invalid serviceType %q: must be LoadBalancer or ClusterIP", value)
		}
	}

	if value, ok := configMap.Parameters[ParameterKeyExternalTrafficPolicy]; ok && value != "" {
		switch value {
		case string(corev1.ServiceExternalTrafficPolicyCluster):
			parameters.ExternalTrafficPolicy = corev1.ServiceExternalTrafficPolicyCluster
		case string(corev1.ServiceExternalTrafficPolicyLocal):
			parameters.ExternalTrafficPolicy = corev1.ServiceExternalTrafficPolicyLocal
		default:
			return nil, fmt.Errorf("invalid externalTrafficPolicy %q: must be Cluster or Local", value)
		}
	}

	if value, ok := configMap.Parameters[ParameterKeyServiceAnnotations]; ok && value != "" {
		var raw any
		if err := yaml.Unmarshal([]byte(value), &raw); err != nil {
			return nil, fmt.Errorf("invalid serviceAnnotations: %w", err)
		}
		if raw != nil {
			rawMap, ok := raw.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("invalid serviceAnnotations: expected YAML/JSON map")
			}
			for annotationKey, annotationValue := range rawMap {
				stringValue, ok := annotationValue.(string)
				if !ok {
					return nil, fmt.Errorf("invalid serviceAnnotations: value for key %q must be a string", annotationKey)
				}
				parameters.ServiceAnnotations[annotationKey] = stringValue
			}
		}
	}

	if value, ok := configMap.Parameters[ParameterKeyAllowedSourceCIDRs]; ok && value != "" {
		cidrs, err := parseCIDRList(value, ParameterKeyAllowedSourceCIDRs)
		if err != nil {
			return nil, err
		}
		parameters.AllowedSourceCIDRs = cidrs
	}

	if value, ok := configMap.Parameters[ParameterKeyProxyProtocol]; ok && value != "" {
		if !strings.EqualFold(value, "enabled") && !strings.EqualFold(value, "disabled") {
			return nil, fmt.Errorf("invalid proxyProtocol %q: must be enabled or disabled", value)
		}
		parameters.ProxyProtocol = value
	}

	if value, ok := configMap.Parameters[ParameterKeyProxyProtocolTrustedCIDRs]; ok && value != "" {
		cidrs, err := parseCIDRList(value, ParameterKeyProxyProtocolTrustedCIDRs)
		if err != nil {
			return nil, err
		}
		parameters.ProxyProtocolTrustedCIDRs = cidrs
	}

	if value, ok := configMap.Parameters[ParameterKeyExternalIP]; ok && value != "" {
		trimmed := strings.TrimSpace(value)
		if net.ParseIP(trimmed) == nil {
			return nil, fmt.Errorf("invalid externalIP %q: must be a valid IP address", value)
		}
		parameters.ExternalIP = trimmed
	}

	if value, ok := configMap.Parameters[ParameterKeyClusterID]; ok {
		parameters.ClusterID = strings.TrimSpace(value)
	}

	if value, ok := configMap.Parameters[ParameterKeyGatewayNamespace]; ok {
		parameters.GatewayNamespace = strings.TrimSpace(value)
	}

	if value, ok := configMap.Parameters[ParameterKeyGatewayName]; ok {
		parameters.GatewayName = strings.TrimSpace(value)
	}

	if value, ok := configMap.Parameters[ParameterKeyNEGHTTPS]; ok {
		parameters.NEGHTTPS = strings.TrimSpace(value)
	}

	if value, ok := configMap.Parameters[ParameterKeyNEGHTTP]; ok {
		parameters.NEGHTTP = strings.TrimSpace(value)
	}

	if value, ok := configMap.Parameters[ParameterKeyNEGPrefix]; ok {
		parameters.NEGPrefix = strings.TrimSpace(value)
	}

	return parameters, nil
}

// ValidateGatewayClassParametersRef validates a GatewayClass's ParametersReference.
func ValidateGatewayClassParametersRef(ref *gatewayv1.ParametersReference, configMaps map[types.NamespacedName]*CompiledConfigMap) (*Parameters, error) {
	if ref == nil {
		return nil, nil
	}
	if ref.Group != "" {
		return nil, fmt.Errorf("unsupported group %q: only core group (\"\") is supported", ref.Group)
	}
	if ref.Kind != "ConfigMap" {
		return nil, fmt.Errorf("unsupported kind %q: only ConfigMap is supported", ref.Kind)
	}
	if ref.Namespace == nil || *ref.Namespace == "" {
		return nil, fmt.Errorf("namespace is required for ConfigMap parametersRef")
	}
	if ref.Name == "" {
		return nil, fmt.Errorf("name is required for ConfigMap parametersRef")
	}
	cmKey := types.NamespacedName{Namespace: string(*ref.Namespace), Name: string(ref.Name)}
	var cm *CompiledConfigMap
	if configMaps != nil {
		cm = configMaps[cmKey]
	}
	if cm == nil {
		return nil, fmt.Errorf("ConfigMap %s/%s not found", cmKey.Namespace, cmKey.Name)
	}
	return ParseConfigMapParameters(cm)
}

// ValidateGatewayParametersRef validates a Gateway's infrastructure LocalParametersReference.
func ValidateGatewayParametersRef(ref *gatewayv1.LocalParametersReference, gwNamespace string, configMaps map[types.NamespacedName]*CompiledConfigMap) (*Parameters, error) {
	if ref == nil {
		return nil, nil
	}
	if ref.Group != "" {
		return nil, fmt.Errorf("unsupported group %q: only core group (\"\") is supported", ref.Group)
	}
	if ref.Kind != "ConfigMap" {
		return nil, fmt.Errorf("unsupported kind %q: only ConfigMap is supported", ref.Kind)
	}
	if ref.Name == "" {
		return nil, fmt.Errorf("name is required for ConfigMap parametersRef")
	}
	cmKey := types.NamespacedName{Namespace: gwNamespace, Name: string(ref.Name)}
	var cm *CompiledConfigMap
	if configMaps != nil {
		cm = configMaps[cmKey]
	}
	if cm == nil {
		return nil, fmt.Errorf("ConfigMap %s/%s not found", cmKey.Namespace, cmKey.Name)
	}
	return ParseConfigMapParameters(cm)
}

// MergeParameters merges GatewayClass parameters and Gateway parameters.
// Gateway values override GatewayClass values.
// Defaults:
// - ServiceType: LoadBalancer
// - ExternalTrafficPolicy: Cluster
func MergeParameters(gcParams, gwParams *Parameters) *Parameters {
	res := &Parameters{
		ServiceType:           corev1.ServiceTypeLoadBalancer,
		ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyCluster,
		ServiceAnnotations:    make(map[string]string),
	}

	if gcParams != nil {
		if gcParams.ServiceType != "" {
			res.ServiceType = gcParams.ServiceType
		}
		if gcParams.ExternalTrafficPolicy != "" {
			res.ExternalTrafficPolicy = gcParams.ExternalTrafficPolicy
		}
		for k, v := range gcParams.ServiceAnnotations {
			res.ServiceAnnotations[k] = v
		}
		if len(gcParams.AllowedSourceCIDRs) > 0 {
			res.AllowedSourceCIDRs = gcParams.AllowedSourceCIDRs
		}
		if gcParams.ProxyProtocol != "" {
			res.ProxyProtocol = gcParams.ProxyProtocol
		}
		if len(gcParams.ProxyProtocolTrustedCIDRs) > 0 {
			res.ProxyProtocolTrustedCIDRs = gcParams.ProxyProtocolTrustedCIDRs
		}
		if gcParams.ExternalIP != "" {
			res.ExternalIP = gcParams.ExternalIP
		}
		if gcParams.ClusterID != "" {
			res.ClusterID = gcParams.ClusterID
		}
		if gcParams.GatewayNamespace != "" {
			res.GatewayNamespace = gcParams.GatewayNamespace
		}
		if gcParams.GatewayName != "" {
			res.GatewayName = gcParams.GatewayName
		}
		if gcParams.NEGHTTPS != "" {
			res.NEGHTTPS = gcParams.NEGHTTPS
		}
		if gcParams.NEGHTTP != "" {
			res.NEGHTTP = gcParams.NEGHTTP
		}
		if gcParams.NEGPrefix != "" {
			res.NEGPrefix = gcParams.NEGPrefix
		}
	}

	if gwParams != nil {
		if gwParams.ServiceType != "" {
			res.ServiceType = gwParams.ServiceType
		}
		if gwParams.ExternalTrafficPolicy != "" {
			res.ExternalTrafficPolicy = gwParams.ExternalTrafficPolicy
		}
		for k, v := range gwParams.ServiceAnnotations {
			res.ServiceAnnotations[k] = v
		}
		if len(gwParams.AllowedSourceCIDRs) > 0 {
			res.AllowedSourceCIDRs = gwParams.AllowedSourceCIDRs
		}
		if gwParams.ProxyProtocol != "" {
			res.ProxyProtocol = gwParams.ProxyProtocol
		}
		if len(gwParams.ProxyProtocolTrustedCIDRs) > 0 {
			res.ProxyProtocolTrustedCIDRs = gwParams.ProxyProtocolTrustedCIDRs
		}
		if gwParams.ExternalIP != "" {
			res.ExternalIP = gwParams.ExternalIP
		}
		if gwParams.ClusterID != "" {
			res.ClusterID = gwParams.ClusterID
		}
		if gwParams.GatewayNamespace != "" {
			res.GatewayNamespace = gwParams.GatewayNamespace
		}
		if gwParams.GatewayName != "" {
			res.GatewayName = gwParams.GatewayName
		}
		if gwParams.NEGHTTPS != "" {
			res.NEGHTTPS = gwParams.NEGHTTPS
		}
		if gwParams.NEGHTTP != "" {
			res.NEGHTTP = gwParams.NEGHTTP
		}
		if gwParams.NEGPrefix != "" {
			res.NEGPrefix = gwParams.NEGPrefix
		}
	}

	return res
}

// ParametersEqual returns true if two Parameters structs are equal.
func ParametersEqual(a, b *Parameters) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if a.ServiceType != b.ServiceType {
		return false
	}
	if a.ExternalTrafficPolicy != b.ExternalTrafficPolicy {
		return false
	}
	if !maps.Equal(a.ServiceAnnotations, b.ServiceAnnotations) {
		return false
	}
	if !slices.Equal(a.AllowedSourceCIDRs, b.AllowedSourceCIDRs) {
		return false
	}
	if a.ProxyProtocol != b.ProxyProtocol {
		return false
	}
	if !slices.Equal(a.ProxyProtocolTrustedCIDRs, b.ProxyProtocolTrustedCIDRs) {
		return false
	}
	if a.ExternalIP != b.ExternalIP {
		return false
	}
	if a.ClusterID != b.ClusterID {
		return false
	}
	if a.GatewayNamespace != b.GatewayNamespace {
		return false
	}
	if a.GatewayName != b.GatewayName {
		return false
	}
	if a.NEGHTTPS != b.NEGHTTPS {
		return false
	}
	if a.NEGHTTP != b.NEGHTTP {
		return false
	}
	return a.NEGPrefix == b.NEGPrefix
}
