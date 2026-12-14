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
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// InternalHTTPRoute represents a compiled HTTPRoute containing parsed rules, matches,
// backends, resolved references, and surfaced validation conditions.
type InternalHTTPRoute struct {
	Route                   *gatewayv1.HTTPRoute
	Rules                   []InternalRule
	Hostnames               []string
	ParentRefs              []gatewayv1.ParentReference
	ExtensionRefBackendRefs []gatewayv1.BackendObjectReference
	ValidationCondition     metav1.Condition
	ResolvedRefsCondition   metav1.Condition
}

type HTTPRouteState struct {
	*gatewayv1.HTTPRoute
	Internal *InternalHTTPRoute
}

// Compile compiles the HTTPRoute into an InternalHTTPRoute, resolving references,
// verifying permissions, compiling regexes and filters, and recording conditions.
func (s *HTTPRouteState) Compile(
	services map[types.NamespacedName]*corev1.Service,
	backendTLSPolicies *CompiledBackendTLSPolicies,
	configMaps map[types.NamespacedName]*CompiledConfigMap,
	refValidator ReferenceGrantValidator,
) *InternalHTTPRoute {
	return s.CompileWithExtProc(services, backendTLSPolicies, configMaps, refValidator, nil)
}

// CompileWithExtProc compiles the HTTPRoute into an InternalHTTPRoute, including
// resolving rule-level ExtensionRef filters against discovered CRD ext-proc annotations.
func (s *HTTPRouteState) CompileWithExtProc(
	services map[types.NamespacedName]*corev1.Service,
	backendTLSPolicies *CompiledBackendTLSPolicies,
	configMaps map[types.NamespacedName]*CompiledConfigMap,
	refValidator ReferenceGrantValidator,
	extProcServices map[schema.GroupKind]string,
) *InternalHTTPRoute {
	if s.HTTPRoute == nil {
		return nil
	}
	s.Internal = CompileHTTPRouteWithExtProc(s.HTTPRoute, services, backendTLSPolicies, configMaps, refValidator, extProcServices)
	return s.Internal
}

// CompileHTTPRoute parses and compiles an HTTPRoute object into an InternalHTTPRoute.
func CompileHTTPRoute(
	route *gatewayv1.HTTPRoute,
	services map[types.NamespacedName]*corev1.Service,
	backendTLSPolicies *CompiledBackendTLSPolicies,
	configMaps map[types.NamespacedName]*CompiledConfigMap,
	refValidator ReferenceGrantValidator,
) *InternalHTTPRoute {
	return CompileHTTPRouteWithExtProc(route, services, backendTLSPolicies, configMaps, refValidator, nil)
}

// CompileHTTPRouteWithExtProc parses and compiles an HTTPRoute object into an
// InternalHTTPRoute using the discovered CRD ext-proc service annotations.
func CompileHTTPRouteWithExtProc(
	route *gatewayv1.HTTPRoute,
	services map[types.NamespacedName]*corev1.Service,
	backendTLSPolicies *CompiledBackendTLSPolicies,
	configMaps map[types.NamespacedName]*CompiledConfigMap,
	refValidator ReferenceGrantValidator,
	extProcServices map[schema.GroupKind]string,
) *InternalHTTPRoute {
	if route == nil {
		return nil
	}

	var routeErrors []*ConditionError

	var hostnames []string
	for _, h := range route.Spec.Hostnames {
		hostnames = append(hostnames, string(h))
	}

	var compiledRules []InternalRule
	var extensionRefBackendRefs []gatewayv1.BackendObjectReference
	seenRuleNames := make(map[gatewayv1.SectionName]bool)

	for _, rule := range route.Spec.Rules {
		iRule := InternalRule{
			Name: rule.Name,
		}

		if rule.Name != nil {
			if seenRuleNames[*rule.Name] {
				msg := fmt.Sprintf("duplicate rule name: %s", *rule.Name)
				routeErrors = append(routeErrors, recordRuleValidationError(&iRule, msg))
			}
			seenRuleNames[*rule.Name] = true
		}

		// 0. Process rule timeouts
		if timeouts, err := ParseTimeouts(rule.Timeouts); err != nil {
			routeErrors = append(routeErrors, recordRuleValidationError(&iRule, err.Error()))
		} else {
			iRule.Timeouts = timeouts
		}

		// 0b. Process rule retry
		if retry, err := ParseRetry(rule.Retry); err != nil {
			routeErrors = append(routeErrors, recordRuleValidationError(&iRule, err.Error()))
		} else {
			iRule.Retry = retry
		}

		// 1. Process rule filters
		var hasRequestRedirect bool
		var hasExtensionRef bool
		var pendingExtensionRefs []*gatewayv1.LocalObjectReference

		for _, filter := range rule.Filters {
			switch filter.Type {
			case gatewayv1.HTTPRouteFilterRequestRedirect:
				hasRequestRedirect = true
				r := filter.RequestRedirect
				if r == nil {
					continue
				}
				iRed := &InternalRedirect{
					Hostname:   r.Hostname,
					Port:       r.Port,
					StatusCode: r.StatusCode,
				}
				if r.Scheme != nil {
					schemeStr := string(*r.Scheme)
					iRed.Scheme = &schemeStr
				}
				if r.Path != nil {
					switch r.Path.Type {
					case gatewayv1.FullPathHTTPPathModifier:
						iRed.Path = &InternalPathRedirect{
							Type:  gatewayv1.FullPathHTTPPathModifier,
							Value: ValueOf(r.Path.ReplaceFullPath),
						}
					case gatewayv1.PrefixMatchHTTPPathModifier:
						iRed.Path = &InternalPathRedirect{
							Type:  gatewayv1.PrefixMatchHTTPPathModifier,
							Value: ValueOf(r.Path.ReplacePrefixMatch),
						}
					default:
						msg := fmt.Sprintf("Unsupported redirect path modifier type: %s", r.Path.Type)
						routeErrors = append(routeErrors, recordRuleValidationError(&iRule, msg))
					}
				}
				if iRule.Error == nil {
					iRule.Redirect = iRed
				}

			case gatewayv1.HTTPRouteFilterURLRewrite:
				iRw, err := compileURLRewriteFilter(filter.URLRewrite)
				if err != nil {
					routeErrors = append(routeErrors, recordRuleValidationError(&iRule, err.Error()))
				} else if iRule.Error == nil && iRw != nil {
					iRule.Rewrite = iRw
				}

			case gatewayv1.HTTPRouteFilterRequestHeaderModifier:
				iRule.RequestHeaderModifier = filter.RequestHeaderModifier

			case gatewayv1.HTTPRouteFilterResponseHeaderModifier:
				iRule.ResponseHeaderModifier = filter.ResponseHeaderModifier

			case gatewayv1.HTTPRouteFilterCORS:
				iRule.CORS = filter.CORS

			case gatewayv1.HTTPRouteFilterRequestMirror:
				if filter.RequestMirror != nil {
					mirror, err := compileRequestMirrorFilter(
						filter.RequestMirror,
						&iRule,
						"HTTPRoute",
						route.Namespace,
						services,
						backendTLSPolicies,
						configMaps,
						refValidator,
					)
					if err != nil {
						routeErrors = append(routeErrors, err)
					}
					if mirror != nil {
						iRule.Mirrors = append(iRule.Mirrors, *mirror)
					}
				}

			case gatewayv1.HTTPRouteFilterExtensionRef:
				hasExtensionRef = true
				if filter.ExtensionRef == nil || filter.ExtensionRef.Kind == "" || filter.ExtensionRef.Name == "" {
					msg := "ExtensionRef filter must specify non-empty extensionRef, kind, and name"
					routeErrors = append(routeErrors, recordRuleValidationError(&iRule, msg))
					continue
				}
				pendingExtensionRefs = append(pendingExtensionRefs, filter.ExtensionRef)

			default:
				msg := fmt.Sprintf("unsupported filter type: %s", filter.Type)
				routeErrors = append(routeErrors, recordRuleValidationError(&iRule, msg))
			}
		}

		if hasExtensionRef && hasRequestRedirect {
			incompatibleError := &ConditionError{
				Type:    string(gatewayv1.RouteConditionAccepted),
				Reason:  string(gatewayv1.RouteReasonIncompatibleFilters),
				Message: "ExtensionRef filter cannot be combined with RequestRedirect filter in the same rule",
			}
			routeErrors = append(routeErrors, incompatibleError)
			recordRuleError(&iRule, incompatibleError)
		} else {
			for _, extensionRef := range pendingExtensionRefs {
				compiledExtensionRef, targetBackendRef, refErr := resolveExtensionRef(
					route,
					rule.Name,
					extensionRef,
					extProcServices,
					services,
					backendTLSPolicies,
					configMaps,
				)
				if targetBackendRef != nil {
					extensionRefBackendRefs = append(extensionRefBackendRefs, *targetBackendRef)
				}
				if refErr != nil {
					routeErrors = append(routeErrors, refErr)
					recordRuleError(&iRule, refErr)
					continue
				}
				iRule.ExtensionRefs = append(iRule.ExtensionRefs, *compiledExtensionRef)
			}
		}

		// 2. Process matches
		for _, match := range rule.Matches {
			iMatch := InternalMatch{}
			if match.Method != nil {
				iMatch.Method = match.Method
			}
			if match.Path != nil {
				pathType := ValueOf(match.Path.Type)
				if pathType == "" {
					pathType = gatewayv1.PathMatchPathPrefix
				}
				pathValue := ValueOf(match.Path.Value)
				pathMatch := &InternalPathMatch{
					Type:  pathType,
					Value: pathValue,
				}
				switch pathType {
				case gatewayv1.PathMatchExact, gatewayv1.PathMatchPathPrefix:
				case gatewayv1.PathMatchRegularExpression:
					// Beyond the Gateway API specification: the specification leaves
					// the regular expression dialect and anchoring to the
					// implementation. This implementation uses Go's RE2 syntax. A
					// pattern without ^ and $ matches any part of the request path.
					// The Gateway API CRD limits path.value to 1024 characters,
					// which bounds the pattern length.
					compiledPattern, err := regexp.Compile(pathValue)
					if err != nil {
						message := fmt.Sprintf("invalid regular expression in path match: %v", err)
						routeErrors = append(routeErrors, recordRuleValidationError(&iRule, message))
					} else {
						pathMatch.MatchRegularExpressionValue = compiledPattern
					}
				default:
					message := fmt.Sprintf("unsupported path match type: %s", pathType)
					routeErrors = append(routeErrors, recordRuleValidationError(&iRule, message))
				}
				iMatch.Path = pathMatch
			}
			seenHeaders := make(map[string]bool)
			for _, header := range match.Headers {
				canonHeader := strings.ToLower(string(header.Name))
				if seenHeaders[canonHeader] {
					continue
				}
				seenHeaders[canonHeader] = true

				headerType := ValueOf(header.Type)
				if headerType == "" {
					headerType = gatewayv1.HeaderMatchExact
				}
				hm := InternalHeaderMatch{
					Type:            headerType,
					Name:            string(header.Name),
					MatchExactValue: header.Value,
				}
				if headerType == gatewayv1.HeaderMatchRegularExpression {
					re, err := regexp.Compile(header.Value)
					if err != nil {
						msg := fmt.Sprintf("invalid regular expression in header match: %v", err)
						routeErrors = append(routeErrors, recordRuleValidationError(&iRule, msg))
					} else {
						hm.MatchRegularExpressionValue = re
					}
				}
				iMatch.Headers = append(iMatch.Headers, hm)
			}
			seenQueryParams := make(map[string]bool)
			for _, qp := range match.QueryParams {
				qpName := string(qp.Name)
				if seenQueryParams[qpName] {
					continue
				}
				seenQueryParams[qpName] = true

				qpType := ValueOf(qp.Type)
				if qpType == "" {
					qpType = gatewayv1.QueryParamMatchExact
				}
				iqp := InternalQueryParamMatch{
					Type:            qpType,
					Name:            qpName,
					MatchExactValue: qp.Value,
				}
				if qpType == gatewayv1.QueryParamMatchRegularExpression {
					re, err := regexp.Compile(qp.Value)
					if err != nil {
						msg := fmt.Sprintf("invalid regular expression in query param match: %v", err)
						routeErrors = append(routeErrors, recordRuleValidationError(&iRule, msg))
					} else {
						iqp.MatchRegularExpressionValue = re
					}
				} else if qpType != gatewayv1.QueryParamMatchExact {
					msg := fmt.Sprintf("unsupported query param match type: %s", qpType)
					routeErrors = append(routeErrors, recordRuleValidationError(&iRule, msg))
				}
				iMatch.QueryParams = append(iMatch.QueryParams, iqp)
			}
			iRule.Matches = append(iRule.Matches, iMatch)
		}

		// 3. Process backend refs
		if iRule.Error == nil && iRule.Redirect == nil {
			for _, backendRef := range rule.BackendRefs {
				backend, refErr := resolveBackendTarget(
					backendRef.BackendObjectReference,
					"HTTPRoute",
					route.Namespace,
					services,
					backendTLSPolicies,
					configMaps,
					refValidator,
				)
				if refErr != nil {
					routeErrors = append(routeErrors, refErr)
					recordRuleError(&iRule, refErr)
					break
				}

				// Backend filters
				var backendReqHeaderModifier *gatewayv1.HTTPHeaderFilter
				var backendRespHeaderModifier *gatewayv1.HTTPHeaderFilter
				var backendCORS *gatewayv1.HTTPCORSFilter
				var backendRewrite *InternalRewrite
				var backendFilterErr error
				for _, filter := range backendRef.Filters {
					switch filter.Type {
					case gatewayv1.HTTPRouteFilterRequestHeaderModifier:
						backendReqHeaderModifier = filter.RequestHeaderModifier
					case gatewayv1.HTTPRouteFilterResponseHeaderModifier:
						backendRespHeaderModifier = filter.ResponseHeaderModifier
					case gatewayv1.HTTPRouteFilterCORS:
						backendCORS = filter.CORS
					case gatewayv1.HTTPRouteFilterURLRewrite:
						backendRewrite, backendFilterErr = compileURLRewriteFilter(filter.URLRewrite)
					default:
						backendFilterErr = fmt.Errorf("Unsupported backend filter type: %s", filter.Type)
					}
					if backendFilterErr != nil {
						break
					}
				}

				if backendFilterErr != nil {
					routeErrors = append(routeErrors, recordRuleValidationError(&iRule, backendFilterErr.Error()))
					break
				}

				backend.Weight = resolveBackendWeight(backendRef.Weight)
				backend.RequestHeaderModifier = backendReqHeaderModifier
				backend.ResponseHeaderModifier = backendRespHeaderModifier
				backend.CORS = backendCORS
				backend.Rewrite = backendRewrite
				iRule.Backends = append(iRule.Backends, *backend)
			}
		}

		if iRule.Error != nil {
			iRule.Backends = nil
			iRule.Mirrors = nil
			iRule.Redirect = nil
			iRule.ExtensionRefs = nil
		}

		compiledRules = append(compiledRules, iRule)
	}

	validationCondition := buildAcceptedCondition(routeErrors, route.Generation)
	resolvedRefsCondition := buildResolvedRefsCondition(routeErrors, route.Generation)
	applyNoPolicyTLSMessage(&resolvedRefsCondition, compiledRules)

	return &InternalHTTPRoute{
		Route:                   route,
		Rules:                   compiledRules,
		Hostnames:               hostnames,
		ParentRefs:              route.Spec.ParentRefs,
		ExtensionRefBackendRefs: extensionRefBackendRefs,
		ValidationCondition:     validationCondition,
		ResolvedRefsCondition:   resolvedRefsCondition,
	}
}

// Validate checks that the HTTPRoute values are syntactically and structurally correct.
func (s *HTTPRouteState) Validate() error {
	if s.HTTPRoute == nil {
		return nil
	}
	if s.Internal == nil {
		s.Compile(nil, nil, nil, nil)
	}
	if s.Internal.ValidationCondition.Status == metav1.ConditionFalse {
		return errors.New(s.Internal.ValidationCondition.Message)
	}
	return nil
}

// ComputeAcceptedCondition calculates the RouteConditionAccepted condition for a given parentRef and gateways/listenerSets.
func (s *HTTPRouteState) ComputeAcceptedCondition(parentRef gatewayv1.ParentReference, gateways []*GatewayState, namespaces map[string]*corev1.Namespace, listenerSets []*ListenerSetState) metav1.Condition {
	if s.Internal == nil {
		s.Compile(nil, nil, nil, nil)
	}

	var gws []*gatewayv1.Gateway
	for _, g := range gateways {
		if g != nil && g.Gateway != nil {
			gws = append(gws, g.Gateway)
		}
	}
	var lss []*gatewayv1.ListenerSet
	for _, ls := range listenerSets {
		if ls != nil && ls.ListenerSet != nil {
			lss = append(lss, ls.ListenerSet)
		}
	}

	compiled := CompileModel(ModelInputs{
		Gateways:     gws,
		ListenerSets: lss,
		HTTPRoutes:   []*gatewayv1.HTTPRoute{s.HTTPRoute},
		Namespaces:   namespaces,
	})

	boundListeners := make(map[*EffectiveListener]bool)
	return bindRouteParentRef(s.HTTPRoute, s, parentRef, compiled, namespaces, boundListeners)
}

// ComputeResolvedRefsCondition calculates the RouteConditionResolvedRefs condition.
func (s *HTTPRouteState) ComputeResolvedRefsCondition(services map[types.NamespacedName]*corev1.Service, refValidator ReferenceGrantValidator) metav1.Condition {
	if s.Internal == nil || services != nil || refValidator != nil {
		s.Compile(services, nil, nil, refValidator)
	}
	return s.Internal.ResolvedRefsCondition
}

// IsAccepted returns true if the route has an Accepted condition with Status True for the given controller.
func (s *HTTPRouteState) IsAccepted(controllerName string) bool {
	if s == nil || s.HTTPRoute == nil {
		return false
	}
	return isRouteAccepted(s.Status.Parents, controllerName)
}

// IsAcceptedForParentRef checks if the route is accepted for a specific parent reference.
func (s *HTTPRouteState) IsAcceptedForParentRef(parentRef gatewayv1.ParentReference, controllerName string) bool {
	if s == nil || s.HTTPRoute == nil {
		return false
	}
	return isRouteAcceptedForParentRef(s.Status.Parents, parentRef, s.Namespace, controllerName)
}

func (s *HTTPRouteState) MatchesGateway(gw *gatewayv1.Gateway, controllerName string) bool {
	if s.HTTPRoute == nil {
		return false
	}

	for _, ps := range s.HTTPRoute.Status.Parents {
		if string(ps.ControllerName) == controllerName {
			if string(ps.ParentRef.Name) == gw.Name {
				for _, c := range ps.Conditions {
					if c.Type == string(gatewayv1.RouteConditionAccepted) && c.Status == metav1.ConditionTrue {
						return true
					}
				}
			}
		}
	}

	return false
}

// resolveBackendTarget resolves a BackendObjectReference to an InternalBackend,
// performing kind/group checks, cross-namespace ReferenceGrant validation, Service resolution,
// and BackendTLSPolicy matching.
func resolveBackendTarget(
	backendRef gatewayv1.BackendObjectReference,
	routeKind string,
	routeNamespace string,
	services map[types.NamespacedName]*corev1.Service,
	backendTLSPolicies *CompiledBackendTLSPolicies,
	configMaps map[types.NamespacedName]*CompiledConfigMap,
	refValidator ReferenceGrantValidator,
) (*InternalBackend, *ConditionError) {
	group := ValueOf(backendRef.Group)
	kind := ValueOf(backendRef.Kind)
	if kind == "" {
		kind = "Service"
	}

	if (group != "" && group != "core") || kind != "Service" {
		var msg string
		if group != "" && group != "core" {
			msg = fmt.Sprintf("Unsupported backend: %s/%s", group, kind)
		} else {
			msg = fmt.Sprintf("Unsupported backend kind: %s", kind)
		}
		return nil, &ConditionError{
			Type:    string(gatewayv1.RouteConditionResolvedRefs),
			Reason:  string(gatewayv1.RouteReasonInvalidKind),
			Message: msg,
		}
	}

	svcNamespace := routeNamespace
	if backendRef.Namespace != nil && string(*backendRef.Namespace) != "" {
		svcNamespace = string(*backendRef.Namespace)
	}

	// Cross-namespace ReferenceGrant check
	if svcNamespace != routeNamespace {
		from := Reference{
			GroupKind: schema.GroupKind{Group: gatewayv1.GroupName, Kind: routeKind},
			Namespace: routeNamespace,
		}
		to := Reference{
			GroupKind: schema.GroupKind{Group: string(group), Kind: string(kind)},
			Namespace: svcNamespace,
			Name:      string(backendRef.Name),
		}
		if refValidator == nil || !refValidator.IsReferencePermitted(from, to) {
			return nil, &ConditionError{
				Type:    string(gatewayv1.RouteConditionResolvedRefs),
				Reason:  string(gatewayv1.RouteReasonRefNotPermitted),
				Message: fmt.Sprintf("Cross-namespace reference to service %s/%s is not permitted by any ReferenceGrant", svcNamespace, string(backendRef.Name)),
			}
		}
	}

	// Service resolution
	port := int32(80)
	switch routeKind {
	case "TLSRoute":
		port = int32(443)
	case "TCPRoute", "UDPRoute":
		port = int32(0)
	}
	if backendRef.Port != nil {
		port = int32(*backendRef.Port)
	}

	svcKey := types.NamespacedName{
		Namespace: svcNamespace,
		Name:      string(backendRef.Name),
	}

	// BackendTLSPolicy resolution variables
	var tlsConfig *InternalTLSConfig
	var backendErr *ErrorState
	var selectedPolicy *gatewayv1.BackendTLSPolicy

	var svc *corev1.Service
	var appProtocol *string
	if services != nil {
		var ok bool
		svc, ok = services[svcKey]
		if !ok || svc == nil {
			return nil, &ConditionError{
				Type:    string(gatewayv1.RouteConditionResolvedRefs),
				Reason:  string(gatewayv1.RouteReasonBackendNotFound),
				Message: fmt.Sprintf("Backend service %s/%s not found", svcNamespace, string(backendRef.Name)),
			}
		}

		var portName string
		for _, p := range svc.Spec.Ports {
			if p.Port == port {
				appProtocol = p.AppProtocol
				portName = p.Name
				if svc.Spec.ClusterIP == corev1.ClusterIPNone && p.TargetPort.IntValue() > 0 {
					port = int32(p.TargetPort.IntValue())
				}
				break
			}
		}

		selectedPolicy = backendTLSPolicies.PolicyForService(svcKey, portName)
	} else {
		selectedPolicy = backendTLSPolicies.PolicyForService(svcKey, "")
	}

	if selectedPolicy != nil {
		https := "https"
		appProtocol = &https

		caCerts, isValid := validateBackendTLSPolicy(selectedPolicy, configMaps)
		if !isValid {
			tlsConfig = &InternalTLSConfig{
				Hostname:        string(selectedPolicy.Spec.Validation.Hostname),
				CACerts:         nil,
				SubjectAltNames: selectedPolicy.Spec.Validation.SubjectAltNames,
			}
			backendErr = &ErrorState{
				HTTPStatusCode: http.StatusInternalServerError,
				HTTPMessage:    "Invalid or unresolvable BackendTLSPolicy",
			}
		} else {
			tlsConfig = &InternalTLSConfig{
				Hostname:                string(selectedPolicy.Spec.Validation.Hostname),
				CACerts:                 caCerts,
				WellKnownCACertificates: selectedPolicy.Spec.Validation.WellKnownCACertificates,
				SubjectAltNames:         selectedPolicy.Spec.Validation.SubjectAltNames,
			}
		}
	}

	return &InternalBackend{
		Host:        fmt.Sprintf("%s.%s.svc.cluster.local", backendRef.Name, svcNamespace),
		Port:        port,
		AppProtocol: appProtocol,
		HTTP2:       routeKind == "GRPCRoute",
		TLSConfig:   tlsConfig,
		Error:       backendErr,
	}, nil
}

// validateBackendTLSPolicy validates that all CACertificateRefs of the BackendTLSPolicy can be resolved
// and contain valid PEM certificate data, or that WellKnownCACertificates is valid.
func validateBackendTLSPolicy(
	policy *gatewayv1.BackendTLSPolicy,
	configMaps map[types.NamespacedName]*CompiledConfigMap,
) ([][]byte, bool) {
	if policy == nil {
		return nil, false
	}
	if policy.Spec.Validation.WellKnownCACertificates != nil {
		if *policy.Spec.Validation.WellKnownCACertificates == gatewayv1.WellKnownCACertificatesSystem {
			return nil, true
		}
		return nil, false
	}
	if len(policy.Spec.Validation.CACertificateRefs) == 0 {
		return nil, true
	}
	var caCerts [][]byte
	for _, caRef := range policy.Spec.Validation.CACertificateRefs {
		if string(caRef.Group) != "" || string(caRef.Kind) != "ConfigMap" {
			return nil, false
		}
		cmKey := types.NamespacedName{Namespace: policy.Namespace, Name: string(caRef.Name)}
		cm, ok := configMaps[cmKey]
		if !ok || cm == nil {
			return nil, false
		}
		data, err := ExtractCACertFromConfigMap(cm)
		if err != nil {
			return nil, false
		}
		caCerts = append(caCerts, data)
	}
	return caCerts, true
}

// compileURLRewriteFilter compiles an HTTPURLRewriteFilter into an InternalRewrite.
func compileURLRewriteFilter(rw *gatewayv1.HTTPURLRewriteFilter) (*InternalRewrite, error) {
	if rw == nil {
		return nil, nil
	}
	iRw := &InternalRewrite{
		Hostname: rw.Hostname,
	}
	if rw.Path != nil {
		switch rw.Path.Type {
		case gatewayv1.FullPathHTTPPathModifier:
			iRw.Path = &InternalPathRewrite{
				Type:  gatewayv1.FullPathHTTPPathModifier,
				Value: ValueOf(rw.Path.ReplaceFullPath),
			}
		case gatewayv1.PrefixMatchHTTPPathModifier:
			iRw.Path = &InternalPathRewrite{
				Type:  gatewayv1.PrefixMatchHTTPPathModifier,
				Value: ValueOf(rw.Path.ReplacePrefixMatch),
			}
		default:
			return nil, fmt.Errorf("Unsupported rewrite path modifier type: %s", rw.Path.Type)
		}
	}
	return iRw, nil
}

// compileRequestMirrorFilter validates the filter settings and resolves the mirror backend target.
func compileRequestMirrorFilter(
	m *gatewayv1.HTTPRequestMirrorFilter,
	rule *InternalRule,
	routeKind string,
	routeNamespace string,
	services map[types.NamespacedName]*corev1.Service,
	backendTLSPolicies *CompiledBackendTLSPolicies,
	configMaps map[types.NamespacedName]*CompiledConfigMap,
	refValidator ReferenceGrantValidator,
) (*InternalMirror, *ConditionError) {
	numerator := int32(100)
	denominator := int32(100)

	if m.Percent != nil && m.Fraction != nil {
		return nil, recordRuleValidationError(rule, "cannot specify both percent and fraction for request mirror filter")
	} else if m.Percent != nil {
		if *m.Percent < 0 || *m.Percent > 100 {
			return nil, recordRuleValidationError(rule, fmt.Sprintf("invalid percent %d for request mirror filter: must be between 0 and 100", *m.Percent))
		}
		numerator = *m.Percent
		denominator = 100
	} else if m.Fraction != nil {
		denom := int32(100)
		if m.Fraction.Denominator != nil {
			denom = *m.Fraction.Denominator
		}
		if m.Fraction.Numerator < 0 || denom < 1 || m.Fraction.Numerator > denom {
			return nil, recordRuleValidationError(rule, fmt.Sprintf("invalid fraction %d/%d for request mirror filter", m.Fraction.Numerator, denom))
		}
		numerator = m.Fraction.Numerator
		denominator = denom
	}

	backend, refErr := resolveBackendTarget(
		m.BackendRef,
		routeKind,
		routeNamespace,
		services,
		backendTLSPolicies,
		configMaps,
		refValidator,
	)
	if refErr != nil {
		return nil, refErr
	}

	return &InternalMirror{
		Backend:     *backend,
		Numerator:   numerator,
		Denominator: denominator,
	}, nil
}
