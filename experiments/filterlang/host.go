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

package filterlang

import (
	"errors"
	"fmt"
	"html"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/gke-labs/gateway-api-reference-implementation/pkg/pathtemplate"
)

// ErrInvalidOutput reports an unsafe or invalid HTTP redirect or response action.
var ErrInvalidOutput = errors.New("invalid HTTP output")

// Request is an immutable HTTP request snapshot passed to Program.Eval.
type Request struct {
	Method, Scheme, Host, Path, RawQuery string
	Query, Headers                       map[string]string
}

// RequestFromHTTP builds a Request snapshot from httpRequest, lowercasing Host
// with any trailing port stripped and mapping each query key and lowercased
// header name to its first value.
func RequestFromHTTP(httpRequest *http.Request) Request {
	if httpRequest == nil {
		return Request{}
	}
	scheme, rawHost := "http", httpRequest.Host
	if httpRequest.TLS != nil {
		scheme = "https"
	}
	var path, rawQuery string
	if httpRequest.URL != nil {
		if httpRequest.URL.Scheme != "" {
			scheme = strings.ToLower(httpRequest.URL.Scheme)
		}
		if rawHost == "" {
			rawHost = httpRequest.URL.Host
		}
		path, rawQuery = httpRequest.URL.Path, httpRequest.URL.RawQuery
	}
	headers := make(map[string]string, len(httpRequest.Header))
	for _, name := range slices.Sorted(maps.Keys(httpRequest.Header)) {
		if values := httpRequest.Header[name]; len(values) > 0 {
			headers[strings.ToLower(name)] = values[0]
		}
	}
	return Request{
		Method: httpRequest.Method, Scheme: scheme, Host: normalizeHost(rawHost),
		Path: path, RawQuery: rawQuery, Query: parseFirstQueryValues(rawQuery), Headers: headers,
	}
}

// ActionKind identifies the HTTP outcome returned by a filter program.
type ActionKind string

const (
	ActionNext     ActionKind = "next"
	ActionRedirect ActionKind = "redirect"
	ActionRespond  ActionKind = "respond"
)

// Action describes the HTTP outcome returned by Program.Eval.
type Action struct {
	Kind           ActionKind
	Status         int
	Location, Body string
	Headers        map[string]string
}

type requestObject struct {
	summary string
	fields  map[string]Value
}

func newRequestObject(request Request) *requestObject {
	queryMap := request.Query
	if queryMap == nil && request.RawQuery != "" {
		queryMap = parseFirstQueryValues(request.RawQuery)
	}
	normalizedHeaders := make(map[string]string, len(request.Headers))
	for _, name := range slices.Sorted(maps.Keys(request.Headers)) {
		normalizedHeaders[strings.ToLower(name)] = request.Headers[name]
	}
	return &requestObject{
		summary: fmt.Sprintf("Request(%s %s)", request.Method, request.Path),
		fields: map[string]Value{
			"method": StringValue(request.Method), "scheme": StringValue(request.Scheme),
			"host": StringValue(normalizeHost(request.Host)), "path": StringValue(request.Path),
			"raw_query": StringValue(request.RawQuery),
			"query":     stringMapToDict(queryMap), "headers": stringMapToDict(normalizedHeaders),
		},
	}
}

func (*requestObject) TypeName() string { return "Request" }
func (r *requestObject) String() string { return r.summary }
func (r *requestObject) GetAttribute(name string) (Value, bool) {
	value, ok := r.fields[name]
	return value, ok
}
func (*requestObject) CallMethod(*Budget, string, []Value) (Value, bool, error) {
	return nil, false, nil
}

type regexObject struct {
	pattern    string
	compiled   *regexp.Regexp
	groupNames []string
}

func (*regexObject) TypeName() string                  { return "Regex" }
func (r *regexObject) String() string                  { return fmt.Sprintf("Regex(%q)", r.pattern) }
func (*regexObject) GetAttribute(string) (Value, bool) { return nil, false }
func (r *regexObject) CallMethod(budget *Budget, name string, arguments []Value) (Value, bool, error) {
	if name != "match" {
		return nil, false, nil
	}
	text, err := singleStringArgument("Regex.match", arguments)
	if err != nil {
		return nil, true, err
	}
	if err := budget.ChargeScanBytes(len(text)); err != nil {
		return nil, true, err
	}
	indices := r.compiled.FindStringSubmatchIndex(text)
	if indices == nil {
		return None, true, nil
	}
	groups := make([]matchGroup, len(indices)/2)
	named := make(map[string]string)
	for i := range groups {
		start, end := indices[2*i], indices[2*i+1]
		if start < 0 || end < 0 {
			continue
		}
		groups[i] = matchGroup{value: text[start:end], matched: true}
		if i > 0 && i < len(r.groupNames) && r.groupNames[i] != "" {
			if _, exists := named[r.groupNames[i]]; !exists {
				named[r.groupNames[i]] = text[start:end]
			}
		}
	}
	return HostValue{Object: &matchObject{groups: groups, named: named}}, true, nil
}

type pathTemplateObject struct {
	pattern  string
	compiled *pathtemplate.Template
}

func (*pathTemplateObject) TypeName() string                  { return "PathTemplate" }
func (t *pathTemplateObject) String() string                  { return fmt.Sprintf("PathTemplate(%q)", t.pattern) }
func (*pathTemplateObject) GetAttribute(string) (Value, bool) { return nil, false }
func (t *pathTemplateObject) CallMethod(budget *Budget, name string, arguments []Value) (Value, bool, error) {
	if name != "match" {
		return nil, false, nil
	}
	path, err := singleStringArgument("PathTemplate.match", arguments)
	if err != nil {
		return nil, true, err
	}
	if err := budget.ChargeScanBytes(len(path)); err != nil {
		return nil, true, err
	}
	captures, matched := t.compiled.Match(path)
	if !matched {
		return None, true, nil
	}
	return HostValue{Object: &matchObject{named: captures}}, true, nil
}

type matchGroup struct {
	value   string
	matched bool
}

type matchObject struct {
	groups []matchGroup
	named  map[string]string
}

func (*matchObject) TypeName() string                  { return "Match" }
func (*matchObject) String() string                    { return "Match" }
func (*matchObject) GetAttribute(string) (Value, bool) { return nil, false }
func (m *matchObject) CallMethod(_ *Budget, name string, arguments []Value) (Value, bool, error) {
	switch name {
	case "named":
		key, err := singleStringArgument("Match.named", arguments)
		if err != nil {
			return nil, true, err
		}
		if value, found := m.named[key]; found {
			return StringValue(value), true, nil
		}
		return None, true, nil
	case "group":
		if len(arguments) != 1 {
			return nil, true, fmt.Errorf("Match.group expects 1 argument, got %d", len(arguments))
		}
		index, ok := arguments[0].(IntValue)
		if !ok {
			return nil, true, fmt.Errorf("Match.group expects int, got %s", valueTypeName(arguments[0]))
		}
		if index < 0 || int64(index) >= int64(len(m.groups)) || !m.groups[index].matched {
			return None, true, nil
		}
		return StringValue(m.groups[index].value), true, nil
	}
	return nil, false, nil
}

type actionObject struct{ action Action }

var nextActionValue Value = HostValue{Object: &actionObject{action: Action{Kind: ActionNext}}}

func (*actionObject) TypeName() string                  { return "Action" }
func (a *actionObject) String() string                  { return fmt.Sprintf("Action(%s)", a.action.Kind) }
func (*actionObject) GetAttribute(string) (Value, bool) { return nil, false }
func (*actionObject) CallMethod(*Budget, string, []Value) (Value, bool, error) {
	return nil, false, nil
}
func (a *actionObject) toAction() Action {
	cloned := a.action
	cloned.Headers = maps.Clone(a.action.Headers)
	return cloned
}

func buildHostFunctions(patterns *compiledPatterns) map[string]HostFunction {
	return map[string]HostFunction{
		"url_query_escape":    makeEscapeFunction("url_query_escape", url.QueryEscape),
		"url_path_escape":     makeEscapeFunction("url_path_escape", url.PathEscape),
		"url_segments_escape": makeEscapeFunction("url_segments_escape", escapeURLSegments),
		"html_escape":         makeEscapeFunction("html_escape", html.EscapeString),
		"redirect":            evalRedirect,
		"respond":             evalRespond,
		"next":                evalNext,
		"re_compile":          makePatternLookup("re_compile", patterns.regexes),
		"path_template":       makePatternLookup("path_template", patterns.templates),
	}
}

func makePatternLookup[T HostObject](name string, table map[string]T) HostFunction {
	return func(_ *Budget, arguments []Value) (Value, error) {
		pattern, err := singleStringArgument(name, arguments)
		if err != nil {
			return nil, err
		}
		compiled, ok := table[pattern]
		if !ok {
			return nil, fmt.Errorf("%s pattern %q was not compiled at compile time", name, pattern)
		}
		return HostValue{Object: compiled}, nil
	}
}

func makeEscapeFunction(name string, escape func(string) string) HostFunction {
	return func(budget *Budget, arguments []Value) (Value, error) {
		text, err := singleStringArgument(name, arguments)
		if err != nil {
			return nil, err
		}
		if err := budget.CheckStringBytes(len(text)); err != nil {
			return nil, err
		}
		if err := budget.ChargeScanBytes(len(text)); err != nil {
			return nil, err
		}
		if len(text) > budget.maxAllocBytes-budget.allocBytesUsed {
			return nil, fmt.Errorf("%w: allocation limit of %d bytes exceeded", ErrBudgetExceeded, budget.maxAllocBytes)
		}
		escaped := escape(text)
		if err := budget.AllocString(len(escaped)); err != nil {
			return nil, err
		}
		return StringValue(escaped), nil
	}
}

func escapeURLSegments(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

func evalRedirect(budget *Budget, arguments []Value) (Value, error) {
	status, location, err := parseStatusAndText("redirect", budget, arguments, 2)
	if err != nil {
		return nil, err
	}
	if status != 301 && status != 302 && status != 303 && status != 307 && status != 308 {
		return nil, fmt.Errorf("%w: redirect status %d is not in {301, 302, 303, 307, 308}", ErrInvalidOutput, status)
	}
	if err := validateRedirectLocation(location, budget.allowedRedirectHosts); err != nil {
		return nil, err
	}
	return HostValue{Object: &actionObject{action: Action{Kind: ActionRedirect, Status: int(status), Location: location}}}, nil
}

func evalRespond(budget *Budget, arguments []Value) (Value, error) {
	status, body, err := parseStatusAndText("respond", budget, arguments, 3)
	if err != nil {
		return nil, err
	}
	if status < 200 || status > 599 {
		return nil, fmt.Errorf("%w: respond status %d is outside 200..599", ErrInvalidOutput, status)
	}
	headers, err := validateResponseHeaders(arguments[2])
	if err != nil {
		return nil, err
	}
	return HostValue{Object: &actionObject{action: Action{Kind: ActionRespond, Status: int(status), Body: body, Headers: headers}}}, nil
}

func parseStatusAndText(name string, budget *Budget, arguments []Value, wantCount int) (int64, string, error) {
	if len(arguments) != wantCount {
		return 0, "", fmt.Errorf("%s expects %d arguments, got %d", name, wantCount, len(arguments))
	}
	status, ok := arguments[0].(IntValue)
	if !ok {
		return 0, "", fmt.Errorf("%s status must be int, got %s", name, valueTypeName(arguments[0]))
	}
	text, ok := arguments[1].(StringValue)
	if !ok {
		return 0, "", fmt.Errorf("%s argument 2 must be str, got %s", name, valueTypeName(arguments[1]))
	}
	return int64(status), string(text), budget.CheckStringBytes(len(text))
}

func validateResponseHeaders(value Value) (map[string]string, error) {
	if _, isNone := value.(NoneValue); isNone {
		return nil, nil
	}
	dict, ok := value.(*DictValue)
	if !ok {
		return nil, fmt.Errorf("respond headers must be dict or None, got %s", valueTypeName(value))
	}
	items := dict.Items()
	if len(items) == 0 {
		return nil, nil
	}
	headers := make(map[string]string, len(items))
	for _, item := range items {
		nameValue, nameOK := item.Key.(StringValue)
		headerValue, valueOK := item.Value.(StringValue)
		if !nameOK || !valueOK {
			return nil, fmt.Errorf("%w: response headers must map str to str", ErrInvalidOutput)
		}
		name, text := string(nameValue), string(headerValue)
		if !isValidHeaderName(name) {
			return nil, fmt.Errorf("%w: invalid response header name %q", ErrInvalidOutput, name)
		}
		if containsForbiddenHeaderByte(text) {
			return nil, fmt.Errorf("%w: response header %q contains CR, LF, or NUL", ErrInvalidOutput, name)
		}
		headers[name] = text
	}
	return headers, nil
}

func evalNext(_ *Budget, arguments []Value) (Value, error) {
	if len(arguments) != 0 {
		return nil, fmt.Errorf("next expects 0 arguments, got %d", len(arguments))
	}
	return nextActionValue, nil
}

// validateRedirectLocation enforces HTTP redirect output safety invariants:
//   - Location never contains ASCII control bytes (< 0x20 or 0x7f), including CR, LF, NUL, and TAB.
//   - Relative locations start with "/" and reject "//" and "/\" prefixes.
//   - Absolute locations use an explicit "http://" or "https://" scheme with a
//     non-empty host, and obey allowedHosts when configured.
func validateRedirectLocation(location string, allowedHosts map[string]struct{}) error {
	if containsASCIIControlByte(location) {
		return fmt.Errorf("%w: redirect location contains ASCII control byte", ErrInvalidOutput)
	}
	if strings.HasPrefix(location, "/") {
		if len(location) >= 2 && (location[1] == '/' || location[1] == 0x5c) {
			return fmt.Errorf("%w: redirect location %q has protocol-relative prefix", ErrInvalidOutput, location)
		}
		if _, err := url.Parse(location); err != nil {
			return fmt.Errorf("%w: invalid redirect path %q", ErrInvalidOutput, location)
		}
		return nil
	}
	if !((len(location) >= 7 && strings.EqualFold(location[:7], "http://")) ||
		(len(location) >= 8 && strings.EqualFold(location[:8], "https://"))) {
		return fmt.Errorf("%w: redirect location %q must be a relative path or http/https URL", ErrInvalidOutput, location)
	}
	parsed, err := url.Parse(location)
	if err != nil || parsed.Hostname() == "" {
		return fmt.Errorf("%w: invalid redirect URL %q", ErrInvalidOutput, location)
	}
	if allowedHosts != nil {
		if _, ok := allowedHosts[strings.ToLower(parsed.Hostname())]; !ok {
			if _, okWithPort := allowedHosts[strings.ToLower(parsed.Host)]; !okWithPort {
				return fmt.Errorf("%w: redirect host %q is not in AllowedRedirectHosts", ErrInvalidOutput, parsed.Hostname())
			}
		}
	}
	return nil
}

func buildAllowedHosts(hosts []string) map[string]struct{} {
	if len(hosts) == 0 {
		return nil
	}
	allowed := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		if trimmed := strings.ToLower(strings.TrimSpace(host)); trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}
	return allowed
}

var forbiddenHeaderBytes = string([]byte{0x0d, 0x0a, 0x00})

func containsForbiddenHeaderByte(value string) bool {
	return strings.ContainsAny(value, forbiddenHeaderBytes)
}

func containsASCIIControlByte(value string) bool {
	for i := range len(value) {
		if value[i] < 0x20 || value[i] == 0x7f {
			return true
		}
	}
	return false
}

// isValidHeaderName validates an RFC 9110 Section 5.6.2 token (1*tchar).
func isValidHeaderName(name string) bool {
	return name != "" && !strings.ContainsFunc(name, func(character rune) bool {
		return character >= 128 || !((character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			strings.IndexByte("!#$%&'*+-.^_`|~", byte(character)) >= 0)
	})
}

func singleStringArgument(name string, arguments []Value) (string, error) {
	if len(arguments) != 1 {
		return "", fmt.Errorf("%s expects 1 argument, got %d", name, len(arguments))
	}
	value, ok := arguments[0].(StringValue)
	if !ok {
		return "", fmt.Errorf("%s expects str, got %s", name, valueTypeName(arguments[0]))
	}
	return string(value), nil
}

func normalizeHost(rawHost string) string {
	host := strings.TrimSpace(rawHost)
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	return strings.ToLower(host)
}

func parseFirstQueryValues(rawQuery string) map[string]string {
	if rawQuery == "" {
		return nil
	}
	parsed := (&url.URL{RawQuery: rawQuery}).Query()
	if len(parsed) == 0 {
		return nil
	}
	first := make(map[string]string, len(parsed))
	for _, key := range slices.Sorted(maps.Keys(parsed)) {
		if values := parsed[key]; len(values) > 0 {
			first[key] = values[0]
		}
	}
	return first
}

func stringMapToDict(entries map[string]string) *DictValue {
	if len(entries) == 0 {
		return &DictValue{}
	}
	items := make([]DictItem, 0, len(entries))
	index := make(map[Value]int, len(entries))
	for _, key := range slices.Sorted(maps.Keys(entries)) {
		keyValue := StringValue(key)
		index[keyValue] = len(items)
		items = append(items, DictItem{Key: keyValue, Value: StringValue(entries[key])})
	}
	return &DictValue{items: items, index: index}
}
