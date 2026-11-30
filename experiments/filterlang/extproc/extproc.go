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

package extproc

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	// AttributesKey is the ProcessingRequest.attributes key carrying GARI's
	// compiled extension identity. Its value matches pkg/proxy.ExtProcAttributesKey.
	AttributesKey = "gateway.gke-labs.io/ext_proc"

	extensionNamespaceAttribute = "extension.namespace"
	extensionNameAttribute      = "extension.name"
)

type programKey struct {
	namespace string
	name      string
}

// ProgramStore stores compiled filterlang programs keyed by (namespace, name)
// for concurrent lookup during ext_proc request processing.
//
// Concurrency invariants:
//   - ProgramStore holds mu only while reading or mutating programs.
//   - Set deletes the key when program is nil so Get never returns a nil
//     program with ok set to true.
type ProgramStore struct {
	// mu guards programs.
	mu sync.RWMutex

	// programs maps (namespace, name) keys to compiled filterlang programs.
	programs map[programKey]*filterlang.Program
}

// NewProgramStore returns an empty ProgramStore ready for concurrent use.
func NewProgramStore() *ProgramStore {
	return &ProgramStore{programs: make(map[programKey]*filterlang.Program)}
}

// Set stores program under (namespace, name). Passing nil deletes any entry for that key.
func (s *ProgramStore) Set(namespace, name string, program *filterlang.Program) {
	key := programKey{namespace: namespace, name: name}
	s.mu.Lock()
	defer s.mu.Unlock()
	if program == nil {
		delete(s.programs, key)
		return
	}
	if s.programs == nil {
		s.programs = make(map[programKey]*filterlang.Program)
	}
	s.programs[key] = program
}

// Delete removes any program registered under (namespace, name).
func (s *ProgramStore) Delete(namespace, name string) {
	key := programKey{namespace: namespace, name: name}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.programs, key)
}

// Get returns the compiled program registered under (namespace, name).
func (s *ProgramStore) Get(namespace, name string) (*filterlang.Program, bool) {
	if s == nil {
		return nil, false
	}
	key := programKey{namespace: namespace, name: name}
	s.mu.RLock()
	defer s.mu.RUnlock()
	program, ok := s.programs[key]
	return program, ok
}

// Server implements Envoy's ext_proc v3 ExternalProcessor service by evaluating
// compiled filterlang programs looked up in a ProgramStore.
type Server struct {
	extprocv3.UnimplementedExternalProcessorServer
	store  *ProgramStore
	limits filterlang.EvalLimits
}

// NewServer creates a Server backed by store that evaluates each request under limits.
func NewServer(store *ProgramStore, limits filterlang.EvalLimits) *Server {
	clonedLimits := limits
	clonedLimits.AllowedRedirectHosts = slices.Clone(limits.AllowedRedirectHosts)
	return &Server{store: store, limits: clonedLimits}
}

// Process handles an ext_proc v3 stream by evaluating incoming request headers
// against the compiled filterlang program identified by request attributes.
func (s *Server) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	for {
		request, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if err := stream.Send(s.processRequest(request)); err != nil {
			return err
		}
	}
}

func (s *Server) processRequest(request *extprocv3.ProcessingRequest) *extprocv3.ProcessingResponse {
	requestHeaders := request.GetRequestHeaders()
	if requestHeaders == nil {
		return errorResponse("missing request headers")
	}
	namespace, name, ok := lookupExtensionKey(request.GetAttributes())
	if !ok {
		return errorResponse("missing ext_proc extension attributes")
	}
	program, found := s.store.Get(namespace, name)
	if !found || program == nil {
		return errorResponse("no program registered for extension")
	}
	filterRequest, err := buildFilterRequest(requestHeaders.GetHeaders().GetHeaders())
	if err != nil {
		return errorResponse(err.Error())
	}
	action, err := program.Eval(filterRequest, s.limits)
	if err != nil {
		return errorResponse(err.Error())
	}
	return actionToResponse(action)
}

func lookupExtensionKey(attributes map[string]*structpb.Struct) (string, string, bool) {
	attributeStruct := attributes[AttributesKey]
	if attributeStruct == nil {
		return "", "", false
	}
	fields := attributeStruct.GetFields()
	namespace := fields[extensionNamespaceAttribute].GetStringValue()
	name := fields[extensionNameAttribute].GetStringValue()
	return namespace, name, namespace != "" && name != ""
}

func buildFilterRequest(headerList []*corev3.HeaderValue) (filterlang.Request, error) {
	headers := make(map[string]string, len(headerList))
	var request filterlang.Request
	var sawPath bool
	for _, header := range headerList {
		if header == nil {
			continue
		}
		key := strings.ToLower(header.GetKey())
		value := headerValueString(header)
		switch key {
		case ":method":
			if request.Method == "" {
				request.Method = value
			}
		case ":scheme":
			if request.Scheme == "" {
				request.Scheme = strings.ToLower(value)
			}
		case ":authority":
			if request.Host == "" {
				request.Host = value
			}
		case ":path":
			if !sawPath {
				sawPath = true
				rawPath, rawQuery, _ := strings.Cut(value, "?")
				decodedPath, err := url.PathUnescape(rawPath)
				if err != nil {
					return filterlang.Request{}, fmt.Errorf("decoding :path: %w", err)
				}
				request.Path = decodedPath
				request.RawQuery = rawQuery
			}
		default:
			if key == "" || strings.HasPrefix(key, ":") {
				continue
			}
			if _, exists := headers[key]; !exists {
				headers[key] = value
			}
		}
	}
	if len(headers) > 0 {
		request.Headers = headers
	}
	return request, nil
}

func headerValueString(header *corev3.HeaderValue) string {
	if len(header.GetRawValue()) > 0 {
		return string(header.GetRawValue())
	}
	return header.GetValue()
}

func actionToResponse(action filterlang.Action) *extprocv3.ProcessingResponse {
	switch action.Kind {
	case filterlang.ActionNext:
		return &extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestHeaders{
				RequestHeaders: &extprocv3.HeadersResponse{
					Response: &extprocv3.CommonResponse{Status: extprocv3.CommonResponse_CONTINUE},
				},
			},
		}
	case filterlang.ActionRedirect:
		return immediateResponse(action.Status, map[string]string{"Location": action.Location}, nil, "")
	case filterlang.ActionRespond:
		var body []byte
		if action.Body != "" {
			body = []byte(action.Body)
		}
		return immediateResponse(action.Status, action.Headers, body, "")
	default:
		return errorResponse("unsupported filterlang action")
	}
}

func errorResponse(details string) *extprocv3.ProcessingResponse {
	return immediateResponse(http.StatusInternalServerError, nil, []byte(http.StatusText(http.StatusInternalServerError)), details)
}

func immediateResponse(statusCode int, headers map[string]string, body []byte, details string) *extprocv3.ProcessingResponse {
	var mutation *extprocv3.HeaderMutation
	if len(headers) > 0 {
		setHeaders := make([]*corev3.HeaderValueOption, 0, len(headers))
		for _, name := range slices.Sorted(maps.Keys(headers)) {
			setHeaders = append(setHeaders, &corev3.HeaderValueOption{
				Header:       &corev3.HeaderValue{Key: name, RawValue: []byte(headers[name])},
				AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
			})
		}
		mutation = &extprocv3.HeaderMutation{SetHeaders: setHeaders}
	}
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_ImmediateResponse{
			ImmediateResponse: &extprocv3.ImmediateResponse{
				Status:  &typev3.HttpStatus{Code: typev3.StatusCode(statusCode)},
				Headers: mutation,
				Body:    body,
				Details: details,
			},
		},
	}
}
