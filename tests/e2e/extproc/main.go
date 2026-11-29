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

// Command extproc runs a minimal out-of-process Envoy ext_proc v3 gRPC server
// that implements k8s.io-style vanity redirects and ?go-get=1 responses for
// end-to-end validation of Gateway API ExtensionRef filters.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/gke-labs/gateway-api-reference-implementation/pkg/proxy"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	extensionGroup      = "redirect.example.io"
	kindVanityRedirect  = "VanityRedirect"
	kindGoGetResponder  = "GoGetResponder"
	extensionHeaderName = "X-Ext-Proc-Extension"
	slowResponseDelay   = 2 * time.Second
)

type redirectRule struct {
	pattern     *regexp.Regexp
	statusCode  typev3.StatusCode
	destination string
}

var redirectRuleSets = map[string][]redirectRule{
	"git-k8s-io": {
		// Ordered captures: match bare repo (with optional trailing slash) before repo/path.
		{regexp.MustCompile(`^/([^/]+)/?$`), typev3.StatusCode_MovedPermanently, "https://github.com/kubernetes/$1"},
		{regexp.MustCompile(`^/([^/]+)/(.+)$`), typev3.StatusCode_MovedPermanently, "https://github.com/kubernetes/$1/tree/master/$2"},
	},
	"sbom-k8s-io": {
		// Optional suffix capture (.sig may be present or absent).
		{regexp.MustCompile(`^/([^/]+)/release(\.sig)?$`), typev3.StatusCode_MovedPermanently, "https://dl.k8s.io/release/$1/kubernetes-release.spdx$2"},
	},
	"go-k8s-io": {
		// Capture expanded into a pre-encoded query string.
		{regexp.MustCompile(`^/owners/([^/]+)/?$`), typev3.StatusCode_Found, "https://cs.k8s.io/?q=$1&i=fosho&files=OWNERS&excludeFiles=vendor%2F&repos="},
	},
	"rel-k8s-io": {
		// Captures expanded across both path and #fragment.
		{regexp.MustCompile(`^/v([0-9]+\.[0-9]+)/([^/]+)$`), typev3.StatusCode_Found, "https://github.com/kubernetes/sig-release/tree/master/releases/release-$1/links.md#$2"},
	},
	"ci-test-k8s-io": {
		// Trailing-slash sensitivity: exact directory before file path before bare directory.
		{regexp.MustCompile(`^/e2e/$`), typev3.StatusCode_Found, "https://storage.googleapis.com/kubernetes-ci-logs/e2e/index.html"},
		{regexp.MustCompile(`^/e2e/(.+)$`), typev3.StatusCode_Found, "https://storage.googleapis.com/kubernetes-ci-logs/e2e/$1"},
		{regexp.MustCompile(`^/e2e$`), typev3.StatusCode_MovedPermanently, "https://ci-test.k8s.io/e2e/"},
	},
	"k8s-io-fallback": {
		{regexp.MustCompile(`^/docs/(.+)$`), typev3.StatusCode_MovedPermanently, "https://kubernetes.io/docs/$1"},
	},
}

type redirectServer struct {
	extprocv3.UnimplementedExternalProcessorServer
	slowDelay time.Duration
}

func (s *redirectServer) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	request, err := stream.Recv()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}

	response, err := s.handleRequest(stream.Context(), request)
	if err != nil {
		return err
	}
	return stream.Send(response)
}

func (s *redirectServer) handleRequest(ctx context.Context, request *extprocv3.ProcessingRequest) (*extprocv3.ProcessingResponse, error) {
	headers := request.GetRequestHeaders().GetHeaders().GetHeaders()
	rawTarget := headerValue(headers, ":path")
	rawPath, rawQuery, _ := strings.Cut(rawTarget, "?")
	queryValues, parseErr := url.ParseQuery(rawQuery)
	if parseErr != nil {
		queryValues = url.Values{}
	}

	attributes := request.GetAttributes()[proxy.ExtProcAttributesKey]
	group := stringAttribute(attributes, "extension.group")
	kind := stringAttribute(attributes, "extension.kind")
	namespace := stringAttribute(attributes, "extension.namespace")
	name := stringAttribute(attributes, "extension.name")
	routeNamespace := stringAttribute(attributes, "route.namespace")
	routeName := stringAttribute(attributes, "route.name")

	if group != extensionGroup || kind == "" || namespace == "" || name == "" || routeNamespace == "" || routeName == "" {
		return immediateResponse(typev3.StatusCode_InternalServerError, nil, []byte("missing or invalid ext_proc attributes")), nil
	}
	extensionIdentity := fmt.Sprintf("%s/%s/%s", kind, namespace, name)

	if kind == kindGoGetResponder && name == "k8s-go-get" {
		return goGetResponse(rawPath, extensionIdentity), nil
	}

	if kind == kindVanityRedirect && name == "slow-redirector" {
		delay := s.slowDelay
		if delay <= 0 {
			delay = slowResponseDelay
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			return immediateResponse(typev3.StatusCode_OK, map[string]string{extensionHeaderName: extensionIdentity}, []byte("delayed")), nil
		}
	}

	if kind != kindVanityRedirect {
		return immediateResponse(typev3.StatusCode_NotFound, map[string]string{extensionHeaderName: extensionIdentity}, []byte("unknown extension kind")), nil
	}

	if name == "k8s-io-fallback" && queryValues.Get("go-get") == "1" {
		return goGetResponse(rawPath, extensionIdentity), nil
	}

	if rules, ok := redirectRuleSets[name]; ok {
		for _, rule := range rules {
			if rule.pattern.MatchString(rawPath) {
				location := rule.pattern.ReplaceAllString(rawPath, rule.destination)
				return immediateResponse(rule.statusCode, map[string]string{
					"Location":          location,
					extensionHeaderName: extensionIdentity,
				}, nil), nil
			}
		}
	}

	if name == "k8s-io-fallback" {
		return &extprocv3.ProcessingResponse{
			Response: &extprocv3.ProcessingResponse_RequestHeaders{
				RequestHeaders: &extprocv3.HeadersResponse{
					Response: &extprocv3.CommonResponse{
						Status: extprocv3.CommonResponse_CONTINUE,
						HeaderMutation: &extprocv3.HeaderMutation{
							SetHeaders: []*corev3.HeaderValueOption{
								{
									Header: &corev3.HeaderValue{
										Key:      extensionHeaderName,
										RawValue: []byte(extensionIdentity),
									},
									AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
								},
							},
						},
					},
				},
			},
		}, nil
	}

	return immediateResponse(typev3.StatusCode_NotFound, map[string]string{extensionHeaderName: extensionIdentity}, []byte("no redirect matched")), nil
}

func goGetResponse(rawPath, extensionIdentity string) *extprocv3.ProcessingResponse {
	trimmed := strings.TrimPrefix(rawPath, "/")
	repository, _, _ := strings.Cut(trimmed, "/")
	if repository == "" {
		repository = "kubernetes"
	}
	escapedRepository := html.EscapeString(repository)
	body := fmt.Sprintf(
		`<!DOCTYPE html><html><head><meta name="go-import" content="k8s.io/%s git https://github.com/kubernetes/%s"></head><body></body></html>`,
		escapedRepository, escapedRepository,
	)
	return immediateResponse(typev3.StatusCode_OK, map[string]string{
		"Content-Type":      "text/html; charset=utf-8",
		extensionHeaderName: extensionIdentity,
	}, []byte(body))
}

func immediateResponse(statusCode typev3.StatusCode, headers map[string]string, body []byte) *extprocv3.ProcessingResponse {
	var mutation *extprocv3.HeaderMutation
	if len(headers) > 0 {
		setHeaders := make([]*corev3.HeaderValueOption, 0, len(headers))
		for key, value := range headers {
			setHeaders = append(setHeaders, &corev3.HeaderValueOption{
				Header: &corev3.HeaderValue{
					Key:      key,
					RawValue: []byte(value),
				},
				AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
			})
		}
		mutation = &extprocv3.HeaderMutation{SetHeaders: setHeaders}
	}
	return &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_ImmediateResponse{
			ImmediateResponse: &extprocv3.ImmediateResponse{
				Status:  &typev3.HttpStatus{Code: statusCode},
				Headers: mutation,
				Body:    body,
				Details: http.StatusText(int(statusCode)),
			},
		},
	}
}

func headerValue(headers []*corev3.HeaderValue, name string) string {
	for _, header := range headers {
		if strings.EqualFold(header.GetKey(), name) {
			if len(header.GetRawValue()) > 0 {
				return string(header.GetRawValue())
			}
			return header.GetValue()
		}
	}
	return ""
}

func stringAttribute(attributes *structpb.Struct, key string) string {
	if attributes == nil {
		return ""
	}
	value, ok := attributes.GetFields()[key]
	if !ok {
		return ""
	}
	return value.GetStringValue()
}

func main() {
	listenAddress := flag.String("listen-addr", ":9001", "TCP address for the ext_proc gRPC server")
	flag.Parse()

	listener, err := net.Listen("tcp", *listenAddress)
	if err != nil {
		log.Fatalf("listening on %s: %v", *listenAddress, err)
	}
	grpcServer := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcServer, &redirectServer{slowDelay: slowResponseDelay})

	log.Printf("Starting k8s.io ext_proc redirector on %s", *listenAddress)
	if err := grpcServer.Serve(listener); err != nil {
		log.Fatalf("serving ext_proc gRPC server: %v", err)
	}
}
