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

// Command filterlang-extproc watches FilterScript custom resources and serves
// Envoy's ext_proc v3 gRPC endpoint backed by compiled filterlang programs.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang/extproc"
	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang/extproc/kube"
	"google.golang.org/grpc"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/tools/clientcmd"
)

func main() {
	listenAddress := flag.String("listen-addr", ":9001", "TCP address for the ext_proc gRPC server.")
	kubeconfigPath := flag.String("kubeconfig", "", "Path to a kubeconfig file. Uses in-cluster config when empty.")
	flag.Parse()

	restConfig, err := clientcmd.BuildConfigFromFlags("", *kubeconfigPath)
	if err != nil {
		slog.Error("building Kubernetes client config", "error", err)
		os.Exit(1)
	}
	dynamicClient, err := dynamic.NewForConfig(restConfig)
	if err != nil {
		slog.Error("creating Kubernetes dynamic client", "error", err)
		os.Exit(1)
	}

	listener, err := net.Listen("tcp", *listenAddress)
	if err != nil {
		slog.Error("listening on TCP address", "address", *listenAddress, "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store := extproc.NewProgramStore()
	watcher := kube.NewWatcher(dynamicClient, store, filterlang.CompileOptions{})
	watcherDone := make(chan error, 1)
	go func() {
		err := watcher.Run(ctx)
		if err != nil {
			stop()
		}
		watcherDone <- err
	}()

	grpcServer := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(grpcServer, extproc.NewServer(store, filterlang.EvalLimits{}))
	go func() {
		<-ctx.Done()
		grpcServer.GracefulStop()
	}()

	slog.Info("starting filterlang-extproc server", "address", *listenAddress)
	serveErr := grpcServer.Serve(listener)
	stop()
	watcherErr := <-watcherDone

	if serveErr != nil && !errors.Is(serveErr, grpc.ErrServerStopped) {
		slog.Error("serving ext_proc gRPC server", "error", serveErr)
		os.Exit(1)
	}
	if watcherErr != nil {
		slog.Error("running FilterScript watcher", "error", watcherErr)
		os.Exit(1)
	}
}
