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

package kube_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang/extproc"
	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang/extproc/kube"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

const waitTimeout = 5 * time.Second

func newFilterScript(namespace, name string, generation int64, script string) *unstructured.Unstructured {
	object := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": kube.Group + "/" + kube.Version,
			"kind":       kube.Kind,
			"metadata": map[string]any{
				"name":       name,
				"namespace":  namespace,
				"generation": generation,
			},
			"spec": map[string]any{
				"script": script,
			},
		},
	}
	return object
}

func startTestWatcher(t *testing.T, objects ...runtime.Object) (*dynamicfake.FakeDynamicClient, *extproc.ProgramStore) {
	t.Helper()
	scheme := runtime.NewScheme()
	listKinds := map[schema.GroupVersionResource]string{
		kube.GroupVersionResource: kube.ListKind,
	}
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, listKinds, objects...)

	watchStarted := make(chan struct{})
	var watchOnce sync.Once
	client.PrependWatchReactor(kube.Resource, func(action k8stesting.Action) (bool, watch.Interface, error) {
		var options metav1.ListOptions
		if watchAction, ok := action.(k8stesting.WatchActionImpl); ok {
			options = watchAction.ListOptions
		}
		watcher, err := client.Tracker().Watch(action.GetResource(), action.GetNamespace(), options)
		if err != nil {
			return false, nil, err
		}
		watchOnce.Do(func() { close(watchStarted) })
		return true, watcher, nil
	})

	store := extproc.NewProgramStore()
	watcher := kube.NewWatcher(client, store, filterlang.CompileOptions{})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- watcher.Run(ctx)
	}()

	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("watcher.Run returned error: %v", err)
		}
	})

	select {
	case <-watchStarted:
	case <-time.After(waitTimeout):
		t.Fatal("timed out waiting for FilterScript watch to start")
	}

	return client, store
}

func waitUntil(t *testing.T, description string, predicate func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitTimeout)
	for time.Now().Before(deadline) {
		if predicate() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", description)
}

func readAcceptedCondition(t *testing.T, client *dynamicfake.FakeDynamicClient, namespace, name string) (observedGeneration int64, condition map[string]any, ok bool) {
	t.Helper()
	object, err := client.Resource(kube.GroupVersionResource).Namespace(namespace).Get(t.Context(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("getting FilterScript %s/%s: %v", namespace, name, err)
	}
	observedGeneration, hasGeneration, err := unstructured.NestedInt64(object.Object, "status", "observedGeneration")
	if err != nil || !hasGeneration {
		return 0, nil, false
	}
	conditions, found, err := unstructured.NestedSlice(object.Object, "status", "conditions")
	if err != nil || !found {
		return observedGeneration, nil, false
	}
	for _, item := range conditions {
		candidate, isMap := item.(map[string]any)
		if isMap && candidate["type"] == kube.ConditionAccepted {
			return observedGeneration, candidate, true
		}
	}
	return observedGeneration, nil, false
}

func TestReconcileValidScript(t *testing.T) {
	client, store := startTestWatcher(t)

	script := `def handle(request):
    return redirect(301, "https://kubernetes.io" + request.path)
`
	if _, err := client.Resource(kube.GroupVersionResource).Namespace("default").Create(
		t.Context(),
		newFilterScript("default", "docs-redirect", 1, script),
		metav1.CreateOptions{},
	); err != nil {
		t.Fatalf("creating FilterScript: %v", err)
	}

	var observedGeneration int64
	var condition map[string]any
	waitUntil(t, "Accepted=True status", func() bool {
		var ok bool
		observedGeneration, condition, ok = readAcceptedCondition(t, client, "default", "docs-redirect")
		return ok && condition["status"] == string(metav1.ConditionTrue)
	})

	if observedGeneration != 1 {
		t.Errorf("status.observedGeneration = %d, want 1", observedGeneration)
	}
	if condition["reason"] != kube.ReasonCompiled {
		t.Errorf("Accepted reason = %v, want %q", condition["reason"], kube.ReasonCompiled)
	}
	if condition["message"] != "" {
		t.Errorf("Accepted message = %q, want empty string", condition["message"])
	}
	if condition["observedGeneration"] != int64(1) {
		t.Errorf("Accepted observedGeneration = %v, want 1", condition["observedGeneration"])
	}
	if transitionTime, _ := condition["lastTransitionTime"].(string); transitionTime == "" {
		t.Errorf("Accepted lastTransitionTime is empty")
	}

	program, ok := store.Get("default", "docs-redirect")
	if !ok || program == nil {
		t.Fatalf("expected compiled program in ProgramStore for default/docs-redirect")
	}
	action, err := program.Eval(filterlang.Request{Method: "GET", Path: "/docs"}, filterlang.EvalLimits{})
	if err != nil {
		t.Fatalf("evaluating compiled program: %v", err)
	}
	if action.Kind != filterlang.ActionRedirect || action.Status != 301 || action.Location != "https://kubernetes.io/docs" {
		t.Errorf("Eval action = %+v, want 301 redirect to https://kubernetes.io/docs", action)
	}

	// Verify the status update triggered by reconciliation does not cause a loop.
	statusUpdateCount := 0
	for _, action := range client.Actions() {
		if action.GetVerb() == "update" && action.GetSubresource() == "status" {
			statusUpdateCount++
		}
	}
	if statusUpdateCount != 1 {
		t.Errorf("status update count = %d, want 1", statusUpdateCount)
	}

	firstTransitionTime, _ := condition["lastTransitionTime"].(string)

	// Updating to a new valid script updates ProgramStore and observedGeneration
	// while preserving lastTransitionTime.
	updatedScript := `def handle(request):
    return redirect(302, "https://k8s.io" + request.path)
`
	current, err := client.Resource(kube.GroupVersionResource).Namespace("default").Get(t.Context(), "docs-redirect", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("getting FilterScript for valid update: %v", err)
	}
	current.SetGeneration(2)
	if err := unstructured.SetNestedField(current.Object, updatedScript, "spec", "script"); err != nil {
		t.Fatalf("updating spec.script: %v", err)
	}
	if _, err := client.Resource(kube.GroupVersionResource).Namespace("default").Update(t.Context(), current, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("updating FilterScript: %v", err)
	}

	waitUntil(t, "updated observedGeneration=2", func() bool {
		var ok bool
		observedGeneration, condition, ok = readAcceptedCondition(t, client, "default", "docs-redirect")
		return ok && observedGeneration == 2 && condition["status"] == string(metav1.ConditionTrue)
	})
	if condition["lastTransitionTime"] != firstTransitionTime {
		t.Errorf("lastTransitionTime changed on True->True update: got %v, want %q", condition["lastTransitionTime"], firstTransitionTime)
	}
	program, ok = store.Get("default", "docs-redirect")
	if !ok || program == nil {
		t.Fatalf("expected updated program in ProgramStore")
	}
	action, err = program.Eval(filterlang.Request{Method: "GET", Path: "/docs"}, filterlang.EvalLimits{})
	if err != nil {
		t.Fatalf("evaluating updated program: %v", err)
	}
	if action.Kind != filterlang.ActionRedirect || action.Status != 302 || action.Location != "https://k8s.io/docs" {
		t.Errorf("updated Eval action = %+v, want 302 redirect to https://k8s.io/docs", action)
	}

	// Verify scripts with the same name in different namespaces stay isolated.
	otherScript := `def handle(request):
    return next()
`
	if _, err := client.Resource(kube.GroupVersionResource).Namespace("other").Create(
		t.Context(),
		newFilterScript("other", "docs-redirect", 1, otherScript),
		metav1.CreateOptions{},
	); err != nil {
		t.Fatalf("creating FilterScript in other namespace: %v", err)
	}
	waitUntil(t, "other/docs-redirect Accepted=True", func() bool {
		_, otherCondition, ok := readAcceptedCondition(t, client, "other", "docs-redirect")
		return ok && otherCondition["status"] == string(metav1.ConditionTrue)
	})
	otherProgram, ok := store.Get("other", "docs-redirect")
	if !ok || otherProgram == nil {
		t.Fatalf("expected compiled program in ProgramStore for other/docs-redirect")
	}
	otherAction, err := otherProgram.Eval(filterlang.Request{Method: "GET", Path: "/docs"}, filterlang.EvalLimits{})
	if err != nil {
		t.Fatalf("evaluating other namespace program: %v", err)
	}
	if otherAction.Kind != filterlang.ActionNext {
		t.Errorf("other namespace Eval action = %+v, want ActionNext", otherAction)
	}
}

func TestReconcileInvalidScript(t *testing.T) {
	validScript := `def handle(request):
    return next()
`
	client, store := startTestWatcher(t)

	if _, err := client.Resource(kube.GroupVersionResource).Namespace("default").Create(
		t.Context(),
		newFilterScript("default", "mutating-script", 1, validScript),
		metav1.CreateOptions{},
	); err != nil {
		t.Fatalf("creating initial FilterScript: %v", err)
	}

	waitUntil(t, "initial Accepted=True status", func() bool {
		_, condition, ok := readAcceptedCondition(t, client, "default", "mutating-script")
		return ok && condition["status"] == string(metav1.ConditionTrue)
	})
	if _, ok := store.Get("default", "mutating-script"); !ok {
		t.Fatalf("expected initial compiled program in ProgramStore")
	}

	invalidScript := `def handle(request):
    request.path = "/mutated"
    return next()
`
	updated, err := client.Resource(kube.GroupVersionResource).Namespace("default").Get(t.Context(), "mutating-script", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("getting FilterScript for update: %v", err)
	}
	updated.SetGeneration(2)
	if err := unstructured.SetNestedField(updated.Object, invalidScript, "spec", "script"); err != nil {
		t.Fatalf("setting spec.script: %v", err)
	}
	if _, err := client.Resource(kube.GroupVersionResource).Namespace("default").Update(t.Context(), updated, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("updating FilterScript to invalid script: %v", err)
	}

	var observedGeneration int64
	var condition map[string]any
	waitUntil(t, "Accepted=False status", func() bool {
		var ok bool
		observedGeneration, condition, ok = readAcceptedCondition(t, client, "default", "mutating-script")
		return ok && condition["status"] == string(metav1.ConditionFalse)
	})

	if _, ok := store.Get("default", "mutating-script"); ok {
		t.Errorf("expected stale program to be removed from ProgramStore on compile error")
	}
	if observedGeneration != 2 {
		t.Errorf("status.observedGeneration = %d, want 2", observedGeneration)
	}
	if condition["reason"] != kube.ReasonCompileError {
		t.Errorf("Accepted reason = %v, want %q", condition["reason"], kube.ReasonCompileError)
	}
	message, _ := condition["message"].(string)
	if !strings.Contains(message, "default/mutating-script:2:") || !strings.Contains(message, "^") {
		t.Errorf("Accepted message = %q, want formatted caret diagnostic for default/mutating-script:2", message)
	}
}

func TestReconcileDeleteScript(t *testing.T) {
	validScript := `def handle(request):
    return next()
`
	client, store := startTestWatcher(t)

	if _, err := client.Resource(kube.GroupVersionResource).Namespace("team-a").Create(
		t.Context(),
		newFilterScript("team-a", "ephemeral", 1, validScript),
		metav1.CreateOptions{},
	); err != nil {
		t.Fatalf("creating FilterScript: %v", err)
	}

	waitUntil(t, "program registered in ProgramStore", func() bool {
		_, ok := store.Get("team-a", "ephemeral")
		return ok
	})

	if err := client.Resource(kube.GroupVersionResource).Namespace("team-a").Delete(t.Context(), "ephemeral", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("deleting FilterScript: %v", err)
	}

	waitUntil(t, "program removed from ProgramStore", func() bool {
		_, ok := store.Get("team-a", "ephemeral")
		return !ok
	})
}
