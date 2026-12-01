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

package kube

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang"
	"github.com/gke-labs/gateway-api-reference-implementation/experiments/filterlang/extproc"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
)

// FilterScript CRD coordinates and status condition constants.
const (
	Group    = "filterlang.gke-labs.io"
	Version  = "v1alpha1"
	Resource = "filterscripts"
	Singular = "filterscript"
	Kind     = "FilterScript"
	ListKind = "FilterScriptList"
	CRDName  = Resource + "." + Group

	ConditionAccepted  = "Accepted"
	ReasonCompiled     = "Compiled"
	ReasonCompileError = "CompileError"
)

var (
	// GroupVersionResource identifies the namespaced FilterScript custom resource.
	GroupVersionResource = schema.GroupVersionResource{Group: Group, Version: Version, Resource: Resource}
	// GroupVersionKind identifies the FilterScript custom resource kind.
	GroupVersionKind = schema.GroupVersionKind{Group: Group, Version: Version, Kind: Kind}
)

// Watcher watches namespaced FilterScript custom resources across all namespaces,
// compiles spec.script into an extproc.ProgramStore, and reports compilation
// results on FilterScript.status.
//
// Invariants:
//   - Watcher updates ProgramStore before writing FilterScript.status so any
//     observer of Accepted=True sees the compiled program and any observer of
//     Accepted=False sees no stale program.
//   - Watcher skips status writes when observedGeneration and the Accepted
//     condition already match, preventing status update loops.
type Watcher struct {
	client         dynamic.Interface
	store          *extproc.ProgramStore
	compileOptions filterlang.CompileOptions
}

// NewWatcher returns a Watcher that synchronizes FilterScript objects from
// client into store under compileOptions.
func NewWatcher(client dynamic.Interface, store *extproc.ProgramStore, compileOptions filterlang.CompileOptions) *Watcher {
	return &Watcher{client: client, store: store, compileOptions: compileOptions}
}

// Run watches FilterScript objects across all namespaces until ctx is canceled,
// then shuts down the informer before returning.
func (w *Watcher) Run(ctx context.Context) error {
	factory := dynamicinformer.NewDynamicSharedInformerFactory(w.client, 0)
	informer := factory.ForResource(GroupVersionResource).Informer()
	_, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(object any) { w.handleUpsert(ctx, object) },
		UpdateFunc: func(_, newObject any) { w.handleUpsert(ctx, newObject) },
		DeleteFunc: func(object any) { w.handleDelete(object) },
	})
	if err != nil {
		return fmt.Errorf("registering FilterScript event handler: %w", err)
	}
	factory.Start(ctx.Done())
	<-ctx.Done()
	factory.Shutdown()
	return nil
}

// Reconcile compiles spec.script from object, updates ProgramStore, and reports
// the resulting Accepted condition and observedGeneration on object's status.
func (w *Watcher) Reconcile(ctx context.Context, object *unstructured.Unstructured) error {
	namespace, name := object.GetNamespace(), object.GetName()
	program, message := w.compileObject(namespace, name, object)
	if message != "" {
		w.store.Delete(namespace, name)
		return w.updateStatus(ctx, object, false, ReasonCompileError, message)
	}
	w.store.Set(namespace, name, program)
	return w.updateStatus(ctx, object, true, ReasonCompiled, "")
}

func (w *Watcher) compileObject(namespace, name string, object *unstructured.Unstructured) (*filterlang.Program, string) {
	script, found, err := unstructured.NestedString(object.Object, "spec", "script")
	if err != nil {
		return nil, fmt.Sprintf("reading spec.script: %v", err)
	}
	if !found {
		return nil, "spec.script is required"
	}
	program, compileErr := filterlang.Compile(namespace+"/"+name, script, w.compileOptions)
	if compileErr != nil {
		return nil, compileErr.Error()
	}
	return program, ""
}

func (w *Watcher) handleUpsert(ctx context.Context, object any) {
	unstructuredObject, ok := object.(*unstructured.Unstructured)
	if !ok {
		return
	}
	if err := w.Reconcile(ctx, unstructuredObject); err != nil {
		slog.Error("reconciling FilterScript", "namespace", unstructuredObject.GetNamespace(), "name", unstructuredObject.GetName(), "error", err)
	}
}

func (w *Watcher) handleDelete(object any) {
	if tombstone, ok := object.(cache.DeletedFinalStateUnknown); ok {
		object = tombstone.Obj
	}
	if unstructuredObject, ok := object.(*unstructured.Unstructured); ok {
		w.store.Delete(unstructuredObject.GetNamespace(), unstructuredObject.GetName())
	}
}

func (w *Watcher) updateStatus(ctx context.Context, object *unstructured.Unstructured, accepted bool, reason, message string) error {
	generation := object.GetGeneration()
	statusValue := string(metav1.ConditionFalse)
	if accepted {
		statusValue = string(metav1.ConditionTrue)
	}

	existingGeneration, hasGeneration, err := unstructured.NestedInt64(object.Object, "status", "observedGeneration")
	if err != nil {
		hasGeneration = false
	}
	existingConditions, _, err := unstructured.NestedSlice(object.Object, "status", "conditions")
	if err != nil {
		existingConditions = nil
	}

	transitionTime := ""
	acceptedIndex := -1
	for i, item := range existingConditions {
		condition, ok := item.(map[string]any)
		if !ok || condition["type"] != ConditionAccepted {
			continue
		}
		acceptedIndex = i
		if condition["status"] == statusValue {
			transitionTime, _ = condition["lastTransitionTime"].(string)
			conditionGeneration, hasConditionGeneration, generationErr := unstructured.NestedInt64(condition, "observedGeneration")
			if generationErr == nil && hasGeneration && existingGeneration == generation &&
				hasConditionGeneration && conditionGeneration == generation &&
				condition["reason"] == reason && condition["message"] == message && transitionTime != "" {
				return nil
			}
		}
		break
	}
	if transitionTime == "" {
		transitionTime = time.Now().UTC().Format(time.RFC3339)
	}

	updated := object.DeepCopy()
	updatedConditions, _, err := unstructured.NestedSlice(updated.Object, "status", "conditions")
	if err != nil {
		updatedConditions = nil
		acceptedIndex = -1
	}
	condition := map[string]any{
		"type":               ConditionAccepted,
		"status":             statusValue,
		"reason":             reason,
		"message":            message,
		"observedGeneration": generation,
		"lastTransitionTime": transitionTime,
	}
	if acceptedIndex >= 0 && acceptedIndex < len(updatedConditions) {
		updatedConditions[acceptedIndex] = condition
	} else {
		updatedConditions = append(updatedConditions, condition)
	}
	if err := unstructured.SetNestedField(updated.Object, generation, "status", "observedGeneration"); err != nil {
		return fmt.Errorf("setting status.observedGeneration: %w", err)
	}
	if err := unstructured.SetNestedSlice(updated.Object, updatedConditions, "status", "conditions"); err != nil {
		return fmt.Errorf("setting status.conditions: %w", err)
	}
	if _, err := w.client.Resource(GroupVersionResource).Namespace(object.GetNamespace()).UpdateStatus(ctx, updated, metav1.UpdateOptions{}); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("updating FilterScript %s/%s status: %w", object.GetNamespace(), object.GetName(), err)
	}
	return nil
}
