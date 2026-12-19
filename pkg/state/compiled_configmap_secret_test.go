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
	"bytes"
	"fmt"
	"runtime"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func compileConfigMaps(configMaps map[types.NamespacedName]*corev1.ConfigMap) map[types.NamespacedName]*CompiledConfigMap {
	if configMaps == nil {
		return nil
	}
	compiled := make(map[types.NamespacedName]*CompiledConfigMap, len(configMaps))
	for key, configMap := range configMaps {
		compiled[key] = CompileConfigMap(configMap)
	}
	return compiled
}

func compileSecrets(secrets map[types.NamespacedName]*corev1.Secret) map[types.NamespacedName]*CompiledSecret {
	if secrets == nil {
		return nil
	}
	compiled := make(map[types.NamespacedName]*CompiledSecret, len(secrets))
	for key, secret := range secrets {
		compiled[key] = CompileSecret(secret)
	}
	return compiled
}

func populateUnrelatedConfigMapsAndSecrets(stateStore *State, objectsPerKind, payloadSize int) {
	for index := range objectsPerKind {
		// Allocate distinct payloads so compiler/runtime cannot share backing memory.
		configMapPayload := fmt.Sprintf("cm-%06d-", index) + strings.Repeat("a", payloadSize)
		stateStore.UpsertConfigMap(&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default", Name: fmt.Sprintf("unrelated-cm-%d", index), ResourceVersion: "1",
				Labels:      map[string]string{"team": "platform"},
				Annotations: map[string]string{"kubectl.kubernetes.io/last-applied-configuration": configMapPayload},
			},
			Data: map[string]string{"app.yaml": configMapPayload},
		})
		secretPayload := append([]byte(fmt.Sprintf("sec-%06d-", index)), bytes.Repeat([]byte("b"), payloadSize)...)
		stateStore.UpsertSecret(&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default", Name: fmt.Sprintf("unrelated-secret-%d", index), ResourceVersion: "1",
				Labels: map[string]string{"team": "platform"},
			},
			Data: map[string][]byte{"token": secretPayload},
		})
	}
}

func TestCompileConfigMapAndSecret(t *testing.T) {
	if CompileConfigMap(nil) != nil || CompileSecret(nil) != nil {
		t.Fatalf("expected nil compiled records for nil inputs")
	}

	compiledConfigMap := CompileConfigMap(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default", Name: "mixed", ResourceVersion: "12",
			Labels:      map[string]string{"app": "unrelated"},
			Annotations: map[string]string{"note": strings.Repeat("a", 1024)},
		},
		Data: map[string]string{
			ConfigMapCACertKey:         "ca-data",
			ParameterKeyServiceType:    string(corev1.ServiceTypeClusterIP),
			ParameterKeyBackendService: "ignored-in-state",
			"zeta-unused":              strings.Repeat("z", 4096),
			"alpha-unused":             strings.Repeat("x", 4096),
		},
		BinaryData: map[string][]byte{"bin-b": []byte("bbb"), "bin-a": []byte("aaa")},
	})
	if compiledConfigMap.Key != (types.NamespacedName{Namespace: "default", Name: "mixed"}) ||
		compiledConfigMap.ResourceVersion != "12" || string(compiledConfigMap.CACert) != "ca-data" ||
		len(compiledConfigMap.Parameters) != 1 ||
		compiledConfigMap.Parameters[ParameterKeyServiceType] != string(corev1.ServiceTypeClusterIP) ||
		compiledConfigMap.UnknownDataKey != "alpha-unused" || compiledConfigMap.UnknownBinaryDataKey != "bin-a" {
		t.Fatalf("unexpected CompiledConfigMap: %+v", compiledConfigMap)
	}

	// BinaryData fallback for ca.crt must clone bytes against source mutation.
	binaryCA := []byte("binary-ca")
	binaryCompiled := CompileConfigMap(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "bin-ca", ResourceVersion: "1"},
		BinaryData: map[string][]byte{ConfigMapCACertKey: binaryCA},
	})
	binaryCA[0] = 'X'
	if string(binaryCompiled.CACert) != "binary-ca" {
		t.Fatalf("expected cloned binary CACert, got %q", string(binaryCompiled.CACert))
	}

	certBytes, keyBytes := []byte("cert-bytes"), []byte("key-bytes")
	compiledSecret := CompileSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "default", Name: "tls-secret", ResourceVersion: "7",
			Labels:      map[string]string{"env": "prod"},
			Annotations: map[string]string{"big": strings.Repeat("a", 1024)},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey: certBytes, corev1.TLSPrivateKeyKey: keyBytes,
			"unrelated": bytes.Repeat([]byte("u"), 4096),
		},
	})
	certBytes[0], keyBytes[0] = 'X', 'Y'
	if compiledSecret.Key != (types.NamespacedName{Namespace: "default", Name: "tls-secret"}) ||
		compiledSecret.ResourceVersion != "7" ||
		string(compiledSecret.TLSCert) != "cert-bytes" || string(compiledSecret.TLSKey) != "key-bytes" {
		t.Fatalf("unexpected CompiledSecret: %+v", compiledSecret)
	}
}

func TestStateUpsertChangeDetection(t *testing.T) {
	t.Run("ConfigMap", func(t *testing.T) {
		stateStore := NewState()
		key := types.NamespacedName{Namespace: "default", Name: "app-config"}
		steps := []struct {
			name, resourceVersion, wantUnknownKey string
			labels, annotations, data             map[string]string
			wantDirty                             bool
		}{
			{"initial", "1", ConfigMapCACertKey, map[string]string{"v": "1"}, nil, map[string]string{ConfigMapCACertKey: "ca-v1", "unused": "v1"}, true},
			{"unused data and metadata update", "2", "another-unused", map[string]string{"v": "2"}, map[string]string{"a": "b"}, map[string]string{ConfigMapCACertKey: "ca-v1", "unused": "v2", "another-unused": "v3"}, false},
			{"replace unknown key with same RV", "2", "aaa-replacement", nil, nil, map[string]string{ConfigMapCACertKey: "ca-v1", "aaa-replacement": "v4"}, false},
			{"update ca.crt", "3", ConfigMapCACertKey, nil, nil, map[string]string{ConfigMapCACertKey: "ca-v2", "unused": "v2"}, true},
		}
		for _, step := range steps {
			revisionBefore := stateStore.Revision()
			stateStore.UpsertConfigMap(&corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name, ResourceVersion: step.resourceVersion, Labels: step.labels, Annotations: step.annotations},
				Data:       step.data,
			})
			stored := stateStore.GetConfigMaps()[key]
			if stateStore.IsDirty() != step.wantDirty || (stateStore.Revision() > revisionBefore) != step.wantDirty ||
				stored.ResourceVersion != step.resourceVersion || stored.UnknownDataKey != step.wantUnknownKey {
				t.Fatalf("%s: dirty=%v rev=%d->%d rv=%q unknown=%q", step.name, stateStore.IsDirty(), revisionBefore, stateStore.Revision(), stored.ResourceVersion, stored.UnknownDataKey)
			}
			if step.wantDirty {
				stateStore.Recompute()
			}
		}
	})

	t.Run("Secret", func(t *testing.T) {
		stateStore := NewState()
		key := types.NamespacedName{Namespace: "default", Name: "app-secret"}
		steps := []struct {
			name, resourceVersion string
			labels, annotations   map[string]string
			data                  map[string][]byte
			wantDirty             bool
		}{
			{"initial", "1", map[string]string{"v": "1"}, nil, map[string][]byte{corev1.TLSCertKey: []byte("cert-v1"), corev1.TLSPrivateKeyKey: []byte("key-v1"), "unused": []byte("v1")}, true},
			{"unused data and metadata update", "2", map[string]string{"v": "2"}, map[string]string{"note": "u"}, map[string][]byte{corev1.TLSCertKey: []byte("cert-v1"), corev1.TLSPrivateKeyKey: []byte("key-v1"), "unused": []byte("v2")}, false},
			{"update tls.crt", "3", nil, nil, map[string][]byte{corev1.TLSCertKey: []byte("cert-v2"), corev1.TLSPrivateKeyKey: []byte("key-v1")}, true},
			{"update tls.key", "4", nil, nil, map[string][]byte{corev1.TLSCertKey: []byte("cert-v2"), corev1.TLSPrivateKeyKey: []byte("key-v2")}, true},
		}
		for _, step := range steps {
			revisionBefore := stateStore.Revision()
			stateStore.UpsertSecret(&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name, ResourceVersion: step.resourceVersion, Labels: step.labels, Annotations: step.annotations},
				Data:       step.data,
			})
			if stateStore.IsDirty() != step.wantDirty || (stateStore.Revision() > revisionBefore) != step.wantDirty ||
				stateStore.GetSecrets()[key].ResourceVersion != step.resourceVersion {
				t.Fatalf("%s: dirty=%v rev=%d->%d rv=%q", step.name, stateStore.IsDirty(), revisionBefore, stateStore.Revision(), stateStore.GetSecrets()[key].ResourceVersion)
			}
			if step.wantDirty {
				stateStore.Recompute()
			}
		}
	})
}

func TestStateUpsertConfigMapParametersRefTransitions(t *testing.T) {
	stateStore := NewState()
	parametersKey := types.NamespacedName{Namespace: "default", Name: "gw-params"}
	parametersNamespace := gatewayv1.Namespace("default")
	stateStore.SetControllerName("test-controller")
	stateStore.UpsertGatewayClass(&gatewayv1.GatewayClass{
		ObjectMeta: metav1.ObjectMeta{Name: "test-class"},
		Spec: gatewayv1.GatewayClassSpec{
			ControllerName: "test-controller",
			ParametersRef:  &gatewayv1.ParametersReference{Kind: "ConfigMap", Namespace: &parametersNamespace, Name: "gw-params"},
		},
	})

	invalidReason := string(gatewayv1.GatewayClassReasonInvalidParameters)
	clusterIP := string(corev1.ServiceTypeClusterIP)
	loadBalancer := string(corev1.ServiceTypeLoadBalancer)
	steps := []struct {
		name, resourceVersion, wantUnknownKey, wantReason string
		data                                              map[string]string
		binaryData                                        map[string][]byte
		wantDirty                                         bool
		wantStatus                                        metav1.ConditionStatus
	}{
		{"valid initial", "1", "", "", map[string]string{ParameterKeyServiceType: clusterIP}, nil, true, metav1.ConditionTrue},
		{"add unknown key", "2", "unexpected", invalidReason, map[string]string{ParameterKeyServiceType: clusterIP, "unexpected": "v1"}, nil, true, metav1.ConditionFalse},
		{"update and rename unknown key stays clean", "3", "renamed-unknown", "", map[string]string{ParameterKeyServiceType: clusterIP, "renamed-unknown": "v2"}, nil, false, ""},
		{"remove unknown key", "4", "", "", map[string]string{ParameterKeyServiceType: clusterIP}, nil, true, metav1.ConditionTrue},
		{"update known parameter", "5", "", "", map[string]string{ParameterKeyServiceType: loadBalancer}, nil, true, metav1.ConditionTrue},
		{"add binaryData", "6", "", invalidReason, map[string]string{ParameterKeyServiceType: loadBalancer}, map[string][]byte{"blob": []byte("bin")}, true, metav1.ConditionFalse},
	}
	for _, step := range steps {
		revisionBefore := stateStore.Revision()
		stateStore.UpsertConfigMap(&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: parametersKey.Namespace, Name: parametersKey.Name, ResourceVersion: step.resourceVersion},
			Data:       step.data, BinaryData: step.binaryData,
		})
		if stateStore.IsDirty() != step.wantDirty || (stateStore.Revision() > revisionBefore) != step.wantDirty ||
			stateStore.GetConfigMaps()[parametersKey].UnknownDataKey != step.wantUnknownKey {
			t.Fatalf("%s: dirty=%v rev=%d->%d unknown=%q", step.name, stateStore.IsDirty(), revisionBefore, stateStore.Revision(), stateStore.GetConfigMaps()[parametersKey].UnknownDataKey)
		}
		if step.wantDirty {
			stateStore.Recompute()
			gatewayClassStatus, ok := stateStore.GetDesiredGatewayClassStatus(types.NamespacedName{Name: "test-class"})
			condition := FindCondition(gatewayClassStatus.Conditions, string(gatewayv1.GatewayClassConditionStatusAccepted))
			if !ok || condition == nil || condition.Status != step.wantStatus || (step.wantReason != "" && condition.Reason != step.wantReason) {
				t.Fatalf("%s: got Accepted=%+v, want status=%s reason=%s", step.name, condition, step.wantStatus, step.wantReason)
			}
		}
	}

	stateStore.DeleteConfigMap(parametersKey)
	if !stateStore.IsDirty() {
		t.Fatalf("expected State to be marked dirty after DeleteConfigMap")
	}
}

func TestStateRetainedHeapIgnoresUnrelatedPayloads(t *testing.T) {
	const objectCount, payloadSize = 250, 64 * 1024 // ~32 MiB total input payloads
	runtime.GC()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	stateStore := NewState()
	populateUnrelatedConfigMapsAndSecrets(stateStore, objectCount, payloadSize)

	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(stateStore)

	var retained int64
	if after.HeapAlloc > before.HeapAlloc {
		retained = int64(after.HeapAlloc - before.HeapAlloc)
	}
	if totalInputPayload := int64(objectCount * 2 * payloadSize); retained > totalInputPayload/10 {
		t.Errorf("State retained %d bytes for %d bytes of unrelated ConfigMap/Secret payloads", retained, totalInputPayload)
	}
}
