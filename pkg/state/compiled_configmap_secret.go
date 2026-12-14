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
	"maps"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
)

// CompiledConfigMap is an immutable, minimal record of a Kubernetes ConfigMap
// that retains only the fields State consumers read.
//
// Invariants:
//   - Callers never mutate fields of a CompiledConfigMap after construction.
//   - CompileConfigMap clones every retained string and byte slice so the
//     compiled record does not pin backing buffers from the source ConfigMap.
//   - CompileConfigMap drops labels, annotations, and values of unused keys.
//     UnknownDataKey and UnknownBinaryDataKey record only a single deterministic
//     key name when present so parametersRef validation still rejects unknown keys.
type CompiledConfigMap struct {
	// Key identifies the source ConfigMap by namespace and name.
	Key types.NamespacedName

	// ResourceVersion is the Kubernetes metadata.resourceVersion of the source ConfigMap.
	ResourceVersion string

	// CACert holds the raw bytes from ConfigMap.Data["ca.crt"], or
	// ConfigMap.BinaryData["ca.crt"] if "ca.crt" is absent from Data.
	CACert []byte

	// Parameters maps each supported parameter key name from ConfigMap.Data
	// (the ParameterKey* constants whose values State parses) to its non-empty string value.
	Parameters map[string]string

	// UnknownDataKey is the lexicographically smallest key name from ConfigMap.Data
	// that is not a supported ParameterKey*, or empty if all Data keys are supported.
	UnknownDataKey string

	// UnknownBinaryDataKey is the lexicographically smallest key name from
	// ConfigMap.BinaryData, or empty if BinaryData is empty.
	UnknownBinaryDataKey string
}

// CompiledSecret is an immutable, minimal record of a Kubernetes Secret
// that retains only the fields State consumers read.
//
// Invariants:
//   - Callers never mutate fields of a CompiledSecret after construction.
//   - CompileSecret clones every retained string and byte slice so the
//     compiled record does not pin backing buffers from the source Secret.
//   - CompileSecret drops labels, annotations, and every Data entry except
//     tls.crt and tls.key.
type CompiledSecret struct {
	// Key identifies the source Secret by namespace and name.
	Key types.NamespacedName

	// ResourceVersion is the Kubernetes metadata.resourceVersion of the source Secret.
	ResourceVersion string

	// TLSCert holds the cloned bytes of Secret.Data["tls.crt"], or nil if absent or empty.
	TLSCert []byte

	// TLSKey holds the cloned bytes of Secret.Data["tls.key"], or nil if absent or empty.
	TLSKey []byte
}

// CompileConfigMap builds an immutable CompiledConfigMap from a Kubernetes ConfigMap.
func CompileConfigMap(configMap *corev1.ConfigMap) *CompiledConfigMap {
	if configMap == nil {
		return nil
	}

	var caCert []byte
	if dataValue, ok := configMap.Data[ConfigMapCACertKey]; ok {
		if len(dataValue) > 0 {
			caCert = []byte(dataValue)
		}
	} else if binaryValue, ok := configMap.BinaryData[ConfigMapCACertKey]; ok {
		if len(binaryValue) > 0 {
			caCert = bytes.Clone(binaryValue)
		}
	}

	var parameters map[string]string
	var unknownDataKey string
	for key, value := range configMap.Data {
		if isKnownParameterKey(key) {
			if isParsedParameterKey(key) && value != "" {
				if parameters == nil {
					parameters = make(map[string]string)
				}
				parameters[strings.Clone(key)] = strings.Clone(value)
			}
			continue
		}
		if unknownDataKey == "" || key < unknownDataKey {
			unknownDataKey = key
		}
	}

	var unknownBinaryDataKey string
	for key := range configMap.BinaryData {
		if unknownBinaryDataKey == "" || key < unknownBinaryDataKey {
			unknownBinaryDataKey = key
		}
	}

	return &CompiledConfigMap{
		Key: types.NamespacedName{
			Namespace: strings.Clone(configMap.Namespace),
			Name:      strings.Clone(configMap.Name),
		},
		ResourceVersion:      strings.Clone(configMap.ResourceVersion),
		CACert:               caCert,
		Parameters:           parameters,
		UnknownDataKey:       strings.Clone(unknownDataKey),
		UnknownBinaryDataKey: strings.Clone(unknownBinaryDataKey),
	}
}

// equalContent reports whether two CompiledConfigMaps produce identical State
// compilation and validation behaviour, ignoring ResourceVersion and which
// specific unused key name is present when both records contain one.
func (c *CompiledConfigMap) equalContent(other *CompiledConfigMap) bool {
	if c == nil || other == nil {
		return c == other
	}
	if !bytes.Equal(c.CACert, other.CACert) {
		return false
	}
	if (c.UnknownDataKey != "") != (other.UnknownDataKey != "") {
		return false
	}
	if (c.UnknownBinaryDataKey != "") != (other.UnknownBinaryDataKey != "") {
		return false
	}
	return maps.Equal(c.Parameters, other.Parameters)
}

// CompileSecret builds an immutable CompiledSecret from a Kubernetes Secret.
func CompileSecret(secret *corev1.Secret) *CompiledSecret {
	if secret == nil {
		return nil
	}

	var tlsCert []byte
	if certBytes := secret.Data[corev1.TLSCertKey]; len(certBytes) > 0 {
		tlsCert = bytes.Clone(certBytes)
	}
	var tlsKey []byte
	if keyBytes := secret.Data[corev1.TLSPrivateKeyKey]; len(keyBytes) > 0 {
		tlsKey = bytes.Clone(keyBytes)
	}

	return &CompiledSecret{
		Key: types.NamespacedName{
			Namespace: strings.Clone(secret.Namespace),
			Name:      strings.Clone(secret.Name),
		},
		ResourceVersion: strings.Clone(secret.ResourceVersion),
		TLSCert:         tlsCert,
		TLSKey:          tlsKey,
	}
}

// equalContent reports whether two CompiledSecrets contain identical TLS
// certificate and key bytes, ignoring ResourceVersion.
func (c *CompiledSecret) equalContent(other *CompiledSecret) bool {
	if c == nil || other == nil {
		return c == other
	}
	return bytes.Equal(c.TLSCert, other.TLSCert) && bytes.Equal(c.TLSKey, other.TLSKey)
}
