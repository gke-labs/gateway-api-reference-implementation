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

//go:build (!amd64 && !arm64) || purego

package xts

import (
	"reflect"
	"testing"
)

func TestNoAsmDispatchSelection(t *testing.T) {
	if reflect.ValueOf(encryptBlocks).Pointer() != reflect.ValueOf(encryptBlocksGeneric).Pointer() {
		t.Fatalf("encryptBlocks did not select encryptBlocksGeneric")
	}
	if reflect.ValueOf(decryptBlocks).Pointer() != reflect.ValueOf(decryptBlocksGeneric).Pointer() {
		t.Fatalf("decryptBlocks did not select decryptBlocksGeneric")
	}
}
