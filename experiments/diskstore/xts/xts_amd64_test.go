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

//go:build amd64 && !purego

package xts

import (
	"reflect"
	"testing"

	"golang.org/x/sys/cpu"
)

func TestAMD64DispatchSelection(t *testing.T) {
	gotEncrypt := reflect.ValueOf(encryptBlocks).Pointer()
	gotDecrypt := reflect.ValueOf(decryptBlocks).Pointer()

	if cpu.X86.HasAES {
		if gotEncrypt != reflect.ValueOf(encryptBlocksAESNI).Pointer() {
			t.Fatalf("encryptBlocks did not select encryptBlocksAESNI when cpu.X86.HasAES is true")
		}
		if gotDecrypt != reflect.ValueOf(decryptBlocksAESNI).Pointer() {
			t.Fatalf("decryptBlocks did not select decryptBlocksAESNI when cpu.X86.HasAES is true")
		}
	} else {
		if gotEncrypt != reflect.ValueOf(encryptBlocksGeneric).Pointer() {
			t.Fatalf("encryptBlocks did not fall back to encryptBlocksGeneric when cpu.X86.HasAES is false")
		}
		if gotDecrypt != reflect.ValueOf(decryptBlocksGeneric).Pointer() {
			t.Fatalf("decryptBlocks did not fall back to decryptBlocksGeneric when cpu.X86.HasAES is false")
		}
	}
}

func TestAMD64ZeroAllocs(t *testing.T) {
	if !cpu.X86.HasAES {
		t.Skip("AES-NI instructions not available")
	}
	cipher, err := NewCipher(fillDeterministic(64, 42))
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	src := fillDeterministic(4096, 43)
	dst := make([]byte, 4096)

	encryptAllocs := testing.AllocsPerRun(100, func() {
		cipher.Encrypt(dst, src, 7)
	})
	if encryptAllocs != 0 {
		t.Fatalf("Encrypt allocated %.1f times per run, want 0", encryptAllocs)
	}

	decryptAllocs := testing.AllocsPerRun(100, func() {
		cipher.Decrypt(dst, src, 7)
	})
	if decryptAllocs != 0 {
		t.Fatalf("Decrypt allocated %.1f times per run, want 0", decryptAllocs)
	}
}
