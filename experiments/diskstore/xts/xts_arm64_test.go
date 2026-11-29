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

//go:build arm64 && !purego

package xts

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"testing"

	"golang.org/x/sys/cpu"
)

func TestArm64DispatchSelection(t *testing.T) {
	t.Logf("arm64 cpu.ARM64.HasAES=%v", cpu.ARM64.HasAES)

	gotEncrypt := reflect.ValueOf(encryptBlocks).Pointer()
	gotDecrypt := reflect.ValueOf(decryptBlocks).Pointer()

	if cpu.ARM64.HasAES {
		if gotEncrypt != reflect.ValueOf(encryptBlocksArm64).Pointer() {
			t.Fatalf("encryptBlocks did not select encryptBlocksArm64 when cpu.ARM64.HasAES is true")
		}
		if gotDecrypt != reflect.ValueOf(decryptBlocksArm64).Pointer() {
			t.Fatalf("decryptBlocks did not select decryptBlocksArm64 when cpu.ARM64.HasAES is true")
		}
	} else {
		if gotEncrypt != reflect.ValueOf(encryptBlocksGeneric).Pointer() {
			t.Fatalf("encryptBlocks did not fall back to encryptBlocksGeneric when cpu.ARM64.HasAES is false")
		}
		if gotDecrypt != reflect.ValueOf(decryptBlocksGeneric).Pointer() {
			t.Fatalf("decryptBlocks did not fall back to decryptBlocksGeneric when cpu.ARM64.HasAES is false")
		}
	}
}

// TestExpandEncryptKeysFIPS197 checks expandEncryptKeys against FIPS-197
// Appendix A.1 (AES-128) and Appendix A.3 (AES-256) round key vectors.
func TestExpandEncryptKeysFIPS197(t *testing.T) {
	mustDecode := func(input string) []byte {
		decoded, err := hex.DecodeString(input)
		if err != nil {
			t.Fatalf("hex.DecodeString: %v", err)
		}
		return decoded
	}

	tests := []struct {
		name         string
		key          string
		wantRounds   int
		wantFirstKey string
		wantLastKey  string
	}{
		{
			name:         "FIPS197_AppendixA1_AES128",
			key:          "2b7e151628aed2a6abf7158809cf4f3c",
			wantRounds:   10,
			wantFirstKey: "2b7e151628aed2a6abf7158809cf4f3c",
			wantLastKey:  "d014f9a8c9ee2589e13f0cc8b6630ca6",
		},
		{
			name:         "FIPS197_AppendixA3_AES256",
			key:          "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
			wantRounds:   14,
			wantFirstKey: "603deb1015ca71be2b73aef0857d7781",
			wantLastKey:  "fe4890d1e6188d0b046df344706c631e",
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			var expanded [maxKeyScheduleBytes]byte
			gotRounds := expandEncryptKeys(mustDecode(testCase.key), &expanded)
			if gotRounds != testCase.wantRounds {
				t.Fatalf("rounds = %d, want %d", gotRounds, testCase.wantRounds)
			}
			if got := expanded[:blockSize]; !bytes.Equal(got, mustDecode(testCase.wantFirstKey)) {
				t.Fatalf("round 0 key = %x, want %s", got, testCase.wantFirstKey)
			}
			lastOffset := testCase.wantRounds * blockSize
			if got := expanded[lastOffset : lastOffset+blockSize]; !bytes.Equal(got, mustDecode(testCase.wantLastKey)) {
				t.Fatalf("round %d key = %x, want %s", testCase.wantRounds, got, testCase.wantLastKey)
			}
		})
	}
}

func TestArm64ZeroAllocs(t *testing.T) {
	if !cpu.ARM64.HasAES {
		t.Skip("ARMv8 AES instructions not available")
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
