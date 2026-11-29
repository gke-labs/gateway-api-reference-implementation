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

package xts

// EncryptGeneric runs the pure Go reference encryption loop directly so tests
// and fuzzers can compare the active implementation against the Go reference.
func EncryptGeneric(c *Cipher, dst, src []byte, sectorNum uint64) {
	validateBuffers(dst, src)
	if len(src) == 0 {
		return
	}
	encryptBlocksGeneric(c, dst[:len(src)], src, sectorNum)
}

// DecryptGeneric runs the pure Go reference decryption loop directly so tests
// and fuzzers can compare the active implementation against the Go reference.
func DecryptGeneric(c *Cipher, dst, src []byte, sectorNum uint64) {
	validateBuffers(dst, src)
	if len(src) == 0 {
		return
	}
	decryptBlocksGeneric(c, dst[:len(src)], src, sectorNum)
}
