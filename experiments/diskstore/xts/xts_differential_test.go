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

import (
	"bytes"
	"crypto/aes"
	"fmt"
	"math"
	"sync"
	"testing"

	referencexts "golang.org/x/crypto/xts"
)

func fillDeterministic(length int, seed uint64) []byte {
	data := make([]byte, length)
	state := seed ^ 0x9e3779b97f4a7c15
	for i := range data {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		data[i] = byte(state)
	}
	return data
}

func checkDifferential(t *testing.T, key []byte, sectorNum uint64, plaintext []byte) {
	t.Helper()

	activeCipher, err := NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher(len=%d): %v", len(key), err)
	}
	referenceCipher, err := referencexts.NewCipher(aes.NewCipher, key)
	if err != nil {
		t.Fatalf("referencexts.NewCipher(len=%d): %v", len(key), err)
	}

	originalPlaintext := append([]byte(nil), plaintext...)
	length := len(plaintext)

	activeCiphertext := make([]byte, length)
	genericCiphertext := make([]byte, length)
	referenceCiphertext := make([]byte, length)

	activeCipher.Encrypt(activeCiphertext, plaintext, sectorNum)
	if length > 0 {
		encryptBlocksGeneric(activeCipher, genericCiphertext, plaintext, sectorNum)
	}
	referenceCipher.Encrypt(referenceCiphertext, plaintext, sectorNum)

	if !bytes.Equal(activeCiphertext, genericCiphertext) {
		t.Fatalf("Encrypt active vs generic mismatch: keyLen=%d sector=%#x len=%d", len(key), sectorNum, length)
	}
	if !bytes.Equal(activeCiphertext, referenceCiphertext) {
		t.Fatalf("Encrypt active vs reference mismatch: keyLen=%d sector=%#x len=%d", len(key), sectorNum, length)
	}
	if !bytes.Equal(plaintext, originalPlaintext) {
		t.Fatalf("Encrypt modified src slice: keyLen=%d sector=%#x len=%d", len(key), sectorNum, length)
	}

	activePlaintext := make([]byte, length)
	genericPlaintext := make([]byte, length)
	referencePlaintext := make([]byte, length)

	activeCipher.Decrypt(activePlaintext, activeCiphertext, sectorNum)
	if length > 0 {
		decryptBlocksGeneric(activeCipher, genericPlaintext, activeCiphertext, sectorNum)
	}
	referenceCipher.Decrypt(referencePlaintext, referenceCiphertext, sectorNum)

	if !bytes.Equal(activePlaintext, genericPlaintext) {
		t.Fatalf("Decrypt active vs generic mismatch: keyLen=%d sector=%#x len=%d", len(key), sectorNum, length)
	}
	if !bytes.Equal(activePlaintext, referencePlaintext) {
		t.Fatalf("Decrypt active vs reference mismatch: keyLen=%d sector=%#x len=%d", len(key), sectorNum, length)
	}
	if !bytes.Equal(activePlaintext, originalPlaintext) {
		t.Fatalf("Decrypt did not recover plaintext: keyLen=%d sector=%#x len=%d", len(key), sectorNum, length)
	}

	// Verify in-place Encrypt and Decrypt when dst and src alias the same slice.
	inPlace := append([]byte(nil), originalPlaintext...)
	activeCipher.Encrypt(inPlace, inPlace, sectorNum)
	if !bytes.Equal(inPlace, referenceCiphertext) {
		t.Fatalf("in-place Encrypt mismatch: keyLen=%d sector=%#x len=%d", len(key), sectorNum, length)
	}
	activeCipher.Decrypt(inPlace, inPlace, sectorNum)
	if !bytes.Equal(inPlace, originalPlaintext) {
		t.Fatalf("in-place Decrypt mismatch: keyLen=%d sector=%#x len=%d", len(key), sectorNum, length)
	}

	// Verify oversized destination leaves trailing bytes untouched.
	sentinel := bytes.Repeat([]byte{0xa5}, blockSize)
	wideDestination := bytes.Repeat([]byte{0xa5}, length+blockSize)
	activeCipher.Encrypt(wideDestination, plaintext, sectorNum)
	if !bytes.Equal(wideDestination[:length], referenceCiphertext) {
		t.Fatalf("oversized Encrypt mismatch: keyLen=%d sector=%#x len=%d", len(key), sectorNum, length)
	}
	if !bytes.Equal(wideDestination[length:], sentinel) {
		t.Fatalf("oversized Encrypt overwrote trailing bytes")
	}
	activeCipher.Decrypt(wideDestination, activeCiphertext, sectorNum)
	if !bytes.Equal(wideDestination[:length], originalPlaintext) {
		t.Fatalf("oversized Decrypt mismatch: keyLen=%d sector=%#x len=%d", len(key), sectorNum, length)
	}
	if !bytes.Equal(wideDestination[length:], sentinel) {
		t.Fatalf("oversized Decrypt overwrote trailing bytes")
	}
}

func TestDifferentialAgainstGenericAndReference(t *testing.T) {
	keys := [][]byte{
		make([]byte, 32),
		bytes.Repeat([]byte{0xff}, 32),
		fillDeterministic(32, 1),
		make([]byte, 64),
		bytes.Repeat([]byte{0xff}, 64),
		fillDeterministic(64, 2),
	}
	sectors := []uint64{
		0,
		1,
		0xff,
		0x3333333333,
		(1 << 63) - 1,
		1 << 63,
		math.MaxUint64 - 1,
		math.MaxUint64,
	}
	// Block counts cover empty, sub-batch tail sizes (1..3), exact 4-block
	// batches, mixed batch+tail sizes, 4 KiB sectors (256 blocks), and
	// multi-sector buffers (512 and 1024 blocks).
	blockCounts := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 15, 16, 17, 31, 32, 33, 255, 256, 257, 512, 1024}

	for keyIndex, key := range keys {
		t.Run(fmt.Sprintf("key%d_len%d", keyIndex, len(key)), func(t *testing.T) {
			for sectorIndex, sectorNum := range sectors {
				for _, numBlocks := range blockCounts {
					seed := uint64(keyIndex*10000 + sectorIndex*1000 + numBlocks + 1)
					plaintext := fillDeterministic(numBlocks*blockSize, seed)
					checkDifferential(t, key, sectorNum, plaintext)
				}
			}
		})
	}
}

func TestMultiSectorSequentialSweep(t *testing.T) {
	const sectorSize = 4096
	const sectorCount = 16

	for _, keyLength := range []int{32, 64} {
		key := fillDeterministic(keyLength, uint64(keyLength)+99)
		activeCipher, err := NewCipher(key)
		if err != nil {
			t.Fatalf("NewCipher: %v", err)
		}
		referenceCipher, err := referencexts.NewCipher(aes.NewCipher, key)
		if err != nil {
			t.Fatalf("referencexts.NewCipher: %v", err)
		}

		disk := fillDeterministic(sectorSize*sectorCount, uint64(keyLength)+200)
		activeEncrypted := make([]byte, len(disk))
		genericEncrypted := make([]byte, len(disk))
		referenceEncrypted := make([]byte, len(disk))

		for sector := range sectorCount {
			offset := sector * sectorSize
			end := offset + sectorSize
			sectorNum := uint64(0xffff_fffe) + uint64(sector)
			activeCipher.Encrypt(activeEncrypted[offset:end], disk[offset:end], sectorNum)
			encryptBlocksGeneric(activeCipher, genericEncrypted[offset:end], disk[offset:end], sectorNum)
			referenceCipher.Encrypt(referenceEncrypted[offset:end], disk[offset:end], sectorNum)
		}

		if !bytes.Equal(activeEncrypted, genericEncrypted) {
			t.Fatalf("multi-sector Encrypt mismatch against generic for keyLength=%d", keyLength)
		}
		if !bytes.Equal(activeEncrypted, referenceEncrypted) {
			t.Fatalf("multi-sector Encrypt mismatch against reference for keyLength=%d", keyLength)
		}

		activeDecrypted := make([]byte, len(disk))
		for sector := range sectorCount {
			offset := sector * sectorSize
			end := offset + sectorSize
			sectorNum := uint64(0xffff_fffe) + uint64(sector)
			activeCipher.Decrypt(activeDecrypted[offset:end], activeEncrypted[offset:end], sectorNum)
		}
		if !bytes.Equal(activeDecrypted, disk) {
			t.Fatalf("multi-sector Decrypt round-trip mismatch for keyLength=%d", keyLength)
		}
	}
}

func TestConcurrentEncryptDecrypt(t *testing.T) {
	key := fillDeterministic(64, 777)
	activeCipher, err := NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}

	const goroutines = 8
	const iterations = 64
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for worker := range goroutines {
		go func(id int) {
			defer wg.Done()
			for i := range iterations {
				numBlocks := (id*7 + i) % 37
				if numBlocks == 0 {
					numBlocks = 1
				}
				sectorNum := uint64(id)*1000 + uint64(i)
				plaintext := fillDeterministic(numBlocks*blockSize, sectorNum+1)
				gotCiphertext := make([]byte, len(plaintext))
				wantCiphertext := make([]byte, len(plaintext))
				activeCipher.Encrypt(gotCiphertext, plaintext, sectorNum)
				encryptBlocksGeneric(activeCipher, wantCiphertext, plaintext, sectorNum)
				if !bytes.Equal(gotCiphertext, wantCiphertext) {
					t.Errorf("worker %d iter %d: Encrypt mismatch", id, i)
					return
				}

				gotPlaintext := make([]byte, len(plaintext))
				activeCipher.Decrypt(gotPlaintext, gotCiphertext, sectorNum)
				if !bytes.Equal(gotPlaintext, plaintext) {
					t.Errorf("worker %d iter %d: Decrypt mismatch", id, i)
					return
				}
			}
		}(worker)
	}
	wg.Wait()
}

// FuzzDifferential compares the active Encrypt/Decrypt implementation against
// both the pure-Go implementation and golang.org/x/crypto/xts across random
// keys, sector numbers, and lengths.
func FuzzDifferential(f *testing.F) {
	f.Add(uint8(0), fillDeterministic(32, 10), uint64(0), fillDeterministic(0, 11))
	f.Add(uint8(0), fillDeterministic(32, 12), uint64(1), fillDeterministic(16, 13))
	f.Add(uint8(0), fillDeterministic(32, 14), uint64(0xff), fillDeterministic(48, 15))
	f.Add(uint8(0), fillDeterministic(32, 16), uint64(1<<63), fillDeterministic(80, 17))
	f.Add(uint8(1), fillDeterministic(64, 18), uint64(0), fillDeterministic(64, 19))
	f.Add(uint8(1), fillDeterministic(64, 20), uint64(0x3333333333), fillDeterministic(112, 21))
	f.Add(uint8(1), fillDeterministic(64, 22), uint64(math.MaxUint64), fillDeterministic(4096, 23))
	f.Add(uint8(1), fillDeterministic(64, 24), uint64(math.MaxUint64-1), fillDeterministic(8208, 25))

	validKeySizes := [2]int{32, 64}
	f.Fuzz(func(t *testing.T, keySizeSelector uint8, rawKey []byte, sectorNum uint64, rawData []byte) {
		key := make([]byte, validKeySizes[keySizeSelector%2])
		copy(key, rawKey)

		plaintextLength := (len(rawData) / blockSize) * blockSize
		checkDifferential(t, key, sectorNum, rawData[:plaintextLength])
	})
}
