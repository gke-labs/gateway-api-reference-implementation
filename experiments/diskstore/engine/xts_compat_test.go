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

package engine

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	cryptoxts "golang.org/x/crypto/xts"
)

type xtsCompatRecord struct {
	table      string
	key        string
	value      []byte
	checkpoint bool
}

// transformStoreWithCryptoXTS clones sourceFS and converts all store files
// between unencrypted and encrypted form using golang.org/x/crypto/xts directly.
// When encrypt is true, it encrypts an unencrypted store; when encrypt is false,
// it decrypts an encrypted store back to plaintext.
func transformStoreWithCryptoXTS(
	t *testing.T,
	sourceFS *MemFS,
	dir string,
	masterKey EncryptionKey,
	encrypt bool,
	oversizeUnpaddedLengths map[string]uint64,
) *MemFS {
	t.Helper()

	targetFS := cloneMemFS(sourceFS)
	metaPath := cleanPath(filepath.Join(dir, "meta.db"))
	metaData, exists := targetFS.files[metaPath]
	if !exists || len(metaData) < metaBlockSize {
		t.Fatalf("missing or short meta.db at %s", metaPath)
	}

	record, err := decodeMetaRecord(metaData[:metaBlockSize])
	if err != nil {
		t.Fatalf("decodeMetaRecord failed: %v", err)
	}

	if encrypt {
		if record.encrypted {
			t.Fatalf("expected unencrypted source store")
		}
		token, err := computeKeyCheckToken(masterKey, record.dbID)
		if err != nil {
			t.Fatalf("computeKeyCheckToken failed: %v", err)
		}
		record.encrypted = true
		record.keyCheckToken = token
	} else {
		if !record.encrypted {
			t.Fatalf("expected encrypted source store")
		}
		if err := verifyKeyCheckToken(masterKey, record.dbID, record.keyCheckToken); err != nil {
			t.Fatalf("verifyKeyCheckToken failed: %v", err)
		}
		record.encrypted = false
		record.keyCheckToken = [32]byte{}
	}
	copy(metaData[:metaBlockSize], encodeMetaRecord(record))

	// Transform heap.db blocks (skipping never-written zero blocks).
	heapPath := cleanPath(filepath.Join(dir, "heap.db"))
	if heapData, ok := targetFS.files[heapPath]; ok && len(heapData) > 0 {
		if len(heapData)%BlockSize != 0 {
			t.Fatalf("heap.db size %d is not a multiple of %d", len(heapData), BlockSize)
		}
		heapKey, err := deriveHeapKey(masterKey, record.dbID)
		if err != nil {
			t.Fatalf("deriveHeapKey failed: %v", err)
		}
		heapCipher, err := cryptoxts.NewCipher(aes.NewCipher, heapKey)
		if err != nil {
			t.Fatalf("golang.org/x/crypto/xts.NewCipher(heap) failed: %v", err)
		}
		blockCount := uint64(len(heapData) / BlockSize)
		for blockNum := uint64(0); blockNum < blockCount; blockNum++ {
			block := heapData[blockNum*BlockSize : (blockNum+1)*BlockSize]
			if isZeroBlock(block) {
				continue
			}
			if encrypt {
				heapCipher.Encrypt(block, block, blockNum)
			} else {
				heapCipher.Decrypt(block, block, blockNum)
			}
		}
	}

	// Transform WAL segment files, preserving the 32-byte plaintext header on block 0.
	walDir := cleanPath(filepath.Join(dir, "wal"))
	oversizeDir := cleanPath(filepath.Join(dir, "oversize"))
	for filePath, fileData := range targetFS.files {
		parentDir := cleanPath(filepath.Dir(filePath))
		fileName := filepath.Base(filePath)

		switch {
		case parentDir == walDir && strings.HasSuffix(fileName, ".wal"):
			startLSN, err := strconv.ParseUint(strings.TrimSuffix(fileName, ".wal"), 10, 64)
			if err != nil {
				t.Fatalf("parse WAL segment LSN from %q: %v", fileName, err)
			}
			walKey, err := deriveWALKey(masterKey, record.dbID, startLSN)
			if err != nil {
				t.Fatalf("deriveWALKey(%d) failed: %v", startLSN, err)
			}
			walCipher, err := cryptoxts.NewCipher(aes.NewCipher, walKey)
			if err != nil {
				t.Fatalf("golang.org/x/crypto/xts.NewCipher(wal) failed: %v", err)
			}
			if rem := len(fileData) % WALBlockSize; rem != 0 {
				fileData = append(fileData, make([]byte, WALBlockSize-rem)...)
				targetFS.files[filePath] = fileData
			}
			blockCount := uint64(len(fileData) / WALBlockSize)
			for blockIndex := uint64(0); blockIndex < blockCount; blockIndex++ {
				block := fileData[blockIndex*WALBlockSize : (blockIndex+1)*WALBlockSize]
				var segmentHeader [SegmentHeaderSize]byte
				if blockIndex == 0 {
					copy(segmentHeader[:], block[:SegmentHeaderSize])
				}
				if encrypt {
					walCipher.Encrypt(block, block, blockIndex)
				} else {
					walCipher.Decrypt(block, block, blockIndex)
				}
				if blockIndex == 0 {
					copy(block[:SegmentHeaderSize], segmentHeader[:])
				}
			}

		case parentDir == oversizeDir && strings.HasSuffix(fileName, ".obj"):
			oversizeKey, err := deriveOversizeKey(masterKey, record.dbID, fileName)
			if err != nil {
				t.Fatalf("deriveOversizeKey(%q) failed: %v", fileName, err)
			}
			oversizeCipher, err := cryptoxts.NewCipher(aes.NewCipher, oversizeKey)
			if err != nil {
				t.Fatalf("golang.org/x/crypto/xts.NewCipher(oversize) failed: %v", err)
			}
			if encrypt {
				paddedSize := paddedOversizeSize(uint64(len(fileData)))
				padded := make([]byte, paddedSize)
				copy(padded, fileData)
				unitCount := paddedSize / BlockSize
				for unit := uint64(0); unit < unitCount; unit++ {
					unitSlice := padded[unit*BlockSize : (unit+1)*BlockSize]
					oversizeCipher.Encrypt(unitSlice, unitSlice, unit)
				}
				targetFS.files[filePath] = padded
			} else {
				if len(fileData)%BlockSize != 0 {
					t.Fatalf("encrypted oversize file %q size %d is not a multiple of %d", fileName, len(fileData), BlockSize)
				}
				unitCount := uint64(len(fileData)) / BlockSize
				for unit := uint64(0); unit < unitCount; unit++ {
					unitSlice := fileData[unit*BlockSize : (unit+1)*BlockSize]
					oversizeCipher.Decrypt(unitSlice, unitSlice, unit)
				}
				unpaddedLen, ok := oversizeUnpaddedLengths[fileName]
				if !ok {
					t.Fatalf("missing unpadded length for oversize file %q", fileName)
				}
				if uint64(len(fileData)) != paddedOversizeSize(unpaddedLen) {
					t.Fatalf("oversize file %q length mismatch: got %d, want padded %d", fileName, len(fileData), paddedOversizeSize(unpaddedLen))
				}
				for i, byteValue := range fileData[unpaddedLen:] {
					if byteValue != 0 {
						t.Fatalf("oversize file %q has non-zero padding byte 0x%02x at offset %d", fileName, byteValue, i)
					}
				}
				targetFS.files[filePath] = fileData[:unpaddedLen]
			}
		}
	}

	return targetFS
}

func collectOversizeUnpaddedLengths(t *testing.T, store *Engine) map[string]uint64 {
	t.Helper()

	lengths := make(map[string]uint64)
	store.keyMu.RLock()
	entries := make([]KeyIndexEntry, 0)
	for _, entry := range store.keyIndex {
		if entry.IsOversize {
			entries = append(entries, entry)
		}
	}
	store.keyMu.RUnlock()

	for _, entry := range entries {
		handle, err := store.bp.PinPage(entry.LogicalPage)
		if err != nil {
			t.Fatalf("PinPage(%d) failed: %v", entry.LogicalPage, err)
		}
		handle.Desc.Mu.RLock()
		slotted, wrapErr := WrapSlottedPage(handle.Block(0))
		var rawPointer []byte
		var isOversize bool
		if wrapErr == nil {
			var raw []byte
			_, raw, _, isOversize, err = slotted.GetWithFlag(entry.Slot)
			if err == nil {
				rawPointer = bytes.Clone(raw)
			}
		} else {
			err = wrapErr
		}
		handle.Desc.Mu.RUnlock()
		handle.Unpin()
		if err != nil {
			t.Fatalf("GetWithFlag(%d, %d) failed: %v", entry.LogicalPage, entry.Slot, err)
		}
		if !isOversize {
			t.Fatalf("expected oversize pointer at page %d slot %d", entry.LogicalPage, entry.Slot)
		}
		unpaddedLen, _, fileName, err := DecodeOversizePointer(rawPointer)
		if err != nil {
			t.Fatalf("DecodeOversizePointer failed: %v", err)
		}
		lengths[fileName] = unpaddedLen
	}
	return lengths
}

func writeCompatRecords(t *testing.T, store *Engine, records []xtsCompatRecord) {
	t.Helper()

	for _, record := range records {
		if !record.checkpoint {
			continue
		}
		if err := store.Put(record.table, record.key, record.value); err != nil {
			t.Fatalf("Put(%q, %q) failed: %v", record.table, record.key, err)
		}
	}
	if err := store.Checkpoint(); err != nil {
		t.Fatalf("Checkpoint failed: %v", err)
	}
	for _, record := range records {
		if record.checkpoint {
			continue
		}
		if err := store.Put(record.table, record.key, record.value); err != nil {
			t.Fatalf("Put(%q, %q) failed: %v", record.table, record.key, err)
		}
	}
	if err := store.Sync(); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}
}

func assertCompatRecords(t *testing.T, store *Engine, records []xtsCompatRecord) {
	t.Helper()

	for _, record := range records {
		got, exists, err := store.Get(record.table, record.key)
		if err != nil {
			t.Fatalf("Get(%q, %q) failed: %v", record.table, record.key, err)
		}
		if !exists {
			t.Fatalf("Get(%q, %q) returned missing", record.table, record.key)
		}
		if !bytes.Equal(got, record.value) {
			t.Fatalf("Get(%q, %q) value mismatch: got %d bytes, want %d bytes", record.table, record.key, len(got), len(record.value))
		}
	}
}

// verifyXTSStoreRoundTrip verifies bidirectional on-disk compatibility between
// golang.org/x/crypto/xts and experiments/diskstore/xts across heap blocks,
// WAL segments, and oversize value files.
func verifyXTSStoreRoundTrip(t *testing.T, masterKey EncryptionKey, codec CompressionCodec, poolBlocks int, records []xtsCompatRecord) {
	t.Helper()

	const dir = "xts_compat_store"
	commonOpts := []Option{
		WithDir(dir),
		WithCompressionCodec(codec),
		WithNumPoolBlocks(poolBlocks),
		WithWALMaxSegmentSize(2 * WALBlockSize),
		WithQuarantine(QuarantineOptions{SweepInterval: -1}),
	}

	// Direction 1: Encrypt a store with golang.org/x/crypto/xts, then open and
	// read it through Engine (which decrypts with experiments/diskstore/xts).
	plainFS := NewMemFS()
	plainStore, err := Open(append([]Option{WithFS(plainFS), WithCreate()}, commonOpts...)...)
	if err != nil {
		t.Fatalf("Open unencrypted store failed: %v", err)
	}
	writeCompatRecords(t, plainStore, records)
	legacyEncryptedFS := transformStoreWithCryptoXTS(t, plainFS, dir, masterKey, true, nil)
	if err := plainStore.Close(); err != nil {
		t.Fatalf("Close unencrypted store failed: %v", err)
	}

	reopenedEncrypted, err := Open(append([]Option{WithFS(legacyEncryptedFS), WithEncryptionKey(masterKey)}, commonOpts...)...)
	if err != nil {
		t.Fatalf("Open golang.org/x/crypto/xts-encrypted store failed: %v", err)
	}
	assertCompatRecords(t, reopenedEncrypted, records)
	if err := reopenedEncrypted.Close(); err != nil {
		t.Fatalf("Close reopened encrypted store failed: %v", err)
	}

	// Direction 2: Write an encrypted store with Engine (experiments/diskstore/xts),
	// decrypt every file on disk with golang.org/x/crypto/xts, and open the result
	// as an unencrypted store to verify all records recover identically.
	engineEncryptedFS := NewMemFS()
	engineEncryptedStore, err := Open(append([]Option{WithFS(engineEncryptedFS), WithEncryptionKey(masterKey), WithCreate()}, commonOpts...)...)
	if err != nil {
		t.Fatalf("Open encrypted store failed: %v", err)
	}
	writeCompatRecords(t, engineEncryptedStore, records)
	oversizeLengths := collectOversizeUnpaddedLengths(t, engineEncryptedStore)
	legacyDecryptedFS := transformStoreWithCryptoXTS(t, engineEncryptedFS, dir, masterKey, false, oversizeLengths)
	if err := engineEncryptedStore.Close(); err != nil {
		t.Fatalf("Close encrypted store failed: %v", err)
	}

	reopenedPlain, err := Open(append([]Option{WithFS(legacyDecryptedFS)}, commonOpts...)...)
	if err != nil {
		t.Fatalf("Open golang.org/x/crypto/xts-decrypted store failed: %v", err)
	}
	assertCompatRecords(t, reopenedPlain, records)
	if err := reopenedPlain.Close(); err != nil {
		t.Fatalf("Close reopened plain store failed: %v", err)
	}
}

func expandIncompressible(seed []byte, length int) []byte {
	output := make([]byte, length)
	state := uint64(0x9e3779b97f4a7c15)
	for i, byteValue := range seed {
		state ^= uint64(byteValue) << ((uint(i) % 8) * 8)
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
	}
	if state == 0 {
		state = 0x2545f4914f6cdd1d
	}
	for i := range output {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		output[i] = byte(state)
	}
	return output
}

// FuzzXTSStoreRoundTrip verifies that random keys and values round-trip cleanly
// between golang.org/x/crypto/xts and experiments/diskstore/xts across
// single-block heap pages, multi-block heap pages, and WAL-replayed segments.
func FuzzXTSStoreRoundTrip(f *testing.F) {
	f.Add(bytes.Repeat([]byte{0x00}, MasterKeySize), uint8(0), []byte("small-value"), []byte{1, 2, 3}, []byte("wal-replayed-value"))
	f.Add(bytes.Repeat([]byte{0xff}, MasterKeySize), uint8(1), []byte{}, []byte{4, 5, 6, 7}, []byte("compressed-wal-value"))
	f.Add([]byte("legacy-xts-compat-master-key-32b"), uint8(0), bytes.Repeat([]byte("slotted-"), 80), []byte("multiblock-seed"), bytes.Repeat([]byte("wal-seg-"), 600))
	f.Add([]byte("zstd-xts-compat-master-key-32byt"), uint8(1), bytes.Repeat([]byte("compressible-"), 100), []byte("second-seed"), []byte("short"))

	f.Fuzz(func(t *testing.T, rawKey []byte, codecSelector uint8, smallValue []byte, multiBlockSeed []byte, walValue []byte) {
		masterKey := make(EncryptionKey, MasterKeySize)
		copy(masterKey, rawKey)

		codec := CodecNone
		if codecSelector%2 == 1 {
			codec = CodecZstd
		}

		if len(smallValue) > 2048 {
			smallValue = smallValue[:2048]
		}
		if len(walValue) > 6144 {
			walValue = walValue[:6144]
		}
		// Keep the multi-block payload incompressible (~9 KiB, 3 blocks) so it
		// exercises multi-block heap encryption under both CodecNone and CodecZstd.
		multiBlockLen := 2*BlockSize + 1024 + (len(multiBlockSeed) % BlockSize)
		multiBlockValue := expandIncompressible(multiBlockSeed, multiBlockLen)

		records := []xtsCompatRecord{
			{table: "items", key: "small", value: smallValue, checkpoint: true},
			{table: "items", key: "multiblock", value: multiBlockValue, checkpoint: true},
			{table: "items", key: "wal-only", value: walValue, checkpoint: false},
		}
		verifyXTSStoreRoundTrip(t, masterKey, codec, 16, records)
	})
}

// TestXTSCompatibility_OversizeRoundTrip verifies bidirectional on-disk
// compatibility between golang.org/x/crypto/xts and experiments/diskstore/xts
// for stores containing random >2 MiB oversize value files under both codecs.
func TestXTSCompatibility_OversizeRoundTrip(t *testing.T) {
	codecs := []struct {
		name  string
		codec CompressionCodec
	}{
		{name: "CodecNone", codec: CodecNone},
		{name: "CodecZstd", codec: CodecZstd},
	}

	for _, testCase := range codecs {
		t.Run(testCase.name, func(t *testing.T) {
			masterKey := make(EncryptionKey, MasterKeySize)
			if _, err := rand.Read(masterKey); err != nil {
				t.Fatalf("rand.Read(masterKey) failed: %v", err)
			}

			// Non-4KiB-aligned incompressible payload > 2 MiB exercises both
			// multi-unit XTS tweaks and final-unit zero padding under zstd and none.
			oversizeValue := make([]byte, MaxPayloadCapacity+10*1024+123)
			if _, err := rand.Read(oversizeValue); err != nil {
				t.Fatalf("rand.Read(oversizeValue) failed: %v", err)
			}

			smallValue := make([]byte, 256)
			if _, err := rand.Read(smallValue); err != nil {
				t.Fatalf("rand.Read(smallValue) failed: %v", err)
			}

			walValue := make([]byte, 512)
			if _, err := rand.Read(walValue); err != nil {
				t.Fatalf("rand.Read(walValue) failed: %v", err)
			}

			records := []xtsCompatRecord{
				{table: "items", key: "small", value: smallValue, checkpoint: true},
				{table: "items", key: "oversize", value: oversizeValue, checkpoint: true},
				{table: "items", key: "wal-only", value: walValue, checkpoint: false},
			}
			verifyXTSStoreRoundTrip(t, masterKey, testCase.codec, DefaultBlockPoolBlocks, records)
		})
	}
}
