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
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func assertNoWALFiles(t *testing.T, dir string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if (entry.IsDir() && entry.Name() == "wal") || strings.HasSuffix(entry.Name(), ".wal") {
			t.Fatalf("unexpected WAL path in external-log store: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(%s): %v", dir, err)
	}
}

func openExternalStore(t *testing.T, dir string, config ExternalLogConfig, extra ...Option) *Engine {
	t.Helper()
	options := append([]Option{WithDir(dir), WithCreate(), WithCompressionCodec(CodecNone), WithExternalLog(config)}, extra...)
	store, err := Open(options...)
	if err != nil {
		t.Fatalf("Open external: %v", err)
	}
	return store
}

func TestExternalLog_ModeAndMonotonicLSN(t *testing.T) {
	localStore, err := Open(WithDir(t.TempDir()), WithCreate())
	if err != nil {
		t.Fatalf("Open local: %v", err)
	}
	if err := localStore.ApplyPut("t", "k", []byte("v"), 1); !errors.Is(err, ErrLocalWALMode) {
		t.Fatalf("local ApplyPut = %v, want ErrLocalWALMode", err)
	}
	if err := localStore.ApplyDelete("t", "k", 1); !errors.Is(err, ErrLocalWALMode) {
		t.Fatalf("local ApplyDelete = %v, want ErrLocalWALMode", err)
	}
	if err := localStore.Close(); err != nil {
		t.Fatalf("local Close: %v", err)
	}
	if _, err := Open(WithDir(t.TempDir()), WithCreate(), WithExternalLog(ExternalLogConfig{})); err == nil {
		t.Fatalf("Open with nil DurableLSN succeeded, want error")
	}

	dir := t.TempDir()
	store := openExternalStore(t, dir, ExternalLogConfig{DurableLSN: func() uint64 { return 100 }})

	if err := store.Put("t", "k", []byte("v")); !errors.Is(err, ErrExternalLogMode) {
		t.Fatalf("Put = %v, want ErrExternalLogMode", err)
	}
	if err := store.Delete("t", "k"); !errors.Is(err, ErrExternalLogMode) {
		t.Fatalf("Delete = %v, want ErrExternalLogMode", err)
	}
	if err := store.Sync(); !errors.Is(err, ErrExternalLogMode) {
		t.Fatalf("Sync = %v, want ErrExternalLogMode", err)
	}

	multiBlock := bytes.Repeat([]byte("m"), 6000)
	for _, step := range []error{
		store.ApplyPut("t", "k1", []byte("v1"), 10),
		store.ApplyPut("t", "k2", multiBlock, 20),
		store.ApplyDelete("t", "missing", 30),
	} {
		if step != nil {
			t.Fatalf("apply step failed: %v", step)
		}
	}
	if store.Position() != 30 {
		t.Fatalf("Position = %d, want 30", store.Position())
	}
	for _, badLSN := range []uint64{0, 25, 30} {
		if err := store.ApplyPut("t", "k3", []byte("v3"), badLSN); !errors.Is(err, ErrNonMonotonicLSN) {
			t.Fatalf("ApplyPut lsn=%d: %v, want ErrNonMonotonicLSN", badLSN, err)
		}
		if err := store.ApplyDelete("t", "k1", badLSN); !errors.Is(err, ErrNonMonotonicLSN) {
			t.Fatalf("ApplyDelete lsn=%d: %v, want ErrNonMonotonicLSN", badLSN, err)
		}
	}
	if err := store.ApplyDelete("t", "k1", 40); err != nil {
		t.Fatalf("ApplyDelete k1: %v", err)
	}
	if _, found, err := store.Get("t", "k1"); err != nil || found {
		t.Fatalf("Get deleted k1 = (found=%v, err=%v)", found, err)
	}
	if got, found, err := store.Get("t", "k2"); err != nil || !found || !bytes.Equal(got, multiBlock) {
		t.Fatalf("Get k2 = (found=%v, len=%d, err=%v)", found, len(got), err)
	}
	if store.WALBytesWritten() != 0 || store.Err() != nil {
		t.Fatalf("WALBytesWritten=%d Err=%v, want 0/nil", store.WALBytesWritten(), store.Err())
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := Open(WithDir(dir), WithExternalLog(ExternalLogConfig{DurableLSN: func() uint64 { return 100 }})); err == nil {
		t.Fatalf("reopening existing store with WithExternalLog succeeded, want error")
	}
	assertNoWALFiles(t, dir)
}

func TestExternalLog_WriteAheadDurability(t *testing.T) {
	v1, v2, v3 := bytes.Repeat([]byte("a"), 2500), bytes.Repeat([]byte("b"), 2500), bytes.Repeat([]byte("c"), 2500)

	t.Run("non-blocking", func(t *testing.T) {
		dir := t.TempDir()
		var durable atomic.Uint64
		store := openExternalStore(t, dir, ExternalLogConfig{DurableLSN: durable.Load}, WithNumPoolBlocks(2))
		if err := store.ApplyPut("t", "k1", v1, 1); err != nil {
			t.Fatalf("ApplyPut k1: %v", err)
		}
		if err := store.ApplyPut("t", "k2", v2, 2); err != nil {
			t.Fatalf("ApplyPut k2: %v", err)
		}
		if err := store.Checkpoint(); !errors.Is(err, ErrNotDurable) {
			t.Fatalf("Checkpoint = %v, want ErrNotDurable", err)
		}
		if err := store.ApplyPut("t", "k3", v3, 3); !errors.Is(err, ErrNotDurable) {
			t.Fatalf("ApplyPut k3 = %v, want ErrNotDurable", err)
		}
		if store.Position() != 2 || store.RecoveryPosition() != 0 || store.Err() != nil {
			t.Fatalf("Position=%d RecoveryPosition=%d Err=%v", store.Position(), store.RecoveryPosition(), store.Err())
		}

		durable.Store(3)
		if err := store.ApplyPut("t", "k3", v3, 3); err != nil {
			t.Fatalf("retry ApplyPut k3: %v", err)
		}
		for range 2 {
			if err := store.Checkpoint(); err != nil {
				t.Fatalf("Checkpoint: %v", err)
			}
		}
		if store.RecoveryPosition() != 3 {
			t.Fatalf("RecoveryPosition = %d, want 3", store.RecoveryPosition())
		}

		// Evict clean k1 by filling the 2-block pool with two newer dirty pages while durable stays at 3.
		if err := store.ApplyPut("t", "k4", v2, 4); err != nil {
			t.Fatalf("ApplyPut k4: %v", err)
		}
		if err := store.ApplyPut("t", "k5", v3, 5); err != nil {
			t.Fatalf("ApplyPut k5: %v", err)
		}
		if err := store.ApplyDelete("t", "k1", 6); !errors.Is(err, ErrNotDurable) {
			t.Fatalf("ApplyDelete k1 under pool pressure = %v, want ErrNotDurable", err)
		}
		if store.Position() != 5 || store.Err() != nil {
			t.Fatalf("after ErrNotDurable ApplyDelete: Position=%d Err=%v, want 5/nil", store.Position(), store.Err())
		}
		durable.Store(6)
		if got, found, err := store.Get("t", "k1"); err != nil || !found || !bytes.Equal(got, v1) {
			t.Fatalf("Get k1 after ErrNotDurable ApplyDelete = (found=%v, len=%d, err=%v)", found, len(got), err)
		}
		if err := store.ApplyDelete("t", "k1", 6); err != nil {
			t.Fatalf("retry ApplyDelete k1: %v", err)
		}
		if err := store.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		assertNoWALFiles(t, dir)
	})

	t.Run("blocking", func(t *testing.T) {
		dir := t.TempDir()
		var durable atomic.Uint64
		waiting := make(chan uint64, 1)
		release := make(chan struct{})
		store := openExternalStore(t, dir, ExternalLogConfig{
			DurableLSN: durable.Load,
			WaitDurable: func(lsn uint64) error {
				select {
				case waiting <- lsn:
				default:
				}
				<-release
				return nil
			},
		}, WithNumPoolBlocks(2))
		if err := store.ApplyPut("t", "k1", v1, 1); err != nil {
			t.Fatalf("ApplyPut k1: %v", err)
		}
		if err := store.ApplyPut("t", "k2", v2, 2); err != nil {
			t.Fatalf("ApplyPut k2: %v", err)
		}

		done := make(chan error, 1)
		go func() { done <- store.ApplyPut("t", "k3", v3, 3) }()
		if waitedLSN := <-waiting; waitedLSN == 0 {
			t.Fatalf("WaitDurable called with lsn=0")
		}
		select {
		case err := <-done:
			t.Fatalf("ApplyPut returned before WaitDurable released: %v", err)
		default:
		}
		durable.Store(3)
		close(release)
		if err := <-done; err != nil {
			t.Fatalf("ApplyPut k3 after WaitDurable: %v", err)
		}
		if err := store.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		assertNoWALFiles(t, dir)
	})

	t.Run("wait-error", func(t *testing.T) {
		waitErr := errors.New("external wait canceled")
		store := openExternalStore(t, t.TempDir(), ExternalLogConfig{
			DurableLSN:  func() uint64 { return 0 },
			WaitDurable: func(uint64) error { return waitErr },
		}, WithNumPoolBlocks(2))
		t.Cleanup(func() {
			if err := store.Close(); err != nil && !errors.Is(err, waitErr) {
				t.Errorf("Close: %v", err)
			}
		})
		if err := store.ApplyPut("t", "k1", v1, 1); err != nil {
			t.Fatalf("ApplyPut k1: %v", err)
		}
		if err := store.Checkpoint(); !errors.Is(err, waitErr) {
			t.Fatalf("Checkpoint = %v, want %v", err, waitErr)
		}
	})
}

func TestExternalLog_OversizeUnlinkGating(t *testing.T) {
	dir := t.TempDir()
	var durable atomic.Uint64
	durable.Store(1)
	store := openExternalStore(t, dir, ExternalLogConfig{DurableLSN: durable.Load}, WithQuarantine(QuarantineOptions{SweepInterval: -1}))
	t.Cleanup(func() {
		durable.Store(100)
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("Close: %v", closeErr)
		}
	})

	oversizeLen := MaxMultiBlockCount * BlockUsableSize
	if err := store.ApplyPut("t", "big", bytes.Repeat([]byte("a"), oversizeLen), 1); err != nil {
		t.Fatalf("ApplyPut v1: %v", err)
	}
	oversizeDir := filepath.Join(dir, "oversize")
	entries, err := os.ReadDir(oversizeDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 oversize file, got %d (err=%v)", len(entries), err)
	}
	firstFile := entries[0].Name()

	// DurableLSN (1) < lsn (2): leave superseded file for quarantine.
	if err := store.ApplyPut("t", "big", bytes.Repeat([]byte("b"), oversizeLen), 2); err != nil {
		t.Fatalf("ApplyPut v2: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(oversizeDir, firstFile)); statErr != nil {
		t.Fatalf("expected superseded file %s to remain before durability: %v", firstFile, statErr)
	}
	if err := store.QuarantineSweep(t.Context()); err != nil {
		t.Fatalf("QuarantineSweep: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(oversizeDir, firstFile)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected QuarantineSweep to move %s, statErr=%v", firstFile, statErr)
	}

	// DurableLSN (3) >= lsn (3): unlink deleted oversize file immediately.
	durable.Store(3)
	if err := store.ApplyDelete("t", "big", 3); err != nil {
		t.Fatalf("ApplyDelete big: %v", err)
	}
	remaining, err := os.ReadDir(oversizeDir)
	if err != nil {
		t.Fatalf("ReadDir oversize: %v", err)
	}
	for _, entry := range remaining {
		if strings.HasSuffix(entry.Name(), ".obj") {
			t.Fatalf("expected immediate unlink when DurableLSN >= lsn, found %s", entry.Name())
		}
	}
}
