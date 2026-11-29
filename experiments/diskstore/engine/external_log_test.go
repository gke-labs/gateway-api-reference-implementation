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
	"io"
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

type openCountFS struct {
	FS
	openCount atomic.Int64
}

type trackedOpenFile struct {
	File
	counter *atomic.Int64
	closed  atomic.Bool
}

func (f *trackedOpenFile) Close() error {
	if f.closed.CompareAndSwap(false, true) {
		f.counter.Add(-1)
	}
	return f.File.Close()
}

func (c *openCountFS) wrap(file File, err error) (File, error) {
	if err != nil {
		return nil, err
	}
	c.openCount.Add(1)
	return &trackedOpenFile{File: file, counter: &c.openCount}, nil
}

func (c *openCountFS) OpenFile(name string, flag int, perm os.FileMode) (File, error) {
	return c.wrap(c.FS.OpenFile(name, flag, perm))
}

func (c *openCountFS) Create(name string) (File, error) { return c.wrap(c.FS.Create(name)) }
func (c *openCountFS) Open(name string) (File, error)   { return c.wrap(c.FS.Open(name)) }

func mustNoErrors(t *testing.T, phase string, errs ...error) {
	t.Helper()
	for _, err := range errs {
		if err != nil {
			t.Fatalf("%s: %v", phase, err)
		}
	}
}

func TestExternalLog_CleanReopen(t *testing.T) {
	t.Run("checkpoints-and-continued-writes", func(t *testing.T) {
		dir := t.TempDir()
		config := ExternalLogConfig{DurableLSN: func() uint64 { return 100 }}
		multiBlock := bytes.Repeat([]byte("m"), 6000)
		oversize := bytes.Repeat([]byte("o"), MaxMultiBlockCount*BlockUsableSize)

		store := openExternalStore(t, dir, config)
		mustNoErrors(t, "initial writes",
			store.ApplyPut("t", "k1", []byte("v1"), 10),
			store.ApplyPut("t", "k2", multiBlock, 20),
			store.ApplyPut("t", "k3", oversize, 30),
			store.ApplyDelete("t", "k1", 40),
			store.Checkpoint(),
			store.Checkpoint(),
			store.ApplyPut("t", "k4", []byte("v4"), 50),
			store.Close(),
		)

		reopened, err := Open(WithDir(dir), WithCompressionCodec(CodecNone), WithExternalLog(config))
		if err != nil {
			t.Fatalf("clean reopen: %v", err)
		}
		if reopened.Position() != 50 || reopened.RecoveryPosition() != 50 || reopened.WALBytesWritten() != 0 {
			t.Fatalf("Position=%d RecoveryPosition=%d WALBytesWritten=%d, want 50/50/0",
				reopened.Position(), reopened.RecoveryPosition(), reopened.WALBytesWritten())
		}
		if _, found, err := reopened.Get("t", "k1"); err != nil || found {
			t.Fatalf("Get deleted k1 = (found=%v, err=%v)", found, err)
		}
		for key, want := range map[string][]byte{"k2": multiBlock, "k3": oversize, "k4": []byte("v4")} {
			if got, found, err := reopened.Get("t", key); err != nil || !found || !bytes.Equal(got, want) {
				t.Fatalf("Get %s = (found=%v, len=%d, err=%v)", key, found, len(got), err)
			}
		}
		if err := reopened.Put("t", "k5", []byte("v5")); !errors.Is(err, ErrExternalLogMode) {
			t.Fatalf("Put after reopen = %v, want ErrExternalLogMode", err)
		}
		if err := reopened.ApplyPut("t", "k5", []byte("v5"), 50); !errors.Is(err, ErrNonMonotonicLSN) {
			t.Fatalf("ApplyPut lsn=50 = %v, want ErrNonMonotonicLSN", err)
		}
		if err := reopened.ApplyDelete("t", "k4", 45); !errors.Is(err, ErrNonMonotonicLSN) {
			t.Fatalf("ApplyDelete lsn=45 = %v, want ErrNonMonotonicLSN", err)
		}
		mustNoErrors(t, "continued writes",
			reopened.ApplyPut("t", "k5", []byte("v5"), 55),
			reopened.ApplyDelete("t", "k4", 60),
			reopened.Checkpoint(),
			reopened.Close(),
		)

		reopenedAgain, err := Open(WithDir(dir), WithCompressionCodec(CodecNone), WithExternalLog(config))
		if err != nil {
			t.Fatalf("second clean reopen: %v", err)
		}
		if reopenedAgain.Position() != 60 {
			t.Fatalf("second reopen Position = %d, want 60", reopenedAgain.Position())
		}
		if _, found, err := reopenedAgain.Get("t", "k4"); err != nil || found {
			t.Fatalf("Get deleted k4 = (found=%v, err=%v)", found, err)
		}
		if got, found, err := reopenedAgain.Get("t", "k5"); err != nil || !found || !bytes.Equal(got, []byte("v5")) {
			t.Fatalf("Get k5 = (found=%v, val=%q, err=%v)", found, got, err)
		}
		mustNoErrors(t, "second close", reopenedAgain.Close())
		assertNoWALFiles(t, dir)
	})

	t.Run("watermark-lag-and-position-max", func(t *testing.T) {
		for _, testCase := range []struct {
			name                 string
			setup                func(*Engine) []error
			lagLSN               uint64
			wantPosition         uint64
			wantRecoveryPosition uint64
		}{
			{
				name: "heap-ahead-of-meta",
				setup: func(store *Engine) []error {
					return []error{store.ApplyPut("t", "k1", []byte("v1"), 10), store.ApplyPut("t", "k2", []byte("v2"), 20)}
				},
				lagLSN: 15, wantPosition: 20, wantRecoveryPosition: 10,
			},
			{
				name: "meta-ahead-of-heap",
				setup: func(store *Engine) []error {
					return []error{store.ApplyPut("t", "k1", []byte("v1"), 10), store.Checkpoint(), store.ApplyDelete("t", "missing", 30)}
				},
				lagLSN: 25, wantPosition: 30, wantRecoveryPosition: 30,
			},
		} {
			t.Run(testCase.name, func(t *testing.T) {
				dir := t.TempDir()
				trackedFS := &openCountFS{FS: NewOSFS()}
				var durable atomic.Uint64
				durable.Store(100)
				store := openExternalStore(t, dir, ExternalLogConfig{DurableLSN: durable.Load}, WithFS(trackedFS))
				mustNoErrors(t, "setup", append(testCase.setup(store), store.Close())...)

				durable.Store(testCase.lagLSN)
				if _, err := Open(WithDir(dir), WithFS(trackedFS), WithExternalLog(ExternalLogConfig{DurableLSN: durable.Load})); !errors.Is(err, ErrCorruptStore) {
					t.Fatalf("reopen with lagging watermark = %v, want ErrCorruptStore", err)
				}
				if openCount := trackedFS.openCount.Load(); openCount != 0 {
					t.Fatalf("leaked %d open file descriptors after watermark-lag rejection", openCount)
				}

				durable.Store(testCase.wantPosition)
				reopened, err := Open(WithDir(dir), WithFS(trackedFS), WithExternalLog(ExternalLogConfig{DurableLSN: durable.Load}))
				if err != nil {
					t.Fatalf("reopen once durable watermark catches up: %v", err)
				}
				if reopened.Position() != testCase.wantPosition || reopened.RecoveryPosition() != testCase.wantRecoveryPosition {
					t.Fatalf("Position=%d RecoveryPosition=%d, want %d/%d",
						reopened.Position(), reopened.RecoveryPosition(), testCase.wantPosition, testCase.wantRecoveryPosition)
				}
				if err := reopened.ApplyPut("t", "k3", []byte("v3"), testCase.wantPosition); !errors.Is(err, ErrNonMonotonicLSN) {
					t.Fatalf("ApplyPut at reopened Position = %v, want ErrNonMonotonicLSN", err)
				}
				durable.Store(testCase.wantPosition + 1)
				mustNoErrors(t, "post-reopen write", reopened.ApplyPut("t", "k3", []byte("v3"), testCase.wantPosition+1), reopened.Close())
				assertNoWALFiles(t, dir)
			})
		}
	})

	t.Run("unclean-shutdown-rejected", func(t *testing.T) {
		dir := t.TempDir()
		trackedFS := &openCountFS{FS: NewOSFS()}
		config := ExternalLogConfig{DurableLSN: func() uint64 { return 100 }}
		store := openExternalStore(t, dir, config, WithFS(trackedFS))
		mustNoErrors(t, "setup", store.ApplyPut("t", "k1", []byte("v1"), 10), store.Close())
		if err := os.Remove(filepath.Join(dir, cleanMarkerFilename)); err != nil {
			t.Fatalf("remove clean marker: %v", err)
		}
		if _, err := Open(WithDir(dir), WithFS(trackedFS), WithExternalLog(config)); err == nil {
			t.Fatalf("reopen after unclean shutdown succeeded, want error")
		}
		if openCount := trackedFS.openCount.Load(); openCount != 0 {
			t.Fatalf("leaked %d open file descriptors after unclean-shutdown rejection", openCount)
		}
		assertNoWALFiles(t, dir)
	})
}

type inMemoryExternalStream struct {
	records         []Record
	durableLSN      atomic.Uint64
	lastStartLSN    atomic.Uint64
	yieldAllRecords bool
	lastIterator    *sliceExternalLogIterator
}

type sliceExternalLogIterator struct {
	records []Record
	index   int
	closed  bool
}

func (it *sliceExternalLogIterator) Next() (Record, error) {
	if it.index >= len(it.records) {
		return Record{}, io.EOF
	}
	record := it.records[it.index]
	it.index++
	return record, nil
}

func (it *sliceExternalLogIterator) Close() error {
	it.closed = true
	return nil
}

func (stream *inMemoryExternalStream) applyPut(store *Engine, table, key string, payload []byte, lsn uint64) error {
	stream.records = append(stream.records, Record{
		Type:    RecordTypePut,
		LSN:     lsn,
		Table:   table,
		Key:     key,
		Payload: bytes.Clone(payload),
	})
	stream.durableLSN.Store(lsn)
	return store.ApplyPut(table, key, payload, lsn)
}

func (stream *inMemoryExternalStream) applyDelete(store *Engine, table, key string, lsn uint64) error {
	stream.records = append(stream.records, Record{
		Type:  RecordTypeDelete,
		LSN:   lsn,
		Table: table,
		Key:   key,
	})
	stream.durableLSN.Store(lsn)
	return store.ApplyDelete(table, key, lsn)
}

func (stream *inMemoryExternalStream) openReplay(startLSN uint64) (LogIterator, error) {
	stream.lastStartLSN.Store(startLSN)
	var selected []Record
	for _, record := range stream.records {
		if stream.yieldAllRecords || record.LSN >= startLSN {
			selected = append(selected, record)
		}
	}
	iterator := &sliceExternalLogIterator{records: selected}
	stream.lastIterator = iterator
	return iterator, nil
}

func (stream *inMemoryExternalStream) config() ExternalLogConfig {
	return ExternalLogConfig{
		DurableLSN: stream.durableLSN.Load,
		OpenReplay: stream.openReplay,
	}
}

func TestExternalLog_CrashRecoveryReplay(t *testing.T) {
	t.Run("inline-multiblock-oversize-and-deletes", func(t *testing.T) {
		var encryptionKey [32]byte
		copy(encryptionKey[:], "external-log-replay-test-key-32b")

		for _, mode := range []struct {
			name  string
			extra []Option
		}{
			{name: "unencrypted"},
			{name: "encrypted", extra: []Option{WithEncryptionKey(encryptionKey[:])}},
		} {
			t.Run(mode.name, func(t *testing.T) {
				memFS := NewMemFS()
				dir := "external_crash_replay_" + mode.name
				stream := &inMemoryExternalStream{}
				multiBlock := bytes.Repeat([]byte("m"), 6000)
				oversize := bytes.Repeat([]byte("o"), MaxMultiBlockCount*BlockUsableSize)

				baseOptions := append([]Option{WithFS(memFS), WithCompressionCodec(CodecNone)}, mode.extra...)
				store := openExternalStore(t, dir, stream.config(), baseOptions...)
				mustNoErrors(t, "writes before crash",
					stream.applyPut(store, "t", "k1", []byte("v1-old"), 10),
					stream.applyPut(store, "t", "kDel", []byte("delete-me"), 15),
					store.Checkpoint(),
					stream.applyPut(store, "t", "k1", []byte("v1-new"), 20),
					stream.applyPut(store, "t", "k2", []byte("v2"), 25),
					stream.applyPut(store, "t", "kMulti", multiBlock, 30),
					stream.applyPut(store, "t", "kOversize", oversize, 35),
					stream.applyDelete(store, "t", "kDel", 40),
				)

				// Snapshot before Close to simulate an unclean crash with unflushed dirty pages.
				crashedFS := cloneMemFS(memFS)
				mustNoErrors(t, "close original store", store.Close())

				// Remove any unreferenced/unflushed oversize files so replay proves it writes them.
				oversizeDir := filepath.Join(dir, "oversize")
				if entries, err := crashedFS.ReadDir(oversizeDir); err == nil {
					for _, entry := range entries {
						if strings.HasSuffix(entry.Name(), ".obj") {
							mustNoErrors(t, "remove oversize before replay", crashedFS.Remove(filepath.Join(oversizeDir, entry.Name())))
						}
					}
				}

				reopenOptions := append([]Option{WithFS(crashedFS), WithDir(dir), WithCompressionCodec(CodecNone), WithExternalLog(stream.config())}, mode.extra...)
				reopened, err := Open(reopenOptions...)
				if err != nil {
					t.Fatalf("reopen after crash: %v", err)
				}
				if stream.lastStartLSN.Load() != 10 {
					t.Fatalf("OpenReplay startLSN = %d, want 10", stream.lastStartLSN.Load())
				}
				if stream.lastIterator == nil || !stream.lastIterator.closed {
					t.Fatalf("expected external replay iterator to be closed")
				}
				if reopened.Position() != 40 || reopened.WALBytesWritten() != 0 {
					t.Fatalf("Position=%d WALBytesWritten=%d, want 40/0", reopened.Position(), reopened.WALBytesWritten())
				}
				if _, found, err := reopened.Get("t", "kDel"); err != nil || found {
					t.Fatalf("Get deleted kDel = (found=%v, err=%v)", found, err)
				}
				for key, want := range map[string][]byte{
					"k1":        []byte("v1-new"),
					"k2":        []byte("v2"),
					"kMulti":    multiBlock,
					"kOversize": oversize,
				} {
					if got, found, err := reopened.Get("t", key); err != nil || !found || !bytes.Equal(got, want) {
						t.Fatalf("Get %s = (found=%v, len=%d, err=%v)", key, found, len(got), err)
					}
				}
				if err := reopened.ApplyPut("t", "k3", []byte("v3"), 40); !errors.Is(err, ErrNonMonotonicLSN) {
					t.Fatalf("ApplyPut lsn=40 = %v, want ErrNonMonotonicLSN", err)
				}
				mustNoErrors(t, "post-recovery write and close",
					stream.applyPut(reopened, "t", "k3", []byte("v3"), 50),
					reopened.Close(),
				)
			})
		}
	})

	t.Run("superseded-pages", func(t *testing.T) {
		memFS := NewMemFS()
		dir := "external_crash_superseded"
		stream := &inMemoryExternalStream{}
		movedValue := bytes.Repeat([]byte("m"), 6000)
		otherValue := bytes.Repeat([]byte("x"), 6000)

		store := openExternalStore(t, dir, stream.config(), WithFS(memFS), WithCompressionCodec(CodecNone), WithNumPoolBlocks(3))
		mustNoErrors(t, "initial checkpoint",
			stream.applyPut(store, "t", "kStay", []byte("stay"), 5),
			stream.applyPut(store, "t", "kMove", []byte("old-inline"), 10),
			store.Checkpoint(),
		)
		// Move kMove from slotted page 1 to a new 2-block page, leaving page 1 dirty in memory.
		mustNoErrors(t, "move key", stream.applyPut(store, "t", "kMove", movedValue, 20))
		// Keep page 1 MRU so the next 2-block write evicts page 2 (LSN 20) while page 1 (LSN 10 on disk) stays dirty.
		if _, found, err := store.Get("t", "kStay"); err != nil || !found {
			t.Fatalf("Get kStay = (found=%v, err=%v)", found, err)
		}
		mustNoErrors(t, "trigger eviction of newer page", stream.applyPut(store, "t", "kOther", otherValue, 30))

		crashedFS := cloneMemFS(memFS)
		mustNoErrors(t, "close original store", store.Close())

		// Verify the crash snapshot genuinely has a superseded copy of kMove on disk.
		checkFS := cloneMemFS(crashedFS)
		heapFile, err := checkFS.Open(filepath.Join(dir, "heap.db"))
		if err != nil {
			t.Fatalf("open crashed heap.db: %v", err)
		}
		metaFile, err := checkFS.Open(filepath.Join(dir, "meta.db"))
		if err != nil {
			t.Fatalf("open crashed meta.db: %v", err)
		}
		var dbID [16]byte
		if _, err := metaFile.ReadAt(dbID[:], 16); err != nil {
			t.Fatalf("read dbID from meta.db: %v", err)
		}
		recoveryCheck, err := Recover(checkFS, heapFile, dir, filepath.Join(dir, "wal"), dbID, RecoveryOptions{ExternalLog: true, RecoveryStartLSN: 5})
		mustNoErrors(t, "close check files", heapFile.Close(), metaFile.Close())
		if err != nil {
			t.Fatalf("Recover precondition check: %v", err)
		}
		if len(recoveryCheck.SupersededPages[qualifyKey("t", "kMove")]) == 0 {
			t.Fatalf("expected superseded page entry for kMove in crash snapshot")
		}

		reopened, err := Open(WithFS(crashedFS), WithDir(dir), WithCompressionCodec(CodecNone), WithNumPoolBlocks(4), WithExternalLog(stream.config()))
		if err != nil {
			t.Fatalf("reopen with superseded page: %v", err)
		}
		if got, found, err := reopened.Get("t", "kMove"); err != nil || !found || !bytes.Equal(got, movedValue) {
			t.Fatalf("Get kMove = (found=%v, len=%d, err=%v)", found, len(got), err)
		}
		// Deleting kMove and reopening must not resurrect the stale copy from page 1.
		mustNoErrors(t, "delete moved key", stream.applyDelete(reopened, "t", "kMove", 40), reopened.Close())

		reopenedAgain, err := Open(WithFS(crashedFS), WithDir(dir), WithCompressionCodec(CodecNone), WithNumPoolBlocks(4), WithExternalLog(stream.config()))
		if err != nil {
			t.Fatalf("second reopen: %v", err)
		}
		if _, found, err := reopenedAgain.Get("t", "kMove"); err != nil || found {
			t.Fatalf("Get deleted kMove after reopen = (found=%v, err=%v), stale superseded page resurrected", found, err)
		}
		mustNoErrors(t, "close second reopen", reopenedAgain.Close())
	})

	t.Run("compacted-at-checkpoint-and-clean-reopen", func(t *testing.T) {
		// Unclean crash with log compacted at checkpoint boundary (MaxHeapLSN == recoveryStartLSN).
		memFS := NewMemFS()
		dir := "external_compacted_boundary"
		stream := &inMemoryExternalStream{}
		store := openExternalStore(t, dir, stream.config(), WithFS(memFS), WithCompressionCodec(CodecNone))
		mustNoErrors(t, "double checkpoint",
			stream.applyPut(store, "t", "k1", []byte("v1"), 10),
			store.Checkpoint(),
			store.Checkpoint(),
		)
		crashedFS := cloneMemFS(memFS)
		mustNoErrors(t, "close original", store.Close())

		stream.records = nil // Compacted through checkpoint boundary 10.
		reopened, err := Open(WithFS(crashedFS), WithDir(dir), WithCompressionCodec(CodecNone), WithExternalLog(stream.config()))
		if err != nil {
			t.Fatalf("reopen compacted-at-checkpoint store: %v", err)
		}
		if reopened.Position() != 10 || reopened.RecoveryPosition() != 10 {
			t.Fatalf("Position=%d RecoveryPosition=%d, want 10/10", reopened.Position(), reopened.RecoveryPosition())
		}
		if got, found, err := reopened.Get("t", "k1"); err != nil || !found || string(got) != "v1" {
			t.Fatalf("Get k1 = (found=%v, val=%q, err=%v)", found, got, err)
		}
		mustNoErrors(t, "close compacted reopen", reopened.Close())

		// Cleanly closed store with heap ahead of meta (single checkpoint in Close) and empty OpenReplay.
		cleanFS := NewMemFS()
		cleanDir := "external_clean_empty_replay"
		cleanStream := &inMemoryExternalStream{}
		cleanStore := openExternalStore(t, cleanDir, cleanStream.config(), WithFS(cleanFS), WithCompressionCodec(CodecNone))
		mustNoErrors(t, "clean writes and close",
			cleanStream.applyPut(cleanStore, "t", "k1", []byte("v1"), 10),
			cleanStream.applyPut(cleanStore, "t", "k2", []byte("v2"), 20),
			cleanStore.Close(),
		)
		cleanStream.records = nil
		reopenedClean, err := Open(WithFS(cleanFS), WithDir(cleanDir), WithCompressionCodec(CodecNone), WithExternalLog(cleanStream.config()))
		if err != nil {
			t.Fatalf("reopen cleanly closed store with empty replay: %v", err)
		}
		if reopenedClean.Position() != 20 {
			t.Fatalf("reopenedClean.Position() = %d, want 20", reopenedClean.Position())
		}
		mustNoErrors(t, "close clean reopen", reopenedClean.Close())
	})
}

func TestExternalLog_LostTailDetection(t *testing.T) {
	t.Run("heap-ahead-of-meta-truncated-stream", func(t *testing.T) {
		memFS := NewMemFS()
		dir := "external_lost_tail_heap"
		stream := &inMemoryExternalStream{}
		store := openExternalStore(t, dir, stream.config(), WithFS(memFS), WithCompressionCodec(CodecNone), WithNumPoolBlocks(2))
		mustNoErrors(t, "flush heap beyond meta",
			stream.applyPut(store, "t", "k1", bytes.Repeat([]byte("a"), 2500), 10),
			store.Checkpoint(),
			stream.applyPut(store, "t", "k2", bytes.Repeat([]byte("b"), 2500), 20),
			stream.applyPut(store, "t", "k3", bytes.Repeat([]byte("c"), 2500), 30),
			stream.applyPut(store, "t", "k4", bytes.Repeat([]byte("d"), 2500), 40),
		)
		crashedFS := cloneMemFS(memFS)
		mustNoErrors(t, "close original", store.Close())

		for _, testCase := range []struct {
			name       string
			durableLSN uint64
			records    []Record
		}{
			{name: "watermark-lags-heap", durableLSN: 15, records: stream.records},
			{name: "replay-truncated-below-heap", durableLSN: 40, records: stream.records[:1]},
			{name: "replay-empty-below-heap", durableLSN: 40, records: nil},
		} {
			t.Run(testCase.name, func(t *testing.T) {
				trackedFS := &openCountFS{FS: cloneMemFS(crashedFS)}
				candidate := &inMemoryExternalStream{records: testCase.records}
				candidate.durableLSN.Store(testCase.durableLSN)
				if _, err := Open(WithFS(trackedFS), WithDir(dir), WithCompressionCodec(CodecNone), WithExternalLog(candidate.config())); !errors.Is(err, ErrCorruptStore) {
					t.Fatalf("Open = %v, want ErrCorruptStore", err)
				}
				if openCount := trackedFS.openCount.Load(); openCount != 0 {
					t.Fatalf("leaked %d open file descriptors", openCount)
				}
			})
		}
	})

	t.Run("meta-ahead-of-heap-and-non-monotonic-replay", func(t *testing.T) {
		memFS := NewMemFS()
		dir := "external_lost_tail_meta"
		stream := &inMemoryExternalStream{}
		store := openExternalStore(t, dir, stream.config(), WithFS(memFS), WithCompressionCodec(CodecNone))
		mustNoErrors(t, "advance meta past heap",
			stream.applyPut(store, "t", "k1", []byte("v1"), 10),
			store.Checkpoint(),
			stream.applyDelete(store, "t", "missing", 30),
			store.Checkpoint(),
			store.Checkpoint(),
		)
		crashedFS := cloneMemFS(memFS)
		mustNoErrors(t, "close original", store.Close())

		// Watermark below meta.db recoveryStartLSN (30).
		trackedFS := &openCountFS{FS: cloneMemFS(crashedFS)}
		lagStream := &inMemoryExternalStream{records: stream.records[:1]}
		lagStream.durableLSN.Store(25)
		if _, err := Open(WithFS(trackedFS), WithDir(dir), WithCompressionCodec(CodecNone), WithExternalLog(lagStream.config())); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("Open with lagging watermark = %v, want ErrCorruptStore", err)
		}
		if openCount := trackedFS.openCount.Load(); openCount != 0 {
			t.Fatalf("leaked %d open file descriptors", openCount)
		}

		// Replay yields records starting before recoveryStartLSN and ends below 30.
		trackedFS = &openCountFS{FS: cloneMemFS(crashedFS)}
		shortStream := &inMemoryExternalStream{records: stream.records[:1], yieldAllRecords: true}
		shortStream.durableLSN.Store(30)
		if _, err := Open(WithFS(trackedFS), WithDir(dir), WithCompressionCodec(CodecNone), WithExternalLog(shortStream.config())); !errors.Is(err, ErrCorruptStore) {
			t.Fatalf("Open with short replay below recoveryStartLSN = %v, want ErrCorruptStore", err)
		}
		if openCount := trackedFS.openCount.Load(); openCount != 0 {
			t.Fatalf("leaked %d open file descriptors", openCount)
		}

		// Non-monotonic LSN and unsupported internal RecordTypePutPointer from external replay fail cleanly.
		for _, invalidCase := range []struct {
			name    string
			records []Record
		}{
			{
				name: "non-monotonic-lsn",
				records: []Record{
					{Type: RecordTypePut, LSN: 35, Table: "t", Key: "k2", Payload: []byte("v2")},
					{Type: RecordTypePut, LSN: 30, Table: "t", Key: "k3", Payload: []byte("v3")},
				},
			},
			{
				name: "unsupported-put-pointer",
				records: []Record{
					{Type: RecordTypePutPointer, LSN: 35, Table: "t", Key: "k2", Payload: []byte("ptr")},
				},
			},
		} {
			t.Run(invalidCase.name, func(t *testing.T) {
				trackedFS := &openCountFS{FS: cloneMemFS(crashedFS)}
				badStream := &inMemoryExternalStream{records: invalidCase.records}
				badStream.durableLSN.Store(35)
				if _, err := Open(WithFS(trackedFS), WithDir(dir), WithCompressionCodec(CodecNone), WithExternalLog(badStream.config())); !errors.Is(err, ErrCorruptStore) {
					t.Fatalf("Open = %v, want ErrCorruptStore", err)
				}
				if badStream.lastIterator == nil || !badStream.lastIterator.closed {
					t.Fatalf("expected invalid replay iterator to be closed")
				}
				if openCount := trackedFS.openCount.Load(); openCount != 0 {
					t.Fatalf("leaked %d open file descriptors", openCount)
				}
			})
		}
	})
}

func TestLog_UnifiedContract(t *testing.T) {
	t.Run("local-wal", func(t *testing.T) {
		var dbID [16]byte
		dbID[0] = 7
		wal, err := OpenWAL(NewMemFS(), "wal", dbID, 0, WALOptions{})
		if err != nil {
			t.Fatalf("OpenWAL: %v", err)
		}
		defer func() {
			if closeErr := wal.Close(); closeErr != nil {
				t.Errorf("wal.Close: %v", closeErr)
			}
		}()

		var log Log = wal
		if err := log.ValidateAppend(0, false); err != nil {
			t.Fatalf("ValidateAppend(0, false) = %v, want nil", err)
		}
		for _, lsn := range []uint64{0, 1} {
			if err := log.ValidateAppend(lsn, true); !errors.Is(err, ErrLocalWALMode) {
				t.Fatalf("ValidateAppend(%d, true) = %v, want ErrLocalWALMode", lsn, err)
			}
		}
		if _, err := log.AppendRecord(&Record{Type: RecordTypePut, LSN: 5, Key: "t\x00k", Payload: []byte("v")}); !errors.Is(err, ErrLocalWALMode) {
			t.Fatalf("AppendRecord(LSN=5) = %v, want ErrLocalWALMode", err)
		}
		lsn, err := log.AppendRecord(&Record{Type: RecordTypePut, Key: "t\x00k", Payload: []byte("v")})
		if err != nil || lsn != 1 {
			t.Fatalf("AppendRecord(LSN=0) = (%d, %v), want (1, nil)", lsn, err)
		}
		if err := log.Sync(); err != nil {
			t.Fatalf("Sync() = %v, want nil", err)
		}
		if log.DurableLSN() < lsn {
			t.Fatalf("DurableLSN() = %d, want >= %d", log.DurableLSN(), lsn)
		}
	})

	t.Run("external-log", func(t *testing.T) {
		var position atomic.Uint64
		var durable atomic.Uint64
		var log Log = newExternalLog(ExternalLogConfig{
			DurableLSN: durable.Load,
		}, position.Load, nil)

		if err := log.ValidateAppend(0, false); !errors.Is(err, ErrExternalLogMode) {
			t.Fatalf("ValidateAppend(0, false) = %v, want ErrExternalLogMode", err)
		}
		if err := log.ValidateAppend(0, true); !errors.Is(err, ErrNonMonotonicLSN) {
			t.Fatalf("ValidateAppend(0, true) = %v, want ErrNonMonotonicLSN", err)
		}
		if _, err := log.AppendRecord(&Record{Type: RecordTypePut, Key: "t\x00k"}); !errors.Is(err, ErrExternalLogMode) {
			t.Fatalf("AppendRecord(LSN=0) = %v, want ErrExternalLogMode", err)
		}
		lsn, err := log.AppendRecord(&Record{Type: RecordTypePut, LSN: 10, Key: "t\x00k"})
		if err != nil || lsn != 10 {
			t.Fatalf("AppendRecord(LSN=10) = (%d, %v), want (10, nil)", lsn, err)
		}
		position.Store(10)
		if _, err := log.AppendRecord(&Record{Type: RecordTypePut, LSN: 10, Key: "t\x00k"}); !errors.Is(err, ErrNonMonotonicLSN) {
			t.Fatalf("AppendRecord(stale LSN=10) = %v, want ErrNonMonotonicLSN", err)
		}
		if err := log.Sync(); !errors.Is(err, ErrExternalLogMode) {
			t.Fatalf("Sync() = %v, want ErrExternalLogMode", err)
		}
		if _, err := log.NewIterator(1, nil); !errors.Is(err, ErrExternalLogMode) {
			t.Fatalf("NewIterator with nil OpenReplay = %v, want ErrExternalLogMode", err)
		}
	})

	t.Run("engine-write-validation-and-oversize-unlink-non-blocking", func(t *testing.T) {
		localStore, err := Open(WithDir(t.TempDir()), WithCreate())
		if err != nil {
			t.Fatalf("Open local: %v", err)
		}
		if err := localStore.ApplyPut("t", "k", []byte("v"), 0); !errors.Is(err, ErrLocalWALMode) {
			t.Fatalf("local ApplyPut(lsn=0) = %v, want ErrLocalWALMode", err)
		}
		if err := localStore.ApplyDelete("t", "k", 0); !errors.Is(err, ErrLocalWALMode) {
			t.Fatalf("local ApplyDelete(lsn=0) = %v, want ErrLocalWALMode", err)
		}
		mustNoErrors(t, "close local", localStore.Close())

		dir := t.TempDir()
		var durable atomic.Uint64
		durable.Store(1)
		var waitCalls atomic.Int64
		store := openExternalStore(t, dir, ExternalLogConfig{
			DurableLSN: durable.Load,
			WaitDurable: func(uint64) error {
				waitCalls.Add(1)
				return errors.New("WaitDurable must not be called for oversize unlink")
			},
		}, WithQuarantine(QuarantineOptions{SweepInterval: -1}))
		t.Cleanup(func() {
			durable.Store(100)
			if closeErr := store.Close(); closeErr != nil {
				t.Errorf("Close: %v", closeErr)
			}
		})

		oversizeLength := MaxMultiBlockCount * BlockUsableSize
		oversizeDir := filepath.Join(dir, "oversize")

		// Invalid Put and stale ApplyPut must fail before writing any oversize file.
		if err := store.Put("t", "big", bytes.Repeat([]byte("x"), oversizeLength)); !errors.Is(err, ErrExternalLogMode) {
			t.Fatalf("Put oversize = %v, want ErrExternalLogMode", err)
		}
		if err := store.ApplyPut("t", "big", bytes.Repeat([]byte("a"), oversizeLength), 1); err != nil {
			t.Fatalf("ApplyPut v1: %v", err)
		}
		if err := store.ApplyPut("t", "big", bytes.Repeat([]byte("z"), oversizeLength), 1); !errors.Is(err, ErrNonMonotonicLSN) {
			t.Fatalf("stale ApplyPut oversize = %v, want ErrNonMonotonicLSN", err)
		}
		entries, err := os.ReadDir(oversizeDir)
		if err != nil || len(entries) != 1 {
			t.Fatalf("expected exactly 1 oversize file after rejected writes, got %d (err=%v)", len(entries), err)
		}

		// Overwriting oversize while DurableLSN < lsn must leave old file for quarantine without calling WaitDurable.
		if err := store.ApplyPut("t", "big", bytes.Repeat([]byte("b"), oversizeLength), 2); err != nil {
			t.Fatalf("ApplyPut v2: %v", err)
		}
		if waitCalls.Load() != 0 {
			t.Fatalf("WaitDurable called %d times during oversize overwrite, want 0", waitCalls.Load())
		}
		entries, err = os.ReadDir(oversizeDir)
		if err != nil || len(entries) != 2 {
			t.Fatalf("expected 2 oversize files (old retained for quarantine), got %d (err=%v)", len(entries), err)
		}
		if store.Err() != nil {
			t.Fatalf("store.Err() = %v, want nil", store.Err())
		}
	})

	t.Run("local-wal-lags-recovery-start-lsn", func(t *testing.T) {
		dir := t.TempDir()
		store, err := Open(
			WithDir(dir),
			WithCreate(),
			WithCompressionCodec(CodecNone),
			WithWALMaxSegmentSize(int64(WALBlockSize)),
		)
		if err != nil {
			t.Fatalf("Open local: %v", err)
		}
		if err := store.Put("t", "k1", bytes.Repeat([]byte("a"), 3000)); err != nil {
			t.Fatalf("Put k1: %v", err)
		}
		if err := store.Checkpoint(); err != nil {
			t.Fatalf("Checkpoint 1: %v", err)
		}

		walDir := filepath.Join(dir, "wal")
		segment1Path := filepath.Join(walDir, "00000000000000000001.wal")
		segment1Data, err := os.ReadFile(segment1Path)
		if err != nil {
			t.Fatalf("ReadFile segment 1: %v", err)
		}

		// Advance WAL and meta.db recoveryStartLSN to LSN 2 without dirtying any heap page
		// so recoveryStartLSN (2) > maxHeapLSN (1).
		if _, err := store.wal.AppendRecord(&Record{
			Type:    RecordTypePut,
			Key:     qualifyKey("t", "wal-only"),
			Payload: bytes.Repeat([]byte("b"), 3000),
		}); err != nil {
			t.Fatalf("AppendRecord LSN 2: %v", err)
		}
		mustNoErrors(t, "checkpoint and close", store.Checkpoint(), store.Close())

		// Simulate losing segment 2 while keeping segment 1 (maxWAL_LSN=1 == maxHeapLSN < recoveryStartLSN=2).
		walEntries, err := os.ReadDir(walDir)
		if err != nil {
			t.Fatalf("ReadDir wal: %v", err)
		}
		for _, entry := range walEntries {
			if strings.HasSuffix(entry.Name(), ".wal") {
				mustNoErrors(t, "remove wal segment", os.Remove(filepath.Join(walDir, entry.Name())))
			}
		}
		if err := os.WriteFile(segment1Path, segment1Data, StoreFileMode); err != nil {
			t.Fatalf("WriteFile restored segment 1: %v", err)
		}

		trackedFS := &openCountFS{FS: NewOSFS()}
		if _, err := Open(WithDir(dir), WithFS(trackedFS), WithCompressionCodec(CodecNone)); !errors.Is(err, ErrCorruptWAL) {
			t.Fatalf("Open with WAL below recoveryStartLSN = %v, want ErrCorruptWAL", err)
		}
		if openCount := trackedFS.openCount.Load(); openCount != 0 {
			t.Fatalf("leaked %d open file descriptors after WAL recoveryStartLSN mismatch", openCount)
		}
	})

	t.Run("local-wal-scan-error-closes-fd", func(t *testing.T) {
		dir := t.TempDir()
		store, err := Open(
			WithDir(dir),
			WithCreate(),
			WithCompressionCodec(CodecNone),
			WithWALMaxSegmentSize(int64(WALBlockSize)),
		)
		if err != nil {
			t.Fatalf("Open local: %v", err)
		}
		mustNoErrors(t, "write two segments",
			store.Put("t", "k1", bytes.Repeat([]byte("a"), 3000)),
			store.Put("t", "k2", bytes.Repeat([]byte("b"), 3000)),
			store.Sync(),
		)
		// Corrupt completed segment 1 after closing so scanLocalWAL hits ErrCorruptWAL mid-scan.
		mustNoErrors(t, "close store", store.Close())

		segment1Path := filepath.Join(dir, "wal", "00000000000000000001.wal")
		segment1Data, err := os.ReadFile(segment1Path)
		if err != nil {
			t.Fatalf("ReadFile segment 1: %v", err)
		}
		segment1Data[SegmentHeaderSize+RecordHeaderSize] ^= 0xff
		if err := os.WriteFile(segment1Path, segment1Data, StoreFileMode); err != nil {
			t.Fatalf("WriteFile corrupted segment 1: %v", err)
		}

		trackedFS := &openCountFS{FS: NewOSFS()}
		_, openErr := Open(WithDir(dir), WithFS(trackedFS), WithCompressionCodec(CodecNone))
		if !errors.Is(openErr, ErrCorruptWAL) || !strings.Contains(openErr.Error(), "error during WAL scan") {
			t.Fatalf("Open with corrupted completed WAL segment = %v, want WAL scan ErrCorruptWAL", openErr)
		}
		if openCount := trackedFS.openCount.Load(); openCount != 0 {
			t.Fatalf("leaked %d open file descriptors after WAL scan error", openCount)
		}
	})
}
