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
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type gatedLog struct {
	Log
	durableLSN    atomic.Uint64
	maxLSN        atomic.Uint64
	mu            sync.Mutex
	onSyncThrough func(uint64)
}

func (g *gatedLog) setOnSyncThrough(fn func(uint64)) {
	g.mu.Lock()
	g.onSyncThrough = fn
	g.mu.Unlock()
}

func (g *gatedLog) MaxLSN() uint64 {
	if g.Log != nil {
		return g.Log.MaxLSN()
	}
	return g.maxLSN.Load()
}

func (g *gatedLog) DurableLSN() uint64 { return g.durableLSN.Load() }

func (g *gatedLog) SyncThrough(lsn uint64) error {
	g.mu.Lock()
	hook := g.onSyncThrough
	g.mu.Unlock()
	if hook != nil {
		hook(lsn)
	}
	if lsn > g.durableLSN.Load() {
		return ErrNotDurable
	}
	if g.Log != nil {
		return g.Log.SyncThrough(lsn)
	}
	return nil
}

func (g *gatedLog) Sync() error {
	if g.Log != nil {
		return g.Log.Sync()
	}
	return nil
}

func (g *gatedLog) TruncateBefore(lsn uint64) error {
	if g.Log != nil {
		return g.Log.TruncateBefore(lsn)
	}
	return nil
}

func newGatedTestPool(t *testing.T, log *gatedLog, onFailure func(error)) (*BlockPool, *BuddyAllocator, File, File) {
	t.Helper()
	filesystem := NewMemFS()
	heapFile, err := filesystem.Create("heap.db")
	if err != nil {
		t.Fatalf("create heap.db: %v", err)
	}
	metaFile, err := filesystem.Create("meta.db")
	if err != nil {
		t.Fatalf("create meta.db: %v", err)
	}
	buddy := NewBuddyAllocator(512)
	pool := NewBlockPool(heapFile, log, buddy, [16]byte{1}, BlockPoolOptions{
		NumPoolBlocks: 8,
		OnFailure:     onFailure,
	})
	t.Cleanup(func() {
		log.durableLSN.Store(^uint64(0))
		for _, closeErr := range []error{pool.Close(), heapFile.Close(), metaFile.Close()} {
			if closeErr != nil {
				t.Errorf("cleanup close: %v", closeErr)
			}
		}
	})
	return pool, buddy, heapFile, metaFile
}

func TestBlockPool_ErrNotDurableFlushAndIdleSweep(t *testing.T) {
	log := &gatedLog{}
	log.durableLSN.Store(5)
	var failCount atomic.Int32
	pool, buddy, _, _ := newGatedTestPool(t, log, func(error) { failCount.Add(1) })

	handle, err := pool.AllocateNewPage(1, 1, 10)
	if err != nil {
		t.Fatalf("AllocateNewPage: %v", err)
	}
	pool.mu.Lock()
	handle.Desc.DirtyTime = time.Now().Add(-2 * time.Minute)
	pool.mu.Unlock()
	handle.Unpin()

	// Idle sweep must ignore transient ErrNotDurable without failing the pool.
	pool.sweepIdleDirtyPages()
	if failCount.Load() != 0 || buddy.AllocatedCount() != 0 {
		t.Fatalf("after idle sweep: failCount=%d allocated=%d, want 0/0", failCount.Load(), buddy.AllocatedCount())
	}

	// Simulate a concurrent writer advancing DirtyLSN while the flush is in flight.
	log.setOnSyncThrough(func(uint64) { pool.MarkDirty(1, 20) })
	if err := pool.FlushPage(1); !errors.Is(err, ErrNotDurable) {
		t.Fatalf("FlushPage error = %v, want ErrNotDurable", err)
	}
	if failCount.Load() != 0 || buddy.AllocatedCount() != 0 {
		t.Fatalf("after ErrNotDurable flush: failCount=%d allocated=%d, want 0/0", failCount.Load(), buddy.AllocatedCount())
	}
	pool.mu.Lock()
	descriptor := pool.pageTable[1]
	if !descriptor.Dirty || descriptor.DirtyLSN != 10 || descriptor.PhysicalBlock != NoBlock {
		pool.mu.Unlock()
		t.Fatalf("after ErrNotDurable: dirty=%v dirtyLSN=%d physicalBlock=%d, want true/10/NoBlock", descriptor.Dirty, descriptor.DirtyLSN, descriptor.PhysicalBlock)
	}
	pool.mu.Unlock()

	log.setOnSyncThrough(nil)
	log.durableLSN.Store(20)
	if err := pool.FlushPage(1); err != nil {
		t.Fatalf("retry FlushPage: %v", err)
	}
	pool.mu.Lock()
	if descriptor.Dirty || descriptor.DirtyLSN != 0 || descriptor.PhysicalBlock == NoBlock {
		pool.mu.Unlock()
		t.Fatalf("after retry flush: dirty=%v dirtyLSN=%d physicalBlock=%d", descriptor.Dirty, descriptor.DirtyLSN, descriptor.PhysicalBlock)
	}
	pool.mu.Unlock()
}

func TestBlockPool_ErrNotDurableReclaimFailureIsFatal(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(WithDir(dir), WithCreate(), WithNumPoolBlocks(2), WithCompressionCodec(CodecNone))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	if err := store.Put("t", "k1", bytes.Repeat([]byte("a"), 2500)); err != nil {
		t.Fatalf("Put k1: %v", err)
	}

	gated := &gatedLog{Log: store.wal}
	gated.durableLSN.Store(0)
	// Stop backgroundIdleSweep before replacing bp.wal so no goroutine reads bp.wal concurrently.
	stopBackgroundSweep(store.bp)
	store.bp.SetOnFailure(nil)
	store.bp.wal = gated
	store.cp.wal = gated
	t.Cleanup(func() {
		gated.setOnSyncThrough(nil)
		gated.durableLSN.Store(^uint64(0))
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("store.Close: %v", closeErr)
		}
	})

	// Corrupt reclamation by freeing the newly allocated batch block before SyncThrough returns ErrNotDurable.
	gated.setOnSyncThrough(func(uint64) {
		store.buddy.mu.Lock()
		var allocated []uint64
		for block := range store.buddy.allocated {
			allocated = append(allocated, block)
		}
		store.buddy.mu.Unlock()
		for _, block := range allocated {
			if freeErr := store.buddy.Free(block); freeErr != nil {
				t.Errorf("buddy.Free(%d): %v", block, freeErr)
			}
		}
	})

	err = store.Checkpoint()
	if err == nil {
		t.Fatalf("Checkpoint succeeded, want fatal error")
	}
	if errors.Is(err, ErrNotDurable) {
		t.Fatalf("reclamation failure must not match ErrNotDurable: %v", err)
	}
	if !errors.Is(err, ErrFailed) || !errors.Is(store.Err(), ErrFailed) {
		t.Fatalf("expected engine to enter failed state on reclamation failure: err=%v store.Err()=%v", err, store.Err())
	}
}

func stopBackgroundSweep(pool *BlockPool) {
	close(pool.bgStop)
	<-pool.bgDone
	pool.bgStop = make(chan struct{})
	pool.bgDone = make(chan struct{})
	close(pool.bgDone)
}

func TestCheckpointer_SyncThroughGatesMetaAdvance(t *testing.T) {
	log := &gatedLog{}
	log.maxLSN.Store(10)
	log.durableLSN.Store(5)
	pool, _, heapFile, metaFile := newGatedTestPool(t, log, nil)

	checkpointer := NewCheckpointer(pool, heapFile, log, metaFile, 0, 1)
	if err := checkpointer.Checkpoint(); !errors.Is(err, ErrNotDurable) {
		t.Fatalf("Checkpoint error = %v, want ErrNotDurable", err)
	}
	if got := checkpointer.RecoveryStartLSN(); got != 0 {
		t.Fatalf("RecoveryStartLSN = %d after ErrNotDurable, want 0", got)
	}

	log.durableLSN.Store(10)
	if err := checkpointer.Checkpoint(); err != nil {
		t.Fatalf("Checkpoint after durable: %v", err)
	}
	if got := checkpointer.RecoveryStartLSN(); got != 10 {
		t.Fatalf("RecoveryStartLSN = %d, want 10", got)
	}
}

func TestEngine_ErrNotDurableAndPositions(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(WithDir(dir), WithCreate(), WithNumPoolBlocks(2), WithCompressionCodec(CodecNone))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if store.Position() != 0 || store.RecoveryPosition() != 0 {
		t.Fatalf("initial Position=%d RecoveryPosition=%d, want 0/0", store.Position(), store.RecoveryPosition())
	}

	value1 := bytes.Repeat([]byte("a"), 2500)
	if err := store.Put("t", "k1", value1); err != nil {
		t.Fatalf("Put k1: %v", err)
	}
	if err := store.Put("t", "k2", bytes.Repeat([]byte("b"), 1800)); err != nil {
		t.Fatalf("Put k2: %v", err)
	}
	if store.Position() != 2 || store.RecoveryPosition() != 0 {
		t.Fatalf("after puts: Position=%d RecoveryPosition=%d, want 2/0", store.Position(), store.RecoveryPosition())
	}
	for i := 0; i < 2; i++ {
		if err := store.Checkpoint(); err != nil {
			t.Fatalf("Checkpoint %d: %v", i+1, err)
		}
	}
	if store.RecoveryPosition() != 2 {
		t.Fatalf("RecoveryPosition = %d, want 2", store.RecoveryPosition())
	}

	// Evict page 1 (k1) and leave both pool slots dirty at LSN 3 and 4.
	if err := store.Put("t", "k3", bytes.Repeat([]byte("c"), 2500)); err != nil {
		t.Fatalf("Put k3: %v", err)
	}
	if err := store.Put("t", "k2", bytes.Repeat([]byte("d"), 1800)); err != nil {
		t.Fatalf("Put k2 update: %v", err)
	}

	gated := &gatedLog{Log: store.wal}
	gated.durableLSN.Store(2)
	// Stop backgroundIdleSweep before replacing bp.wal so no goroutine reads bp.wal concurrently.
	stopBackgroundSweep(store.bp)
	store.bp.wal = gated
	store.cp.wal = gated

	if err := store.Checkpoint(); !errors.Is(err, ErrNotDurable) {
		t.Fatalf("Checkpoint error = %v, want ErrNotDurable", err)
	}
	if _, _, err := store.Get("t", "k1"); !errors.Is(err, ErrNotDurable) {
		t.Fatalf("Get error = %v, want ErrNotDurable", err)
	}
	if err := store.Scan("t", func(string, []byte) error { return nil }); !errors.Is(err, ErrNotDurable) {
		t.Fatalf("Scan error = %v, want ErrNotDurable", err)
	}
	if err := store.Err(); err != nil {
		t.Fatalf("engine failed on ErrNotDurable: %v", err)
	}

	gated.durableLSN.Store(100)
	gotValue, found, err := store.Get("t", "k1")
	if err != nil || !found || !bytes.Equal(gotValue, value1) {
		t.Fatalf("Get k1 after durable = (%v, %v, len=%d)", err, found, len(gotValue))
	}
	if err := store.Delete("t", "k3"); err != nil {
		t.Fatalf("Delete k3: %v", err)
	}
	for i := 0; i < 2; i++ {
		if err := store.Checkpoint(); err != nil {
			t.Fatalf("final Checkpoint %d: %v", i+1, err)
		}
	}
	if store.Position() != 5 || store.RecoveryPosition() != 5 {
		t.Fatalf("before close: Position=%d RecoveryPosition=%d, want 5/5", store.Position(), store.RecoveryPosition())
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := Open(WithDir(dir), WithNumPoolBlocks(2), WithCompressionCodec(CodecNone))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := reopened.Close(); closeErr != nil {
			t.Errorf("reopened.Close: %v", closeErr)
		}
	})
	if reopened.Position() != 5 || reopened.RecoveryPosition() != 5 {
		t.Fatalf("after reopen: Position=%d RecoveryPosition=%d, want 5/5", reopened.Position(), reopened.RecoveryPosition())
	}
}
