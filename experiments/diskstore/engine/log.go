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
	"errors"
	"fmt"
	"io"
)

// ErrNotDurable reports that Log.SyncThrough reached an LSN that is not yet
// durable and cannot block until it becomes durable.
var ErrNotDurable = errors.New("log position is not yet durable")

// LogPosition identifies the start of a log record within a segment.
type LogPosition struct {
	// SegmentStartLSN is the starting LSN of the segment containing the record.
	SegmentStartLSN uint64
	// Offset is the byte offset of the record within the segment.
	Offset int64
}

// Log abstracts the append-only write-ahead log relied upon by the engine.
// Implementations preserve monotonically increasing LSN ordering.
type Log interface {
	io.Closer

	// AppendRecord appends a record to the log. If r.LSN is zero, the log assigns
	// the next monotonic 64-bit sequence number (LSN) and records it on r.LSN.
	// The assigned LSN is returned. Appending stages the record in the log buffer;
	// durability requires a subsequent sync covering the record's LSN.
	AppendRecord(r *Record) (uint64, error)

	// SyncThrough ensures that all records with LSN <= lsn are flushed and durable.
	// For this interface, durable means records survive process crashes and power loss;
	// for the WAL it is a local fsync. If lsn is already durable, SyncThrough returns
	// nil without blocking. The engine relies on this for the write-ahead rule: a heap
	// page with LSN P is never flushed to disk until the log confirms durability through P.
	SyncThrough(lsn uint64) error

	// Sync flushes all buffered records and makes them durable with an fsync.
	// When Sync returns, all appended records have been written and made durable
	// on storage (for the WAL, via a local fsync). Records survive process crashes,
	// operating system crashes, and node power loss. The engine calls Sync on
	// Engine.Sync when persistence is requested, and during checkpoints
	// to ensure earlier operations are durable before
	// truncating finished log segments.
	Sync() error

	// MaxLSN reports the highest LSN appended to the log.
	// The engine uses this during checkpoints to determine the redo start LSN
	// when no dirty pages lag in memory.
	MaxLSN() uint64

	// DurableLSN reports the maximum LSN confirmed durable on storage,
	// where all records at or below the returned LSN have been synced.
	DurableLSN() uint64

	// BytesWritten reports the cumulative bytes written to log storage since open.
	// The counter does not decrease when TruncateBefore removes older segments.
	BytesWritten() int64

	// NewIterator creates an iterator to read records forward in sequence starting
	// from startLSN. When startPosition is non-nil, the iterator begins directly at
	// that previously validated record boundary instead of scanning from the start
	// of the segment. The iterator yields records in increasing LSN order beginning
	// at or after startLSN. Unacknowledged torn writes in the active log tail are
	// treated as end-of-log (io.EOF), whereas corruption or unexpected gaps in earlier
	// completed segments return ErrCorruptWAL.
	NewIterator(startLSN uint64, startPosition *LogPosition) (LogIterator, error)

	// TruncateBefore drops completed log records or segments prior to oldestNeededLSN.
	// Records with LSN < oldestNeededLSN covered by a completed checkpoint may be
	// purged to reclaim space. Active log segments or records needed for recovery
	// (LSN >= oldestNeededLSN) are retained.
	TruncateBefore(oldestNeededLSN uint64) error
}

// LogIterator reads records sequentially forward from a log.
type LogIterator interface {
	io.Closer

	// Next reads the next valid record in sequence. Returns io.EOF when no further
	// records remain, or an error wrapping ErrCorruptWAL if unrecoverable corruption
	// or a gap is detected.
	Next() (Record, error)
}

// ExternalLogConfig configures external-log mode, where the caller owns the
// authoritative redo log and supplies a monotonic LSN with each mutation.
type ExternalLogConfig struct {
	// DurableLSN returns the highest LSN confirmed durable in the external log.
	// Open requires DurableLSN to be non-nil when external-log mode is enabled.
	DurableLSN func() uint64

	// WaitDurable blocks until the external log is durable through lsn.
	// When nil, SyncThrough returns ErrNotDurable whenever lsn exceeds DurableLSN().
	WaitDurable func(lsn uint64) error

	// OpenReplay opens a LogIterator yielding external log records starting at
	// startLSN in strictly increasing LSN order. External log records carry
	// RecordTypePut (with Table, Key, and uncompressed Payload) or RecordTypeDelete
	// (with Table and Key). Open requires OpenReplay when reopening an existing
	// store after an unclean shutdown, and uses it to replay tail records when non-nil.
	OpenReplay func(startLSN uint64) (LogIterator, error)
}

// externalLog adapts an external redo log's durability watermark and replay
// iterator to the Log interface without creating local WAL files.
//
// Invariant: SyncThrough returns nil only after DurableLSN reports a position
// at or beyond the requested LSN, so heap flushes and recovery-start updates
// never outrun durable external log history.
type externalLog struct {
	durableLSN  func() uint64
	waitDurable func(uint64) error
	openReplay  func(uint64) (LogIterator, error)
	maxLSN      func() uint64
}

var _ Log = (*externalLog)(nil)

func newExternalLog(config ExternalLogConfig, maxLSN func() uint64) *externalLog {
	return &externalLog{
		durableLSN:  config.DurableLSN,
		waitDurable: config.WaitDurable,
		openReplay:  config.OpenReplay,
		maxLSN:      maxLSN,
	}
}

func (l *externalLog) AppendRecord(*Record) (uint64, error) {
	return 0, ErrExternalLogMode
}

func (l *externalLog) SyncThrough(lsn uint64) error {
	if lsn == 0 {
		return nil
	}
	durable := l.durableLSN()
	if durable >= lsn {
		return nil
	}
	if l.waitDurable == nil {
		return fmt.Errorf("%w: requested LSN %d exceeds durable LSN %d", ErrNotDurable, lsn, durable)
	}
	if err := l.waitDurable(lsn); err != nil {
		return err
	}
	durable = l.durableLSN()
	if durable < lsn {
		return fmt.Errorf("%w: requested LSN %d exceeds durable LSN %d after wait", ErrNotDurable, lsn, durable)
	}
	return nil
}

func (l *externalLog) Sync() error { return nil }

func (l *externalLog) MaxLSN() uint64 { return l.maxLSN() }

func (l *externalLog) DurableLSN() uint64 { return l.durableLSN() }

func (l *externalLog) BytesWritten() int64 { return 0 }

func (l *externalLog) NewIterator(startLSN uint64, _ *LogPosition) (LogIterator, error) {
	if l.openReplay == nil {
		return nil, ErrExternalLogMode
	}
	iterator, err := l.openReplay(startLSN)
	if err != nil {
		return nil, err
	}
	if iterator == nil {
		return nil, errors.New("external OpenReplay returned a nil iterator")
	}
	return iterator, nil
}

func (l *externalLog) TruncateBefore(uint64) error { return nil }

func (l *externalLog) Close() error { return nil }
