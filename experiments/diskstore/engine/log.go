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

	// ValidateAppend checks whether this log accepts a mutation in the requested
	// LSN mode before the engine prepares payloads or oversize files.
	// When callerAssigned is false, the log must assign the LSN (local WAL mode;
	// external logs return ErrExternalLogMode). When callerAssigned is true,
	// the caller supplies lsn (external-log mode; local WAL returns ErrLocalWALMode,
	// and non-monotonic or zero lsn returns ErrNonMonotonicLSN).
	ValidateAppend(lsn uint64, callerAssigned bool) error

	// AppendRecord records a mutation in the log and returns its LSN.
	// Local WAL implementations require r.LSN == 0 (returning ErrLocalWALMode
	// otherwise), assign the next monotonic LSN onto r.LSN, and stage the record
	// in the log buffer. External log implementations require a monotonic non-zero
	// r.LSN (returning ErrExternalLogMode if zero or ErrNonMonotonicLSN if not
	// greater than MaxLSN) and return r.LSN without writing local WAL files.
	AppendRecord(r *Record) (uint64, error)

	// SyncThrough ensures that all records with LSN <= lsn are flushed and durable.
	// For this interface, durable means records survive process crashes and power loss;
	// for the WAL it is a local fsync. If lsn is already durable, SyncThrough returns
	// nil without blocking. The engine relies on this for the write-ahead rule: a heap
	// page with LSN P is never flushed to disk until the log confirms durability through P.
	SyncThrough(lsn uint64) error

	// Sync flushes all buffered records and makes them durable with an fsync.
	// When Sync returns, all appended records have been written and made durable
	// on storage (for the WAL, via a local fsync). Logs whose durability is driven
	// externally return ErrExternalLogMode.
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
	// of the segment. Implementations may still yield records with LSN < startLSN
	// in increasing LSN order (for example, external logs that replay from an earlier
	// offset) so Engine.replay can observe the highest LSN for tail-coverage checks
	// before skipping them; all records with LSN >= startLSN are yielded as normalized
	// engine records (qualified Key, codec-framed Payload or oversize pointer). Logs
	// without a configured replay iterator return ErrExternalLogMode. Unacknowledged
	// torn writes in the active log tail are treated as end-of-log (io.EOF), whereas
	// corruption or unexpected gaps in earlier completed segments return ErrCorruptWAL.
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

// logRecoveryState holds log metadata discovered during recovery before opening the active Log.
type logRecoveryState struct {
	maxLSN            uint64
	redoStartPosition *LogPosition
}

// logOpener abstracts the open and recovery lifecycle of a Log implementation so
// Engine.Open executes a single linear flow for both local WAL and external logs.
type logOpener interface {
	ValidateOptions() error
	ValidateReopen(closedCleanly bool) error
	PrepareRecovery(fs FS, storeDir string) error
	VerifyRecovery(fs FS, storeDir string, dbID [16]byte, redoStartLSN, maxHeapLSN, recoveryStartLSN uint64) (logRecoveryState, error)
	Open(s *Engine, initialLSN uint64) (Log, error)
}

func newLogOpener(options Options) logOpener {
	if options.ExternalLog != nil {
		return &externalLogOpener{config: *options.ExternalLog}
	}
	return &localWALOpener{
		maxSegmentSize: options.WALMaxSegmentSize,
		clock:          options.Clock,
		quarantine:     options.Quarantine,
		encryptionKey:  options.EncryptionKey,
	}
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

type externalLogOpener struct {
	config ExternalLogConfig
}

var _ logOpener = (*externalLogOpener)(nil)

func (o *externalLogOpener) ValidateOptions() error {
	if o.config.DurableLSN == nil {
		return errors.New("external log DurableLSN callback is required")
	}
	return nil
}

func (o *externalLogOpener) ValidateReopen(closedCleanly bool) error {
	if !closedCleanly && o.config.OpenReplay == nil {
		return errors.New("external log OpenReplay callback is required to reopen after an unclean shutdown")
	}
	return nil
}

func (o *externalLogOpener) PrepareRecovery(FS, string) error { return nil }

func (o *externalLogOpener) VerifyRecovery(_ FS, _ string, _ [16]byte, _, maxHeapLSN, recoveryStartLSN uint64) (logRecoveryState, error) {
	requiredLSN := max(maxHeapLSN, recoveryStartLSN)
	durableLSN := o.config.DurableLSN()
	if durableLSN < requiredLSN {
		return logRecoveryState{}, fmt.Errorf("%w: external log durable LSN %d lags behind store LSN %d", ErrCorruptStore, durableLSN, requiredLSN)
	}
	return logRecoveryState{}, nil
}

func (o *externalLogOpener) Open(s *Engine, _ uint64) (Log, error) {
	return newExternalLog(o.config, s.Position, s.compress), nil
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
	compress    func([]byte) ([]byte, error)
}

var _ Log = (*externalLog)(nil)

func newExternalLog(config ExternalLogConfig, maxLSN func() uint64, compress func([]byte) ([]byte, error)) *externalLog {
	return &externalLog{
		durableLSN:  config.DurableLSN,
		waitDurable: config.WaitDurable,
		openReplay:  config.OpenReplay,
		maxLSN:      maxLSN,
		compress:    compress,
	}
}

func (l *externalLog) ValidateAppend(lsn uint64, callerAssigned bool) error {
	if !callerAssigned {
		return ErrExternalLogMode
	}
	if lsn == 0 || lsn <= l.maxLSN() {
		return ErrNonMonotonicLSN
	}
	return nil
}

func (l *externalLog) AppendRecord(r *Record) (uint64, error) {
	if err := l.ValidateAppend(r.LSN, r.LSN != 0); err != nil {
		return 0, err
	}
	return r.LSN, nil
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

func (l *externalLog) Sync() error { return ErrExternalLogMode }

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
	return &externalReplayIterator{
		inner:    iterator,
		startLSN: startLSN,
		compress: l.compress,
	}, nil
}

func (l *externalLog) TruncateBefore(uint64) error { return nil }

func (l *externalLog) Close() error { return nil }

// externalReplayIterator normalizes logical external-log records into engine-internal
// records (validated monotonic LSNs, qualified keys, and codec-framed payloads) so
// Engine.replay consumes local WAL and external logs through a single code path.
// Records with LSN < startLSN are still yielded after monotonic-LSN validation
// without key qualification or payload compression so Engine.replay can observe
// their LSN for tail-coverage verification and skip applying them.
type externalReplayIterator struct {
	inner    LogIterator
	startLSN uint64
	lastLSN  uint64
	compress func([]byte) ([]byte, error)
}

var _ LogIterator = (*externalReplayIterator)(nil)

func (it *externalReplayIterator) Next() (Record, error) {
	record, err := it.inner.Next()
	if err != nil {
		return Record{}, err
	}
	if record.LSN == 0 || record.LSN <= it.lastLSN {
		return Record{}, fmt.Errorf("%w: non-monotonic external log LSN %d after %d", ErrCorruptStore, record.LSN, it.lastLSN)
	}
	it.lastLSN = record.LSN
	if record.LSN < it.startLSN {
		return record, nil
	}
	if record.Type != RecordTypePut && record.Type != RecordTypeDelete {
		return Record{}, fmt.Errorf("%w: unsupported external record type %d at LSN %d", ErrCorruptStore, record.Type, record.LSN)
	}
	record.Key = qualifyKey(record.Table, record.Key)
	record.Table = ""
	if record.Type == RecordTypePut {
		if len(record.Key) > 65535 {
			return Record{}, ErrObjectOversize
		}
		if it.compress != nil {
			storedPayload, err := it.compress(record.Payload)
			if err != nil {
				return Record{}, err
			}
			record.Payload = storedPayload
		}
	}
	return record, nil
}

func (it *externalReplayIterator) Close() error {
	return it.inner.Close()
}
