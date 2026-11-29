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

package filterlang

import (
	"errors"
	"fmt"
)

// Default resource limits for constant initialization and per-request evaluation.
const (
	DefaultMaxInitSteps      = 50_000
	DefaultMaxInitAllocBytes = 256 << 10
	DefaultMaxSteps          = 10_000
	DefaultMaxCallDepth      = 32
	DefaultMaxRangeLen       = 1_024
	DefaultMaxCollectionLen  = 1_024
	DefaultMaxStringBytes    = 16 << 10
	DefaultMaxAllocBytes     = 64 << 10

	scanBytesPerStep = 64
	listHeaderBytes  = 24
	valueSlotBytes   = 16
	dictHeaderBytes  = 32
	dictEntryBytes   = 48
)

var (
	// ErrBudgetExceeded reports that evaluation exceeded a step, call-depth, range, size, or allocation cap.
	ErrBudgetExceeded = errors.New("budget exceeded")
	// ErrDivisionByZero reports integer floor division or modulo by zero.
	ErrDivisionByZero = errors.New("division by zero")
	// ErrIntegerOverflow reports a signed 64-bit integer arithmetic overflow.
	ErrIntegerOverflow = errors.New("integer overflow")
)

// EvalError describes a runtime failure during evaluation at a source span.
type EvalError struct {
	Span    Span
	Err     error
	Message string
}

func (e *EvalError) Error() string {
	if e.Span.IsValid() {
		return fmt.Sprintf("%s: %s", e.Span, e.Message)
	}
	return e.Message
}

func (e *EvalError) Unwrap() error { return e.Err }

// InitLimits bounds top-level constant initialization.
// Zero or negative fields use the corresponding Default* constants.
type InitLimits struct {
	MaxInitSteps      int
	MaxInitAllocBytes int
	MaxCollectionLen  int
	MaxStringBytes    int
}

// EvalLimits bounds per-request function evaluation.
// Zero or negative fields use the corresponding Default* constants.
type EvalLimits struct {
	MaxSteps             int
	MaxCallDepth         int
	MaxRangeLen          int
	MaxCollectionLen     int
	MaxStringBytes       int
	MaxAllocBytes        int
	AllowedRedirectHosts []string
}

// Budget tracks and enforces step, call-depth, size, and allocation caps.
//
// Invariant: callers check and charge Budget before allocating strings or
// composite collections so oversized allocations abort before hitting the heap.
type Budget struct {
	maxSteps, stepsUsed           int
	maxCallDepth, callDepth       int
	maxRangeLen                   int
	maxCollectionLen              int
	maxStringBytes                int
	maxAllocBytes, allocBytesUsed int
	allowedRedirectHosts          map[string]struct{}
}

func newBudget(maxSteps, maxCallDepth, maxRangeLen, maxCollectionLen, maxStringBytes, maxAllocBytes int) *Budget {
	return &Budget{
		maxSteps:         positiveOrDefault(maxSteps, DefaultMaxSteps),
		maxCallDepth:     positiveOrDefault(maxCallDepth, DefaultMaxCallDepth),
		maxRangeLen:      positiveOrDefault(maxRangeLen, DefaultMaxRangeLen),
		maxCollectionLen: positiveOrDefault(maxCollectionLen, DefaultMaxCollectionLen),
		maxStringBytes:   positiveOrDefault(maxStringBytes, DefaultMaxStringBytes),
		maxAllocBytes:    positiveOrDefault(maxAllocBytes, DefaultMaxAllocBytes),
	}
}

func positiveOrDefault(value, fallback int) int {
	if value <= 0 {
		return fallback
	}
	return value
}

// ChargeStep charges one execution step against the step budget.
func (b *Budget) ChargeStep() error { return b.ChargeSteps(1) }

// ChargeSteps charges count execution steps against the step budget.
func (b *Budget) ChargeSteps(count int) error {
	if count < 0 || count > b.maxSteps-b.stepsUsed {
		return fmt.Errorf("%w: step limit of %d exceeded", ErrBudgetExceeded, b.maxSteps)
	}
	b.stepsUsed += count
	return nil
}

// ChargeScanBytes charges 1 step per 64 bytes scanned, with a minimum of 1 step.
func (b *Budget) ChargeScanBytes(byteCount int) error {
	if byteCount < 0 {
		return fmt.Errorf("%w: step limit of %d exceeded", ErrBudgetExceeded, b.maxSteps)
	}
	steps := 1
	if byteCount > scanBytesPerStep {
		steps = 1 + (byteCount-1)/scanBytesPerStep
	}
	return b.ChargeSteps(steps)
}

// ChargeAlloc charges bytes against the cumulative allocation budget.
func (b *Budget) ChargeAlloc(bytes int) error {
	if bytes < 0 || bytes > b.maxAllocBytes-b.allocBytesUsed {
		return fmt.Errorf("%w: allocation limit of %d bytes exceeded", ErrBudgetExceeded, b.maxAllocBytes)
	}
	b.allocBytesUsed += bytes
	return nil
}

// CheckStringBytes verifies that byteCount does not exceed MaxStringBytes.
func (b *Budget) CheckStringBytes(byteCount int) error {
	if byteCount < 0 || byteCount > b.maxStringBytes {
		return fmt.Errorf("%w: string length %d bytes exceeds limit of %d bytes", ErrBudgetExceeded, byteCount, b.maxStringBytes)
	}
	return nil
}

// AllocString verifies MaxStringBytes and charges byteCount to the allocation budget.
func (b *Budget) AllocString(byteCount int) error {
	if err := b.CheckStringBytes(byteCount); err != nil {
		return err
	}
	return b.ChargeAlloc(byteCount)
}

func (b *Budget) checkCollectionLen(length int) error {
	if length < 0 || length > b.maxCollectionLen {
		return fmt.Errorf("%w: collection length %d exceeds limit of %d", ErrBudgetExceeded, length, b.maxCollectionLen)
	}
	return nil
}

func (b *Budget) chargeCollectionAlloc(headerBytes, entryBytes, length int) error {
	if err := b.checkCollectionLen(length); err != nil {
		return err
	}
	remaining := b.maxAllocBytes - b.allocBytesUsed
	if headerBytes > remaining || length > (remaining-headerBytes)/entryBytes {
		return fmt.Errorf("%w: allocation limit of %d bytes exceeded", ErrBudgetExceeded, b.maxAllocBytes)
	}
	return b.ChargeAlloc(headerBytes + length*entryBytes)
}

// AllocList verifies MaxCollectionLen and charges list storage to the allocation budget.
func (b *Budget) AllocList(length int) error {
	return b.chargeCollectionAlloc(listHeaderBytes, valueSlotBytes, length)
}

// AllocDict verifies MaxCollectionLen and charges dict storage to the allocation budget.
func (b *Budget) AllocDict(length int) error {
	return b.chargeCollectionAlloc(dictHeaderBytes, dictEntryBytes, length)
}
