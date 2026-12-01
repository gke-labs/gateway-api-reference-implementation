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

package controller

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestWorkqueueRunner(t *testing.T) {
	startRunner := func(t *testing.T, runner *workqueueRunner[string]) (context.CancelFunc, <-chan struct{}) {
		ctx, cancel := context.WithCancel(t.Context())
		exited := make(chan struct{})
		go func() {
			defer close(exited)
			runner.Run(ctx)
		}()
		t.Cleanup(func() {
			cancel()
			<-exited
		})
		return cancel, exited
	}
	wait := func(t *testing.T, keys <-chan string) string {
		t.Helper()
		select {
		case key := <-keys:
			return key
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for reconciled key")
			return ""
		}
	}

	t.Run("serializes_buffers_and_retries", func(t *testing.T) {
		var inFlight, attempts atomic.Int32
		done := make(chan string, 8)
		runner := newWorkqueueRunner(func(ctx context.Context, key string) error {
			if inFlight.Add(1) != 1 {
				t.Errorf("concurrent reconcile for key %q", key)
			}
			defer inFlight.Add(-1)
			if key == "a" && attempts.Add(1) < 3 {
				return errors.New("transient")
			}
			done <- key
			return nil
		}, 5*time.Millisecond, 20*time.Millisecond)

		runner.Enqueue("a")
		runner.Enqueue("a")
		runner.Enqueue("b")
		startRunner(t, runner)

		seen := map[string]bool{wait(t, done): true, wait(t, done): true}
		if !seen["a"] || !seen["b"] || attempts.Load() != 3 {
			t.Fatalf("got seen=%v attempts=%d, want a+b with 3 attempts", seen, attempts.Load())
		}
		runner.Enqueue("a")
		if got := wait(t, done); got != "a" {
			t.Fatalf("expected re-enqueued key a, got %q", got)
		}
	})

	t.Run("shuts_down_and_restarts", func(t *testing.T) {
		attempted := make(chan string, 8)
		runner := newWorkqueueRunner(func(ctx context.Context, key string) error {
			attempted <- key
			if key == "retry" {
				return errors.New("transient")
			}
			return nil
		}, 10*time.Millisecond, 50*time.Millisecond)

		cancel1, exited1 := startRunner(t, runner)
		runner.Enqueue("retry")
		wait(t, attempted)
		cancel1()
		<-exited1
		for len(attempted) > 0 {
			<-attempted
		}

		// Enqueue while stopped; an already-cancelled Run preserves buffered keys.
		cancelledCtx, cancelDone := context.WithCancel(t.Context())
		cancelDone()
		runner.Enqueue("after-restart")
		runner.Run(cancelledCtx)

		startRunner(t, runner)
		if got := wait(t, attempted); got != "after-restart" {
			t.Fatalf("expected after-restart, got %q", got)
		}
	})
}
