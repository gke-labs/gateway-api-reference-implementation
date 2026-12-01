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
	"sync"
	"time"

	"github.com/go-logr/logr"
	"k8s.io/client-go/util/workqueue"
)

// workqueueRunner drives a single-worker rate-limited workqueue around a
// reconcile function.
//
// Concurrency invariants:
//   - At most one Run call may be active at a time; concurrent calls return an
//     error without allocating a queue, and running stays true until Run exits
//     after any in-flight reconcile returns.
//   - Only the goroutine executing Run invokes reconcile, so reconcile calls
//     execute sequentially.
//   - Run allocates a fresh workqueue and shuts it down when ctx ends, so
//     callers can call Run again after a previous run exits.
//   - Enqueue buffers keys in pending while no Run is active, so calling
//     Enqueue before Run neither drops keys nor leaks a workqueue goroutine.
type workqueueRunner[K comparable] struct {
	mu             sync.Mutex // guards running, queue, and pending
	running        bool
	queue          workqueue.TypedRateLimitingInterface[K]
	pending        map[K]struct{}
	reconcile      func(ctx context.Context, key K) error
	initialBackoff time.Duration
	maxBackoff     time.Duration
}

func newWorkqueueRunner[K comparable](reconcile func(ctx context.Context, key K) error, initialBackoff, maxBackoff time.Duration) *workqueueRunner[K] {
	return &workqueueRunner[K]{
		reconcile:      reconcile,
		initialBackoff: initialBackoff,
		maxBackoff:     maxBackoff,
	}
}

// Enqueue schedules key for reconciliation, buffering it until the next Run if inactive.
func (r *workqueueRunner[K]) Enqueue(key K) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.queue != nil {
		r.queue.Add(key)
		return
	}
	if r.pending == nil {
		r.pending = make(map[K]struct{})
	}
	r.pending[key] = struct{}{}
}

// Run drains buffered keys and reconciles keys sequentially until ctx ends.
// It returns an error if another Run is already active.
func (r *workqueueRunner[K]) Run(ctx context.Context) error {
	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return errors.New("workqueue runner is already running")
	}
	if ctx.Err() != nil {
		r.mu.Unlock()
		return nil
	}
	r.running = true
	r.mu.Unlock()

	defer func() {
		r.mu.Lock()
		r.running = false
		r.mu.Unlock()
	}()

	rateLimiter := workqueue.NewTypedItemExponentialFailureRateLimiter[K](r.initialBackoff, r.maxBackoff)
	queue := workqueue.NewTypedRateLimitingQueue[K](rateLimiter)

	r.mu.Lock()
	r.queue = queue
	for key := range r.pending {
		queue.Add(key)
	}
	r.pending = nil
	r.mu.Unlock()

	var shutdownOnce sync.Once
	shutdown := func() {
		shutdownOnce.Do(func() {
			r.mu.Lock()
			if r.queue == queue {
				r.queue = nil
			}
			r.mu.Unlock()
			queue.ShutDown()
		})
	}
	stop := context.AfterFunc(ctx, shutdown)
	defer shutdown()
	defer stop()

	for {
		key, shuttingDown := queue.Get()
		if shuttingDown {
			return nil
		}
		r.processItem(ctx, queue, key)
	}
}

func (r *workqueueRunner[K]) processItem(ctx context.Context, queue workqueue.TypedRateLimitingInterface[K], key K) {
	defer queue.Done(key)
	if ctx.Err() != nil {
		return
	}
	if err := r.reconcile(ctx, key); err != nil {
		if ctx.Err() != nil {
			return
		}
		if queue.NumRequeues(key) == 0 {
			logr.FromContextOrDiscard(ctx).Info("reconcile failed; scheduling retry", "key", key, "error", err)
		}
		queue.AddRateLimited(key)
		return
	}
	queue.Forget(key)
}
