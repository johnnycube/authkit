// Package ratelimit defines the rate limiting and failure counting ports authkit uses, with in-process implementations.
//
// Memory and MemoryFailures keep their state in the process, which is correct for a single replica. A deployment
// with several replicas passes shared implementations (for example backed by Redis or Postgres) through
// authkit.Deps, or each replica enforces its own limits.
package ratelimit

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/jellydator/ttlcache/v3"
	"github.com/sethvargo/go-limiter"
	"github.com/sethvargo/go-limiter/memorystore"
)

// Rule is a token bucket: Tokens requests per Interval.
type Rule struct {
	// Name separates the buckets of different rules for the same key.
	Name string
	// Tokens is the bucket size.
	Tokens uint64
	// Interval is the time in which the bucket refills completely.
	Interval time.Duration
}

// Limiter decides whether a request keyed by key may proceed under rule.
type Limiter interface {
	// Allow takes a token and reports whether the request may proceed and, if not, when to retry.
	Allow(ctx context.Context, rule Rule, key string) (bool, time.Duration, error)
}

// FailureCounter counts recent failures per key within a sliding window.
type FailureCounter interface {
	// Add records a failure that happened at at.
	Add(ctx context.Context, key string, at time.Time) error
	// Get returns the failures within the window and the time of the latest one.
	Get(ctx context.Context, key string) (Failures, error)
	// Reset forgets every failure of key, e.g. after a successful login.
	Reset(ctx context.Context, key string) error
}

// Failures is the state of one FailureCounter key.
type Failures struct {
	// Count is the number of failures within the window.
	Count int
	// Last is the time of the latest failure, zero without failures.
	Last time.Time
}

// Unlimited is a Limiter that always allows and a FailureCounter that never counts; for local development only.
type Unlimited struct{}

// Allow implements Limiter.
func (Unlimited) Allow(context.Context, Rule, string) (bool, time.Duration, error) {
	return true, 0, nil
}

// Add implements FailureCounter.
func (Unlimited) Add(context.Context, string, time.Time) error { return nil }

// Get implements FailureCounter.
func (Unlimited) Get(context.Context, string) (Failures, error) { return Failures{}, nil }

// Reset implements FailureCounter.
func (Unlimited) Reset(context.Context, string) error { return nil }

// Memory is an in-process Limiter for a single replica.
type Memory struct {
	mu     sync.Mutex
	stores map[string]limiter.Store
}

// NewMemory returns an in-process Limiter.
func NewMemory() *Memory {
	return &Memory{stores: map[string]limiter.Store{}}
}

// Allow implements Limiter.
func (m *Memory) Allow(ctx context.Context, rule Rule, key string) (bool, time.Duration, error) {
	s, err := m.store(rule)
	if err != nil {
		return false, 0, err
	}
	_, _, reset, ok, err := s.Take(ctx, key)
	if err != nil {
		return false, 0, err
	}
	if ok {
		return true, 0, nil
	}
	return false, time.Until(time.Unix(0, int64(reset))).Round(time.Second), nil // #nosec G115 -- reset is a UnixNano timestamp
}

func (m *Memory) store(rule Rule) (limiter.Store, error) {
	if rule.Tokens == 0 || rule.Interval <= 0 {
		return nil, fmt.Errorf("ratelimit: rule %q needs tokens and an interval", rule.Name)
	}
	id := fmt.Sprintf("%s/%d/%s", rule.Name, rule.Tokens, rule.Interval)
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.stores[id]; ok {
		return s, nil
	}
	s, err := memorystore.New(&memorystore.Config{Tokens: rule.Tokens, Interval: rule.Interval})
	if err != nil {
		return nil, err
	}
	m.stores[id] = s
	return s, nil
}

// Close stops the background sweepers.
func (m *Memory) Close(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.stores {
		if err := s.Close(ctx); err != nil {
			return err
		}
		delete(m.stores, id)
	}
	return nil
}

// MemoryFailures is an in-process FailureCounter whose counts expire after window.
type MemoryFailures struct {
	mu    sync.Mutex
	cache *ttlcache.Cache[string, Failures]
}

// NewMemoryFailures returns a FailureCounter with the given window.
func NewMemoryFailures(window time.Duration) *MemoryFailures {
	c := ttlcache.New(ttlcache.WithTTL[string, Failures](window), ttlcache.WithDisableTouchOnHit[string, Failures]())
	go c.Start()
	return &MemoryFailures{cache: c}
}

// Add implements FailureCounter; each failure restarts the window.
func (f *MemoryFailures) Add(_ context.Context, key string, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cur := Failures{}
	if it := f.cache.Get(key); it != nil {
		cur = it.Value()
	}
	cur.Count++
	if at.After(cur.Last) {
		cur.Last = at
	}
	f.cache.Set(key, cur, ttlcache.DefaultTTL)
	return nil
}

// Get implements FailureCounter.
func (f *MemoryFailures) Get(_ context.Context, key string) (Failures, error) {
	if it := f.cache.Get(key); it != nil {
		return it.Value(), nil
	}
	return Failures{}, nil
}

// Reset implements FailureCounter.
func (f *MemoryFailures) Reset(_ context.Context, key string) error {
	f.cache.Delete(key)
	return nil
}

// Close stops the expiry loop.
func (f *MemoryFailures) Close() { f.cache.Stop() }
