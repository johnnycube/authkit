package ratelimit_test

import (
	"context"
	"fmt"
	"time"

	"github.com/johnnycube/authkit/ratelimit"
)

// Memory is a token bucket per rule and key, for a single replica.
func ExampleMemory() {
	ctx := context.Background()
	limiter := ratelimit.NewMemory()
	defer func() { _ = limiter.Close(ctx) }()

	rule := ratelimit.Rule{Name: "contact", Tokens: 2, Interval: time.Minute}
	for range 3 {
		ok, _, _ := limiter.Allow(ctx, rule, "198.51.100.7")
		fmt.Println(ok)
	}
	// Output:
	// true
	// true
	// false
}

// MemoryFailures counts failures per key within a sliding window.
func ExampleMemoryFailures() {
	ctx := context.Background()
	failures := ratelimit.NewMemoryFailures(15 * time.Minute)
	defer failures.Close()

	_ = failures.Add(ctx, "login:alice@example.com", time.Now())
	_ = failures.Add(ctx, "login:alice@example.com", time.Now())
	f, _ := failures.Get(ctx, "login:alice@example.com")
	fmt.Println(f.Count)
	// Output: 2
}
