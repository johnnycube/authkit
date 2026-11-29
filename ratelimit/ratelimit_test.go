package ratelimit

import (
	"context"
	"testing"
	"time"
)

func TestMemoryAllow(t *testing.T) {
	ctx := context.Background()
	m := NewMemory()
	defer func() { _ = m.Close(ctx) }()
	rule := Rule{Name: "t", Tokens: 2, Interval: time.Minute}
	for i := range 2 {
		ok, _, err := m.Allow(ctx, rule, "k")
		if err != nil || !ok {
			t.Fatalf("request %d denied: %v", i, err)
		}
	}
	ok, retry, err := m.Allow(ctx, rule, "k")
	if err != nil || ok {
		t.Fatalf("third request allowed: %v", err)
	}
	if retry <= 0 || retry > time.Minute {
		t.Fatalf("retry %v", retry)
	}
	if ok, _, _ := m.Allow(ctx, rule, "other"); !ok {
		t.Fatal("other key denied")
	}
	if _, _, err := m.Allow(ctx, Rule{Name: "bad"}, "k"); err == nil {
		t.Fatal("zero rule accepted")
	}
}

func TestMemoryFailures(t *testing.T) {
	ctx := context.Background()
	f := NewMemoryFailures(50 * time.Millisecond)
	defer f.Close()
	t0 := time.Unix(1000, 0)
	for i := range 3 {
		_ = f.Add(ctx, "k", t0.Add(time.Duration(i)*time.Second))
	}
	_ = f.Add(ctx, "k", t0) // out of order: Last keeps the latest
	if got, _ := f.Get(ctx, "k"); got.Count != 4 || !got.Last.Equal(t0.Add(2*time.Second)) {
		t.Fatalf("got %+v", got)
	}
	_ = f.Reset(ctx, "k")
	if got, _ := f.Get(ctx, "k"); got.Count != 0 {
		t.Fatalf("count after reset %d", got.Count)
	}
	_ = f.Add(ctx, "k", t0)
	time.Sleep(120 * time.Millisecond)
	if got, _ := f.Get(ctx, "k"); got.Count != 0 {
		t.Fatalf("count after window %d", got.Count)
	}
}

func TestUnlimited(t *testing.T) {
	ctx := context.Background()
	var u Unlimited
	for range 100 {
		if ok, _, err := u.Allow(ctx, Rule{Name: "x", Tokens: 1, Interval: time.Hour}, "k"); !ok || err != nil {
			t.Fatal("denied")
		}
		if err := u.Add(ctx, "k", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := u.Get(ctx, "k"); err != nil || got.Count != 0 {
		t.Fatalf("got %+v %v", got, err)
	}
	if err := u.Reset(ctx, "k"); err != nil {
		t.Fatal(err)
	}
}
