package limits

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestBucket(t *testing.T) {
	l := NewLimiter(Rule{PerMinute: 60, Burst: 3})
	now := time.Unix(1000, 0)
	for i := range 3 {
		if ok, _ := l.Allow("k", now); !ok {
			t.Fatalf("request %d refused inside burst", i)
		}
	}
	ok, wait := l.Allow("k", now)
	if ok {
		t.Fatal("allowed past burst")
	}
	if wait < 900*time.Millisecond || wait > 1100*time.Millisecond {
		t.Fatalf("retry after %v, want about 1s", wait)
	}
	if ok, _ := l.Allow("other", now); !ok {
		t.Fatal("keys are not independent")
	}
	if ok, _ := l.Allow("k", now.Add(time.Second)); !ok {
		t.Fatal("did not refill")
	}
}

func TestSweepDropsFullBuckets(t *testing.T) {
	l := NewLimiter(Rule{PerMinute: 60, Burst: 2})
	now := time.Unix(1000, 0)
	for i := range 100 {
		l.Allow(fmt.Sprint(i), now)
	}
	if l.Len() != 100 {
		t.Fatalf("len %d", l.Len())
	}
	l.Sweep(now.Add(time.Minute))
	if l.Len() != 0 {
		t.Fatalf("sweep left %d", l.Len())
	}
}

func TestBoundedKeys(t *testing.T) {
	l := NewLimiter(Rule{PerMinute: 1, Burst: 1})
	now := time.Unix(1000, 0)
	refused := 0
	for i := range maxKeys + 1000 {
		if ok, _ := l.Allow(fmt.Sprint(i), now); !ok {
			refused++
		}
	}
	if l.Len() > maxKeys {
		t.Fatalf("held %d keys, cap %d", l.Len(), maxKeys)
	}
	if refused == 0 {
		t.Fatal("never failed closed")
	}
}

func TestConcurrent(t *testing.T) {
	l := NewLimiter(Rule{PerMinute: 1, Burst: 50})
	now := time.Unix(1000, 0)
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := l.Allow("k", now); ok {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if allowed != 50 {
		t.Fatalf("allowed %d, want 50", allowed)
	}
}

func TestSet(t *testing.T) {
	if _, err := NewSet(map[string]Rule{"nope": {PerMinute: 1, Burst: 1}}); err == nil {
		t.Fatal("accepted unknown limit")
	}
	if _, err := NewSet(map[string]Rule{IPAuth: {PerMinute: 0, Burst: 1}}); err == nil {
		t.Fatal("accepted zero rate")
	}
	s, err := NewSet(map[string]Rule{IPAuth: {PerMinute: 1, Burst: 1}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.Allow(IPAuth, "a", now)
	if ok, _ := s.Allow(IPAuth, "a", now); ok {
		t.Fatal("override not applied")
	}
}

func TestPlans(t *testing.T) {
	p := DefaultPlans()
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	name, plan := p.For("")
	if name != "free" || plan.Devices != 3 {
		t.Fatalf("default: %s %+v", name, plan)
	}
	if name, _ := p.For("gone"); name != "free" {
		t.Fatal("unknown plan did not fall back to the default")
	}
	if name, _ := p.For("pro"); name != "pro" {
		t.Fatal("pro not found")
	}
	if !ReadOnly(3, plan) || ReadOnly(2, plan) {
		t.Fatal("read-only position wrong")
	}
	bad := Plans{Default: "x", ByName: map[string]Plan{"x": {Devices: 0}}}
	if bad.Validate() == nil {
		t.Fatal("accepted zero devices")
	}
	bad = Plans{Default: "default", ByName: map[string]Plan{"default": {Devices: 1}}}
	if bad.Validate() == nil {
		t.Fatal("accepted plan named default")
	}
}
