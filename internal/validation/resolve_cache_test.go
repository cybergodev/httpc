package validation

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// newStubbedCache builds a cache with an injected clock and a counting
// lookup returning one public IP for every host.
func newStubbedCache(t *testing.T, ttl time.Duration, max int) (*ResolveCache, *int, func(time.Time), func(context.Context, string) ([]net.IPAddr, error)) {
	t.Helper()
	c := NewResolveCache(ttl, max)
	calls := 0
	lookup := func(context.Context, string) ([]net.IPAddr, error) {
		calls++
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	return c, &calls, func(now time.Time) { c.now = func() time.Time { return now } }, lookup
}

// TestResolveCache_TTLAndHits pins the hit path: repeated Filtered calls for
// the same host (in any case spelling) resolve once and share the stored
// slice; expiry re-resolves.
func TestResolveCache_TTLAndHits(t *testing.T) {
	c, calls, setNow, lookup := newStubbedCache(t, time.Minute, 16)

	if _, err := c.Filtered(context.Background(), "Host.Example.com", nil, false, 0, lookup); err != nil {
		t.Fatalf("first lookup: %v", err)
	}
	allowed, err := c.Filtered(context.Background(), "Host.Example.com", nil, false, 0, lookup)
	if err != nil {
		t.Fatalf("hit lookup: %v", err)
	}
	if *calls != 1 {
		t.Errorf("lookups = %d, want 1 (exact key must hit)", *calls)
	}
	// A different spelling of the same DNS name is a DIFFERENT key: keys must
	// never be case-folded (Unicode ToLower aliases distinct DNS names —
	// e.g. "İ.example" onto "i.example" — sharing a security verdict).
	if _, err := c.Filtered(context.Background(), "host.example.com", nil, false, 0, lookup); err != nil {
		t.Fatalf("second spelling: %v", err)
	}
	if *calls != 2 {
		t.Errorf("lookups after alternate spelling = %d, want 2 (exact-key semantics)", *calls)
	}
	if len(allowed) != 1 || !allowed[0].Equal(net.ParseIP("93.184.216.34")) {
		t.Errorf("allowed = %v, want the stub's public IP", allowed)
	}

	// Expiry re-resolves.
	base := time.Now()
	setNow(base)
	if _, err := c.Filtered(context.Background(), "host.example.com", nil, false, 0, lookup); err != nil {
		t.Fatalf("within TTL: %v", err)
	}
	if *calls != 2 {
		t.Errorf("lookups within TTL = %d, want 2", *calls)
	}
	setNow(base.Add(2 * time.Minute))
	if _, err := c.Filtered(context.Background(), "host.example.com", nil, false, 0, lookup); err != nil {
		t.Fatalf("after TTL: %v", err)
	}
	if *calls != 3 {
		t.Errorf("lookups after expiry = %d, want 3", *calls)
	}
}

// TestResolveCache_ErrorNotCached pins the failure contract: DNS errors are
// never cached — the next call must resolve again (a transient resolver
// failure must not become a TTL-long outage).
func TestResolveCache_ErrorNotCached(t *testing.T) {
	c := NewResolveCache(time.Minute, 16)
	failing := func(context.Context, string) ([]net.IPAddr, error) {
		return nil, errors.New("resolver down")
	}
	if _, err := c.Filtered(context.Background(), "flaky.example.com", nil, false, 0, failing); err == nil {
		t.Fatal("resolver error must surface")
	}
	if len(c.entries) != 0 {
		t.Errorf("error stored in cache (%d entries), want none", len(c.entries))
	}
	ok := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	if _, err := c.Filtered(context.Background(), "flaky.example.com", nil, false, 0, ok); err != nil {
		t.Fatalf("recovery lookup: %v", err)
	}
}

// TestResolveCache_BlockedVerdictCached pins that an empty allowed set (a
// "blocked" verdict) is cached like any other verdict — it is exactly as
// reusable, and re-resolving blocked hosts defeats the point of the cache.
func TestResolveCache_BlockedVerdictCached(t *testing.T) {
	c, calls, _, _ := newStubbedCache(t, time.Minute, 16)
	// A lookup returning a loopback address (no exemptions) produces the
	// empty verdict.
	loopback := func(context.Context, string) ([]net.IPAddr, error) {
		(*calls)++
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
	}
	for range 2 {
		allowed, err := c.Filtered(context.Background(), "blocked.example.com", nil, false, 0, loopback)
		if err != nil {
			t.Fatalf("blocked lookup: %v", err)
		}
		if len(allowed) != 0 {
			t.Fatalf("allowed = %v, want empty (loopback blocked)", allowed)
		}
	}
	if *calls != 1 {
		t.Errorf("lookups = %d, want 1 (blocked verdict must be cached)", *calls)
	}
}

// TestResolveCache_ExemptPolicyKeying pins the exemption-set keying: a cache
// shared across differing exemption policies must not hand out the other
// policy's verdict, while equal-VALUED CIDR slices share one entry.
func TestResolveCache_ExemptPolicyKeying(t *testing.T) {
	c := NewResolveCache(time.Minute, 16)
	calls := 0
	privateLookup := func(context.Context, string) ([]net.IPAddr, error) {
		calls++
		return []net.IPAddr{{IP: net.ParseIP("10.0.0.5")}}, nil
	}
	_, exempt10, _ := net.ParseCIDR("10.0.0.0/8")

	// No exemptions: the private stub IP is blocked (empty allowed set).
	allowed, err := c.Filtered(context.Background(), "host.example.com", nil, false, 0, privateLookup)
	if err != nil {
		t.Fatalf("no-exempt lookup: %v", err)
	}
	if len(allowed) != 0 {
		t.Fatalf("no-exempt allowed = %v, want empty (blocked)", allowed)
	}

	// Exempting 10/8 must not reuse the no-exemption verdict.
	allowed, err = c.Filtered(context.Background(), "host.example.com", []*net.IPNet{exempt10}, false, 0, privateLookup)
	if err != nil {
		t.Fatalf("exempt lookup: %v", err)
	}
	if len(allowed) != 1 || !allowed[0].Equal(net.ParseIP("10.0.0.5")) {
		t.Fatalf("exempt allowed = %v, want the stub's private IP", allowed)
	}
	if calls != 2 {
		t.Errorf("lookups = %d, want 2 (policies must not share an entry)", calls)
	}

	// A distinct slice holding the same CIDR value shares the exempt policy's entry.
	_, other10, _ := net.ParseCIDR("10.0.0.0/8")
	if _, err := c.Filtered(context.Background(), "host.example.com", []*net.IPNet{other10}, false, 0, privateLookup); err != nil {
		t.Fatalf("equal-value exempt lookup: %v", err)
	}
	if calls != 2 {
		t.Errorf("lookups after equal-value policy = %d, want 2 (value-keyed sharing)", calls)
	}
}

// TestResolveCache_CapacityRefusesNew pins the bound: at capacity after
// expired-entry cleanup, new hosts are served uncached (fail-open) instead of
// evicting live verdicts.
func TestResolveCache_CapacityRefusesNew(t *testing.T) {
	c, calls, setNow, lookup := newStubbedCache(t, time.Minute, 2)

	base := time.Now()
	setNow(base)
	for _, host := range []string{"a.example.com", "b.example.com"} {
		if _, err := c.Filtered(context.Background(), host, nil, false, 0, lookup); err != nil {
			t.Fatalf("%s: %v", host, err)
		}
	}

	// Expire both, then fill with fresh entries: the expired ones must be
	// dropped rather than blocking admission.
	setNow(base.Add(2 * time.Minute))
	for _, host := range []string{"c.example.com", "d.example.com"} {
		if _, err := c.Filtered(context.Background(), host, nil, false, 0, lookup); err != nil {
			t.Fatalf("%s: %v", host, err)
		}
	}
	if len(c.entries) != 2 {
		t.Fatalf("entries = %d, want 2 after expired-eviction refill", len(c.entries))
	}

	// At capacity with live entries: a new host resolves but is not stored.
	before := *calls
	if _, err := c.Filtered(context.Background(), "e.example.com", nil, false, 0, lookup); err != nil {
		t.Fatalf("overflow lookup: %v", err)
	}
	if *calls != before+1 {
		t.Errorf("overflow host was served from cache, want a fresh lookup")
	}
	if len(c.entries) != 2 {
		t.Errorf("entries = %d, want 2 (overflow must not evict live verdicts)", len(c.entries))
	}
}

// TestResolveCache_SharedSliceReadOnly pins the callers' contract: the
// returned slice is the stored one (no copy per hit — that is the
// allocation win), so a misbehaving caller's mutation is visible across
// hits. Consumers must treat the slice as read-only; this test documents
// why.
func TestResolveCache_SharedSliceReadOnly(t *testing.T) {
	c, _, _, lookup := newStubbedCache(t, time.Minute, 16)
	first, err := c.Filtered(context.Background(), "shared.example.com", nil, false, 0, lookup)
	if err != nil {
		t.Fatalf("first lookup: %v", err)
	}
	first[0] = net.ParseIP("10.0.0.1") // a misbehaving caller

	second, err := c.Filtered(context.Background(), "shared.example.com", nil, false, 0, lookup)
	if err != nil {
		t.Fatalf("hit lookup: %v", err)
	}
	if !second[0].Equal(net.ParseIP("10.0.0.1")) {
		t.Error("hit did not share the stored slice (copy regression)")
	}
}
