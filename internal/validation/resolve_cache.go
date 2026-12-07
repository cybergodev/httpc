package validation

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

// ResolveCache is an opt-in, bounded, TTL cache over the shared SSRF resolve-and-filter rule
// (ResolveFilteredIPs). It serves the two per-request VALIDATION layers
// (connection.validateProxiedTarget and the fingerprint adapter's preflightSSRF)
// whose DNS work is pure overhead when a client fires many requests at the same few hosts;
// the enforcing DIAL layers must never use it —
// they resolve fresh per connection,
// which keeps the resolve-once-dial-validated-IP anti-rebinding guarantee.
//
// Security semantics of a cached verdict: the allowed set is trusted for the TTL.
// A hostname that rebinds to a private address within the TTL window
// is not caught by these validation layers until the entry expires —
// the same residual every DNS cache carries (the DoH cache included),
// accepted deliberately when the user enables the cache. DNS errors are never cached:
// a transient resolver failure must not turn into a TTL-long outage.
type ResolveCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	max     int
	now     func() time.Time // injectable for tests
	entries map[string]resolveCacheEntry
}

// resolveCacheEntry holds a verdict. allowed is shared with callers read-only
// after store (every consumer treats the slice as immutable — ValidatedCandidates
// copies into its own candidates).
type resolveCacheEntry struct {
	expires time.Time
	allowed []net.IP
}

// NewResolveCache builds a cache with the given TTL and entry bound.
// Values ≤0 fall back to the defaults the public config layer documents (60s TTL, 1024 entries).
func NewResolveCache(ttl time.Duration, maxEntries int) *ResolveCache {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	if maxEntries <= 0 {
		maxEntries = 1024
	}
	return &ResolveCache{
		ttl:     ttl,
		max:     maxEntries,
		now:     time.Now,
		entries: make(map[string]resolveCacheEntry),
	}
}

// Filtered resolves host via the shared rule (same timeout derivation, nil lookup default,
// and filter set as ResolveFilteredIPs) and caches the allowed set for the TTL.
// Hit path returns the stored slice directly — no copy, one allocation saved per request.
// An empty allowed set is cached too (a "blocked" verdict is exactly as reusable); DNS errors are not.
// Keys are the host EXACTLY as received: DNS case-insensitivity (RFC 1035 §3.1) is ASCII-only,
// and Unicode case folding would alias distinct DNS names onto one verdict
// (e.g. U+0130 "İ.example" folds onto "i.example"), which on the enforcement layers is a security hole —
// mixed-case spellings just spend a second cache slot.
// blockBenchmark and the exemption set are folded into the key the same way:
// a cache shared across differing policies must not hand out the other
// policy's verdict. exemptNets joins by VALUE (IPNet.String renders each
// CIDR), so distinct slices holding the same CIDRs still share one verdict —
// correct, since the verdict depends only on the values; the common
// no-exemption case keeps the bare-host key and stays allocation-free.
//
// Concurrent first lookups for the same host may each resolve (no singleflight —
// provider calls here are cheap and the layers run one check per request);
// the last store wins and the verdicts are identical.
func (c *ResolveCache) Filtered(ctx context.Context, host string, exemptNets []*net.IPNet, blockBenchmark bool, dialTimeout time.Duration, lookup func(context.Context, string) ([]net.IPAddr, error)) ([]net.IP, error) {
	key := host
	var pol strings.Builder
	if blockBenchmark {
		pol.WriteString("\x00bb")
	}
	for _, n := range exemptNets {
		pol.WriteString("\x00")
		pol.WriteString(n.String())
	}
	if pol.Len() > 0 {
		pol.WriteString("\x00") // closing delimiter, unreachable via DNS names
		key = pol.String() + host
	}

	c.mu.Lock()
	if entry, ok := c.entries[key]; ok && c.now().Before(entry.expires) {
		c.mu.Unlock()
		return entry.allowed, nil
	}
	c.mu.Unlock()

	allowed, err := ResolveFilteredIPs(ctx, host, exemptNets, blockBenchmark, dialTimeout, lookup)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if len(c.entries) >= c.max {
		c.evictExpiredLocked()
	}
	// Still at capacity after dropping expired entries: refuse to cache
	// (fail-open to uncached resolution) rather than evicting live verdicts.
	if len(c.entries) < c.max {
		c.entries[key] = resolveCacheEntry{expires: c.now().Add(c.ttl), allowed: allowed}
	}
	c.mu.Unlock()

	return allowed, nil
}

// evictExpiredLocked drops expired entries. Caller holds mu.
func (c *ResolveCache) evictExpiredLocked() {
	now := c.now()
	for k, e := range c.entries {
		if !now.Before(e.expires) {
			delete(c.entries, k)
		}
	}
}
