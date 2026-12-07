package engine

import (
	"net/url"
	"strings"
	"sync"

	"github.com/cybergodev/httpc/internal/validation"
)

// urlCache is a bounded raw-URL→parsed-URL cache with plain FIFO eviction and
// no LRU accounting: tracking recency would cost a touch per hit on this hot
// path, and the eviction order barely matters because hot URLs are typically
// re-inserted soon after eviction anyway.
//
// SECURITY: the cache key is the RAW URL string. URLs containing credentials
// or sensitive query parameter values are detected before insertion and never
// cached at all (parsed fresh per call — see getInternal), so credentials
// cannot persist in memory and two URLs differing only in a sensitive value
// (?token=A vs ?token=B) can never share an entry. An earlier design used a
// sanitized key with sensitive values redacted; it was removed precisely
// because redacted keys merged such URLs, sending request B with request A's
// credentials. Callers always receive a clone of the cached entry to prevent
// mutation.
type urlCache struct {
	mu      sync.RWMutex
	entries map[string]*url.URL // Raw URL string -> parsed URL (sensitive URLs are never inserted)
	keys    []string            // Insertion order for FIFO eviction (hits do not refresh position)
	maxSize int
}

// globalURLCache is the shared URL cache for all engine.Client instances.
// All clients share a single cache (max 1024 entries), so one client's
// URLs may evict another's. This is an intentional trade-off: URL parsing
// is expensive and most workloads benefit from cross-client reuse.
var globalURLCache = &urlCache{
	entries: make(map[string]*url.URL, 256),
	keys:    make([]string, 0, 256),
	maxSize: 1024,
}

// hasSensitiveContent returns true if the raw URL string contains credentials,
// a fragment, or sensitive query parameters that must not be cached.
func hasSensitiveContent(rawURL string) bool {
	// '@' in the URL indicates user:pass credentials before the host
	if strings.IndexByte(rawURL, '@') >= 0 {
		return true
	}
	// A fragment can carry credentials (OAuth implicit grants put bearer
	// tokens in #access_token=…): parse fresh per call, never cache — the
	// same gate the security validator's URL cache applies.
	if strings.IndexByte(rawURL, '#') >= 0 {
		return true
	}
	// Only check query parameters if present
	if _, query, ok := strings.Cut(rawURL, "?"); ok {
		return validation.HasSensitiveQueryParams(query)
	}
	return false
}

// Get retrieves a parsed URL from cache or parses and caches it.
// SECURITY: URLs containing credentials or sensitive query parameters are parsed fresh on every call,
// and never cached or shared between lookups.
// Returns a cloned URL to ensure cached entries remain immutable.
func (c *urlCache) Get(rawURL string) (*url.URL, error) {
	return c.getInternal(rawURL, true)
}

// GetReadOnly retrieves a parsed URL from cache without cloning.
// The caller MUST NOT modify the returned URL — it is shared across goroutines.
// Returns a reference to the cached entry on cache hit;
// on cache miss, the newly parsed URL is stored and the same reference is returned
// (no clone needed since the caller is the first and only holder at that point).
func (c *urlCache) GetReadOnly(rawURL string) (*url.URL, error) {
	return c.getInternal(rawURL, false)
}

// getInternal is the shared implementation for Get and GetReadOnly.
// When clone is true, the returned URL is deep-copied to prevent mutation
// of cached entries. When false, the cached pointer is returned directly
// (read-only contract enforced at call site).
//
// The entries map is consulted under RLock BEFORE url.Parse: a hit costs one
// map lookup and skips both the parse and the sensitive-content scan (only
// non-sensitive URLs are ever inserted, so a hit implies non-sensitive). A
// URL evicted between two lookups simply misses and re-parses — equivalent
// to a cache miss. An earlier version kept a second, parallel "raw" map over
// the same keys to serve post-eviction lookups; it was removed as a
// key-for-key mirror of entries whose only effect was an extra write-lock
// acquisition on every hit.
func (c *urlCache) getInternal(rawURL string, clone bool) (*url.URL, error) {
	// Fast path: check the cache before paying for url.Parse.
	c.mu.RLock()
	if cached, ok := c.entries[rawURL]; ok {
		c.mu.RUnlock()
		if clone {
			return cloneURL(cached), nil
		}
		return cached, nil
	}
	c.mu.RUnlock()

	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	parsed.User = nil

	// SECURITY: URLs carrying credentials or sensitive query parameters are
	// never shared or stored. A redacted key would merge URLs that differ
	// only in the value of a sensitive parameter (?token=A vs ?token=B), and
	// returning one URL's parse for the other would send request B with
	// request A's credentials. Parse fresh and cache nothing — url.Parse is
	// cheap next to a round trip.
	if hasSensitiveContent(rawURL) {
		return parsed, nil
	}

	// Slow path: cache the parsed URL
	c.mu.Lock()
	defer c.mu.Unlock()

	// Double-check after acquiring write lock
	if cached, ok := c.entries[rawURL]; ok {
		if clone {
			return cloneURL(cached), nil
		}
		return cached, nil
	}

	// SECURITY: Evict oldest entry if cache is full
	c.evictOldest()

	c.entries[rawURL] = parsed
	c.keys = append(c.keys, rawURL)

	if clone {
		return cloneURL(parsed), nil
	}
	return parsed, nil
}

// evictOldest removes the oldest entry when the cache is full.
// Must be called with c.mu held for writing.
func (c *urlCache) evictOldest() {
	if len(c.entries) < c.maxSize || len(c.keys) == 0 {
		return
	}
	oldestKey := c.keys[0]
	delete(c.entries, oldestKey)
	c.keys = c.keys[1:]
	if cap(c.keys) > len(c.keys)*2 {
		newKeys := make([]string, len(c.keys), len(c.keys)*2)
		copy(newKeys, c.keys)
		c.keys = newKeys
	}
}

// cloneURL creates a deep copy of a URL
// to ensure cached entries remain immutable.
// Allocates directly rather than using sync.Pool — pooled objects
// were never returned, causing unbounded memory growth.
func cloneURL(u *url.URL) *url.URL {
	if u == nil {
		return nil
	}
	return &url.URL{
		Scheme:      u.Scheme,
		Opaque:      u.Opaque,
		Host:        u.Host,
		Path:        u.Path,
		RawPath:     u.RawPath,
		OmitHost:    u.OmitHost,
		ForceQuery:  u.ForceQuery,
		RawQuery:    u.RawQuery,
		Fragment:    u.Fragment,
		RawFragment: u.RawFragment,
	}
}

// clear removes all entries from the cache
func (c *urlCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = make(map[string]*url.URL, 256)
	c.keys = make([]string, 0, 256)
}

// size returns the current number of cached entries
func (c *urlCache) size() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}
