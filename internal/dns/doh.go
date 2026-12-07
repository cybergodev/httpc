// Package dns provides DNS-over-HTTPS resolution with caching support
// for the httpc library.
package dns

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cybergodev/httpc/internal/validation"
)

// Compile-time interface check for io.Closer
var _ io.Closer = (*DoHResolver)(nil)

// DoHResolver provides DNS-over-HTTPS resolution
type DoHResolver struct {
	client    *http.Client
	providers []*dohProvider
	cache     sync.Map
	cacheTTL  atomic.Int64 // Thread-safe cache TTL (stored as nanoseconds)
	cacheSize atomic.Int64 // O(1) cache size tracking
	closed    atomic.Bool  // Prevents double-close and operations after close

	// inflight coalesces concurrent network lookups for the same host into a
	// single provider round-trip, preventing a cache-stampede (thundering herd).
	inflight inflightMap

	// failClosed makes lookupViaProviders return the providers' joined error
	// instead of running the system-resolver fallback. Set once via
	// SetFailClosed before the first LookupIPAddr; read atomically.
	failClosed atomic.Bool

	// warnWriter receives the one-time system-fallback warning; a nil pointer
	// means os.Stderr. Swappable per resolver (SetFallbackWarnWriter) so tests
	// capture the warning from a buffer.
	warnWriter atomic.Pointer[io.Writer]

	// fallbackWarnOnce fires the degradation warning exactly once per resolver
	// lifetime, no matter how many hosts degrade.
	fallbackWarnOnce sync.Once
}

// SetFailClosed switches the resolver to fail-closed semantics: when every
// DoH provider fails, lookups return the providers' joined errors instead of
// falling back to the system resolver. Call before the first LookupIPAddr;
// the flag is read atomically, but flipping it under live traffic changes
// semantics mid-stream and is not supported.
func (r *DoHResolver) SetFailClosed(v bool) { r.failClosed.Store(v) }

// FailClosed reports the current fail-closed flag (wiring tests).
func (r *DoHResolver) FailClosed() bool { return r.failClosed.Load() }

// SetFallbackWarnWriter overrides the writer for the one-time
// system-resolver-fallback warning. Default os.Stderr; a nil writer restores
// the default.
func (r *DoHResolver) SetFallbackWarnWriter(w io.Writer) {
	if w == nil {
		r.warnWriter.Store(nil)
		return
	}
	r.warnWriter.Store(&w)
}

// dohProvider represents a DNS-over-HTTPS service provider with a URL template and priority.
type dohProvider struct {
	Name     string
	Template string // URL template with {name} placeholder
	// Priority controls query order: lower values are tried first.
	// NewDoHResolver sorts providers by this field.
	Priority int

	// Pre-computed template parts for fast URL building (set by NewDoHResolver)
	urlPrefix string // portion before {name}
	urlMiddle string // portion between {name} and {type}
	urlSuffix string // portion after {type}
	hasTypePH bool   // template contains {type} placeholder
	// badTemplate marks a template whose {name} placeholder count is not
	// exactly one. Such a template cannot carry the host (a missing {name}
	// would append the host to the whole template; a second one would leak
	// the placeholder into the URL), so lookups fail fast against it and
	// the provider loop falls through to the next provider.
	badTemplate bool
}

// cacheEntry holds cached DNS resolution results
type cacheEntry struct {
	IPs     []net.IPAddr
	Expires time.Time
}

// call represents a single in-flight DoH lookup shared by concurrent waiters.
type call struct {
	ips  []net.IPAddr
	err  error
	done chan struct{} // closed once ips/err are published
}

// inflightMap deduplicates concurrent lookups for the same host
// (singleflight-style), so a stampede of cache misses collapses into one
// network round-trip. Implemented with the standard library — no x/sync dep.
type inflightMap struct {
	mu sync.Mutex
	m  map[string]*call
}

// Security constants for DoH
const (
	// maxDoHResponseSize limits the maximum size of a DoH response to prevent
	// memory exhaustion attacks from malicious DNS servers
	maxDoHResponseSize = 64 * 1024 // 64KB - DNS responses should never be this large

	// maxDoHCacheSize limits the number of cached DNS entries to prevent
	// unbounded memory growth
	maxDoHCacheSize = 1000
)

// defaultDoHProviders returns common DoH providers.
// Templates use {name} for hostname and {type} for record type (A/AAAA).
func defaultDoHProviders() []*dohProvider {
	return []*dohProvider{
		{
			Name:     "cloudflare",
			Template: "https://1.1.1.1/dns-query?name={name}&type={type}",
			Priority: 1,
		},
		{
			Name:     "google",
			Template: "https://dns.google/resolve?name={name}&type={type}",
			Priority: 2,
		},
		{
			Name:     "ali",
			Template: "https://dns.alidns.com/resolve?name={name}&type={type}",
			Priority: 3,
		},
	}
}

// NewDoHResolver creates a new DoH resolver. Passing nil or an empty
// providers slice selects defaultDoHProviders(); custom providers can only
// be supplied within this package (the dohProvider type is unexported).
func NewDoHResolver(providers []*dohProvider, cacheTTL time.Duration) *DoHResolver {
	if len(providers) == 0 {
		providers = defaultDoHProviders()
	}
	// A NEGATIVE TTL is a constructor misuse (the public config layer rejects
	// it, but this internal boundary must not trust that): every entry would
	// expire immediately and evictions would spin on each admission. Treat any
	// non-positive value as "use the default", matching NewResolveCache.
	if cacheTTL <= 0 {
		cacheTTL = 5 * time.Minute
	}

	// Defensive copy: callers may reuse or share the provided dohProvider
	// structs. The template pre-split below writes resolver-internal fields
	// (urlPrefix/urlMiddle/urlSuffix) onto each provider, so operate on owned
	// copies to avoid mutating the caller's input or aliasing across resolvers.
	// Nil elements are skipped — this constructor runs outside every recover
	// net, and a nil deref here would crash the process; an all-nil slice
	// falls back to the defaults, matching the documented empty-slice contract.
	owned := make([]*dohProvider, 0, len(providers))
	for _, p := range providers {
		if p == nil {
			continue
		}
		cp := *p
		owned = append(owned, &cp)
	}
	if len(owned) == 0 {
		owned = defaultDoHProviders()
	}

	// Query in Priority order (lower value = tried first) regardless of the
	// order providers were passed in — previously the field was silently
	// ignored and lookupViaProviders used slice order.
	slices.SortStableFunc(owned, func(a, b *dohProvider) int {
		return cmp.Compare(a.Priority, b.Priority)
	})

	r := &DoHResolver{
		client: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DialContext: (&net.Dialer{
					Timeout:   5 * time.Second,
					KeepAlive: 30 * time.Second,
				}).DialContext,
				MaxIdleConns:       10,
				IdleConnTimeout:    30 * time.Second,
				DisableCompression: true,
				DisableKeepAlives:  false,
				ForceAttemptHTTP2:  true,
			},
		},
		providers: owned,
	}
	r.cacheTTL.Store(int64(cacheTTL))

	// Pre-split URL templates for fast URL building
	for i := range r.providers {
		p := r.providers[i]
		// SplitN/strings.Replace handle the FIRST {name} occurrence only, so
		// a template without exactly one {name} would silently build a wrong
		// request URL. Flag it here; lookupRecordType rejects it up front.
		p.badTemplate = strings.Count(p.Template, "{name}") != 1
		parts := strings.SplitN(p.Template, "{name}", 2)
		p.urlPrefix = parts[0]
		if len(parts) > 1 {
			rest := parts[1]
			typeParts := strings.SplitN(rest, "{type}", 2)
			p.urlMiddle = typeParts[0]
			if len(typeParts) > 1 {
				p.urlSuffix = typeParts[1]
				p.hasTypePH = true
			}
		}
	}

	return r
}

// LookupIPAddr resolves a host name to IP addresses using DoH
func (r *DoHResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	// Check if resolver is closed
	if r.closed.Load() {
		return nil, fmt.Errorf("DoH resolver is closed")
	}

	// Fast path: an IP-literal host needs no resolution. Without this, every
	// connection to an IP address (e.g. http://127.0.0.1) would pay a full DoH
	// provider round-trip — stalling until the provider timeout when offline.
	// Matches net.DefaultResolver semantics, which returns IP literals as-is.
	// SSRF filtering happens in the caller (connection pool) on the returned
	// IPs, so private-address blocking is unaffected.
	if ip := net.ParseIP(host); ip != nil {
		return []net.IPAddr{{IP: ip}}, nil
	}

	// Cache keys are the host EXACTLY as received. DNS case-insensitivity
	// (RFC 1035 §3.1) is ASCII-only: normalizing with strings.ToLower applies
	// full Unicode folding, which aliases DISTINCT DNS names onto one entry
	// ("İ.example" with U+0130 folds onto "i.example") and would return one
	// domain's addresses for another. Mixed-case spellings just spend
	// separate cache slots and singleflight round-trips.

	// Check cache — Load is safe since cacheEntry is read-only after creation.
	if cached, ok := r.cache.Load(host); ok {
		if entry, typeOk := cached.(*cacheEntry); typeOk && entry != nil {
			if time.Now().Before(entry.Expires) {
				// Return the stored slice directly: cacheEntry is immutable
				// after creation and callers treat the result as read-only
				// (the singleflight path below documents the same contract),
				// so sharing the slice — not just its byte data — is safe and
				// saves one copy per cache hit.
				return entry.IPs, nil
			}
			// Expired — delete only when the entry we saw is still the stored
			// one. A keyed LoadAndDelete here could evict a FRESH entry that a
			// concurrent goroutine stored after winning this same expired-path
			// race (it deleted the expired entry, re-resolved, admitted a new
			// entry — then this goroutine's delete removed the new one,
			// forcing an extra provider round-trip). CompareAndDelete compares
			// by interface (pointer) identity, so only the stale entry can be
			// removed; the counter still moves exactly once per removed entry.
			if r.cache.CompareAndDelete(host, cached) {
				r.cacheSize.Add(-1)
			}
		}
	}

	// Resolve via providers, coalescing concurrent lookups for the same host
	// into a single network round-trip (prevents cache-stampede). The returned
	// slice may be shared across concurrent waiters and must be treated read-only.
	ips, err := r.lookupDedup(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		// Unreachable in practice — every provider path and the system
		// fallback return an error rather than an empty success — but if it
		// ever fired, the caller (connection/pool.go) would misreport it as
		// "resolves only to blocked addresses". Surface the real condition.
		return nil, fmt.Errorf("DoH lookup for %s returned no addresses", host)
	}

	// A lookup that started before Close should not repopulate the cache
	// Close just cleared: the resolver can never serve again, so stranded
	// entries would only hold memory until the resolver is GC'd. The result
	// still returns to this caller. Checked here and re-checked inside the
	// admission loop — the store itself cannot be made atomic with
	// ClearCache, so a lookup racing Close can still strand one entry for
	// those few instructions (memory-only, dies with the resolver).
	if r.closed.Load() {
		return ips, nil
	}

	// SECURITY: Use CAS to atomically reserve cache slot before storing.
	// Bounded retry prevents theoretical livelock under extreme contention
	// where concurrent goroutines continuously fill and evict the cache.
	const maxCacheRetryAttempts = 3
	for range maxCacheRetryAttempts {
		// Re-check at admission: Close can ClearCache between the pre-loop
		// check and the store below.
		if r.closed.Load() {
			return ips, nil
		}
		current := r.cacheSize.Load()
		if current >= maxDoHCacheSize {
			// Cache full — evict expired entries first, then the oldest fresh
			// entry, so a new admission never silently drops the result.
			r.evictExpiredEntries()
			if r.cacheSize.Load() >= maxDoHCacheSize {
				r.evictOldestEntry()
			}
			continue
		}
		if r.cacheSize.CompareAndSwap(current, current+1) {
			cacheTTL := time.Duration(r.cacheTTL.Load())
			// IPs from lookupWithProvider are fresh allocations.
			// Shallow copy for cache isolation: the slice header is independent
			// while the underlying net.IP data is shared (read-only per contract).
			cachedIPs := make([]net.IPAddr, len(ips))
			copy(cachedIPs, ips)
			newEntry := &cacheEntry{
				IPs:     cachedIPs,
				Expires: time.Now().Add(cacheTTL),
			}
			// Use LoadOrStore to detect concurrent stores and prevent counter drift.
			// If another goroutine already stored an entry for this host,
			// revert our counter increment since no new slot was consumed.
			if _, exists := r.cache.LoadOrStore(host, newEntry); exists {
				r.cacheSize.Add(-1)
			}
			break
		}
	}
	return ips, nil
}

// lookupDedup coalesces concurrent lookups for the same host into a single
// network round-trip. When several goroutines miss the cache for a host at
// once, only the first performs the provider queries; the others wait and
// share the result. This is a minimal singleflight using the standard library.
func (r *DoHResolver) lookupDedup(ctx context.Context, host string) ([]net.IPAddr, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// At most one re-entry: a waiter that inherited the LEADER's cancellation
	// while its own context is healthy gets a single fresh attempt (see the
	// waiter branch in lookupDedupOnce). The flag bounds the retry, so even a
	// pathological sequence of cancelled leaders terminates.
	for retried := false; ; retried = true {
		ips, err, again := r.lookupDedupOnce(ctx, host, retried)
		if !again {
			return ips, err
		}
	}
}

// lookupDedupOnce performs one round of the deduplicated lookup. retrying is
// true when the caller already re-entered once after a leader cancellation;
// a second inherited cancellation is then returned as-is.
func (r *DoHResolver) lookupDedupOnce(ctx context.Context, host string, retrying bool) (ips []net.IPAddr, err error, retryAgain bool) {
	r.inflight.mu.Lock()
	if r.inflight.m == nil {
		r.inflight.m = make(map[string]*call)
	}
	if c, ok := r.inflight.m[host]; ok {
		// Another goroutine is already resolving this host. Wait for its
		// result, but honor the caller's context: cancellation must not
		// block behind a slow leader.
		r.inflight.mu.Unlock()
		select {
		case <-c.done:
			// A leader cancelled mid-flight publishes context.Canceled to
			// every waiter, and a leader whose CALLER's deadline expired
			// publishes context.DeadlineExceeded — in both cases including
			// callers whose own contexts are perfectly healthy. That failure
			// belongs to the leader, not to this caller, and the connection
			// pool does not retry DoH failures, so without this guard one
			// cancelled/expired request cascades into unrelated concurrent
			// lookups of the same host. Re-enter once as a fresh leader/waiter
			// (the just-finished call is removed from the map, or already
			// closed — in which case the retrying flag stops the loop). Only
			// the leader's CONTEXT errors retrigger, and only when this
			// caller's own context is healthy: genuine provider errors are
			// real lookup outcomes shared by every waiter. The healthy-context
			// test is what distinguishes a leader-caller deadline from the
			// resolver's own per-provider timeout — a waiter whose leader hit
			// the 5s client timeout also gets one bounded fresh attempt,
			// which is benign.
			if !retrying && c.err != nil && ctx.Err() == nil &&
				(errors.Is(c.err, context.Canceled) || errors.Is(c.err, context.DeadlineExceeded)) {
				return nil, nil, true
			}
			return c.ips, c.err, false
		case <-ctx.Done():
			return nil, ctx.Err(), false
		}
	}
	c := &call{done: make(chan struct{})}
	r.inflight.m[host] = c
	r.inflight.mu.Unlock()

	// Guard the leader's provider round-trip the same way the per-record-type
	// goroutines in lookupWithProvider are guarded. A panic escaping
	// lookupViaProviders would skip both close(c.done) and the inflight cleanup
	// below: the orphaned call would never complete, and every later lookup for
	// this host would attach to it and block until its own context deadline.
	// Converting the panic into an error keeps waiters (and the fallback path)
	// moving.
	ips, err = func() (ips []net.IPAddr, err error) {
		defer func() {
			if rec := recover(); rec != nil {
				ips, err = nil, fmt.Errorf("doh lookup panic recovered: %v", rec)
			}
		}()
		return r.lookupViaProviders(ctx, host)
	}()

	// Publish the result fields, remove the call from the map, and only then
	// close done. Delete-before-close (rather than the reverse) closes the
	// retry race: a waiter re-entering after inheriting a cancellation either
	// finds no entry (becomes the fresh leader) or a DIFFERENT call — it can
	// never re-attach to this already-finished one and inherit its error a
	// second time. Existing waiters still observe the fields: the writes
	// happen-before close(done).
	c.ips, c.err = ips, err
	r.inflight.mu.Lock()
	delete(r.inflight.m, host)
	r.inflight.mu.Unlock()
	close(c.done)

	return ips, err, false
}

// fallbackBudget is the time lookupViaProviders reserves for the
// system-resolver fallback when the caller's context carries a deadline.
// Validating callers wrap resolution in a 10s cap (see
// validation.ResolveFilteredIPs) while each DoH provider query is bounded by
// its own 5s HTTP timeout — three sequential timeout-failing providers
// consume the whole cap and the fallback then inherits an already-expired
// context, failing instantly despite a working system resolver. Reserving a
// slice keeps the fallback reachable in exactly the degraded-network case it
// exists for. No reservation happens when this much or less remains: the
// caller asked for a very short budget and providers may use all of it.
const fallbackBudget = 3 * time.Second

// lookupViaProviders queries each configured DoH provider in priority order
// until one returns addresses, falling back to the system resolver on failure.
func (r *DoHResolver) lookupViaProviders(ctx context.Context, host string) ([]net.IPAddr, error) {
	providerCtx := ctx
	var cancel context.CancelFunc
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining > fallbackBudget {
			providerCtx, cancel = context.WithTimeout(ctx, remaining-fallbackBudget)
			defer cancel()
		}
	}
	var errs error
	for _, provider := range r.providers {
		// Stop issuing provider queries the moment the provider stage's
		// budget is spent — a request that can only fail instantly against
		// an expired context wastes the reserved fallback time.
		if providerCtx.Err() != nil {
			break
		}
		ips, err := r.lookupWithProvider(providerCtx, provider, host)
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if err != nil {
			// Keep every provider's error: the first failure often carries
			// the actionable diagnosis (TLS policy, RCODE) that the last
			// provider's generic timeout would bury.
			errs = errors.Join(errs, err)
		}
	}
	// Fail-closed: a DoH-enabled client configured with DoHFailClosed refuses
	// the system resolver — silently resolving through the OS would bypass
	// the DoH policy. errs can be nil here when the provider loop exited
	// without issuing any query (expired provider budget), so a sentinel
	// keeps the wrap honest.
	if r.failClosed.Load() {
		if errs == nil {
			errs = fmt.Errorf("no provider was queried")
		}
		return nil, fmt.Errorf("DoH: all providers failed (fail-closed): %w", errs)
	}
	return r.fallbackLookup(ctx, host, errs)
}

// lookupWithProvider performs DNS lookup using a specific DoH provider.
// It queries both A (IPv4) and AAAA (IPv6) records concurrently.
func (r *DoHResolver) lookupWithProvider(ctx context.Context, provider *dohProvider, host string) ([]net.IPAddr, error) {
	// QueryEscape, not PathEscape: the host lands in a query parameter, and
	// PathEscape deliberately leaves '&', '=' and '+' unescaped — a hostname
	// containing them would inject or corrupt the name= parameter.
	// escapedHost is for URL construction ONLY. The response binding check
	// (parseResponseBody) compares against the RAW host: the DNS answer's
	// name field carries the unescaped name, so an IDN/zone host (whose
	// QueryEscape form is percent-encoded) would never match its own
	// response and every provider would fail closed.
	escapedHost := url.QueryEscape(host)

	type lookupResult struct {
		ips []net.IPAddr
		err error
	}

	chA := make(chan lookupResult, 1)
	chAAAA := make(chan lookupResult, 1)

	// lookup runs a single record-type query in a panic-guarded goroutine.
	// recover does not cross goroutine boundaries: an unguarded panic inside
	// lookupRecordType would terminate the whole process, bypassing the
	// request-path safety nets. Convert any panic into a lookup error so the
	// caller's fallback path (r.fallbackLookup) still runs. Each goroutine
	// sends exactly once on a capacity-1 channel, so the recover's send cannot
	// block or race with the normal send.
	lookup := func(recordType string, ch chan<- lookupResult) {
		defer func() {
			if rec := recover(); rec != nil {
				ch <- lookupResult{err: fmt.Errorf("doh %s lookup panic recovered: %v", recordType, rec)}
			}
		}()
		ips, err := r.lookupRecordType(ctx, provider, escapedHost, host, recordType)
		ch <- lookupResult{ips: ips, err: err}
	}

	// Query A and AAAA records concurrently
	go lookup("A", chA)
	go lookup("AAAA", chAAAA)

	resA := <-chA
	resAAAA := <-chAAAA

	// Merge results: return any IPs found
	ips := make([]net.IPAddr, 0, len(resA.ips)+len(resAAAA.ips))
	if resA.err == nil {
		ips = append(ips, resA.ips...)
	}
	if resAAAA.err == nil {
		ips = append(ips, resAAAA.ips...)
	}
	if len(ips) > 0 {
		return ips, nil
	}

	// Both failed — return the first non-nil error, preferring A record error
	if resA.err != nil {
		return nil, resA.err
	}
	return nil, resAAAA.err
}

// lookupRecordType queries a specific DNS record type (A or AAAA) via DoH.
// escapedHost builds the request URL; rawHost feeds the response binding
// check — the DNS answer's name field carries the unescaped name, so
// comparing against the escaped form would deterministically reject every
// IDN/zone host (QueryEscape is the identity only for ASCII LDH names).
func (r *DoHResolver) lookupRecordType(ctx context.Context, provider *dohProvider, escapedHost, rawHost, recordType string) ([]net.IPAddr, error) {
	// A template that cannot carry the host must fail as a provider error,
	// not as a request to a silently wrong URL — the provider loop falls
	// through to the next provider either way.
	if provider.badTemplate {
		return nil, fmt.Errorf("provider %s: URL template %q must contain exactly one {name} placeholder", provider.Name, provider.Template)
	}

	// Build request URL using pre-split template parts (avoids strings.Replace allocations)
	var requestURL string
	if provider.urlPrefix != "" || provider.urlMiddle != "" {
		requestURL = provider.urlPrefix + escapedHost + provider.urlMiddle
		if provider.hasTypePH {
			requestURL += recordType + provider.urlSuffix
		} else {
			sep := "&"
			if !strings.Contains(requestURL, "?") {
				sep = "?"
			}
			requestURL += sep + "type=" + recordType
		}
	} else {
		// Fallback for providers without pre-split templates
		requestURL = strings.Replace(provider.Template, "{name}", escapedHost, 1)
		requestURL = strings.Replace(requestURL, "{type}", recordType, 1)
		if !strings.Contains(provider.Template, "{type}") {
			sep := "&"
			if !strings.Contains(requestURL, "?") {
				sep = "?"
			}
			requestURL += sep + "type=" + recordType
		}
	}

	req, err := http.NewRequestWithContext(ctx, "GET", requestURL, nil)
	if err != nil {
		return nil, fmt.Errorf("provider %s: create request failed: %w", provider.Name, err)
	}

	req.Header.Set("Accept", "application/dns-json")

	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("provider %s: DoH request failed: %w", provider.Name, err)
	}
	// read is the budget already consumed by the success-path body read
	// below; the deferred drain gets only the unread remainder.
	var read int
	defer func() {
		// Best-effort: bounded drain for keep-alive reuse; Close errors are
		// unactionable on a body already consumed or rejected. The budget is
		// the UNREAD remainder of maxDoHResponseSize — the body read and this
		// drain previously each applied the full cap, letting a hostile
		// resolver force ~2× the declared transfer ceiling.
		if remaining := int64(maxDoHResponseSize) - int64(read); remaining > 0 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, remaining))
		}
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("provider %s: DoH request returned status %d", provider.Name, resp.StatusCode)
	}

	// SECURITY: read the body under the shared size cap (see readDoHBody);
	// the count feeds the deferred drain's remaining budget either way.
	body, readErr := readDoHBody(resp)
	read = len(body)
	if readErr != nil {
		return nil, readErr
	}
	return r.parseResponseBody(body, resp.Header.Get("Content-Type"), rawHost)
}

// readDoHBody reads a DoH response body under the shared size cap; the +1
// detects oversize. Split out of lookupRecordType so the cap's boundary
// behavior (oversize rejection, mid-read transport errors) is directly
// testable. On error the partially-read body is still returned so callers
// can account for the budget already consumed.
func readDoHBody(resp *http.Response) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDoHResponseSize+1))
	if err != nil {
		return body, fmt.Errorf("read response body failed: %w", err)
	}
	if len(body) > maxDoHResponseSize {
		return body, fmt.Errorf("DoH response exceeds maximum size limit (%d bytes)", maxDoHResponseSize)
	}
	return body, nil
}

// parseResponseBody parses an already-read, size-checked DoH body. The size
// cap and the body read live in the caller (lookupRecordType) so the read and
// the keep-alive drain share one budget.
//
// The parser is selected by the response Content-Type, not by provider name. Every
// request sends "Accept: application/dns-json", but a provider may answer with
// JSON (application/dns-json / application/json) or DNS wire format
// (application/dns-message / application/dns-wire). Name-based dispatch was
// fragile: a custom provider named like a built-in, or a built-in serving an
// unexpected content type, would hit the wrong parser (e.g. Cloudflare forced to
// wire format even when it served JSON for the requested Accept header). When the
// Content-Type is missing or unrecognized we try JSON (matching the Accept header)
// and fall back to wire format, so a misconfigured server still resolves.
func (r *DoHResolver) parseResponseBody(body []byte, contentType, host string) ([]net.IPAddr, error) {
	switch dohMediaType(contentType) {
	case "application/dns-json", "application/json":
		return r.parseJSONResponse(body, host)
	case "application/dns-message", "application/dns-wire":
		return r.parseWireFormatResponse(body, host)
	}

	// Unknown or missing Content-Type: try JSON (matches the Accept header we
	// sent) and fall back to wire format so a misconfigured server still
	// resolves. When both fail, report both clues instead of silently
	// discarding the JSON parse error.
	jsonIPs, jsonErr := r.parseJSONResponse(body, host)
	if jsonErr == nil {
		return jsonIPs, nil
	}
	wireIPs, wireErr := r.parseWireFormatResponse(body, host)
	if wireErr == nil {
		return wireIPs, nil
	}
	return nil, fmt.Errorf("unknown DoH response format (json: %w; wire: %w)", jsonErr, wireErr)
}

// dohMediaType extracts the media type from a Content-Type header value,
// lowercased and stripped of parameters (e.g. "application/json; charset=utf-8"
// becomes "application/json"). Returns "" for an empty/blank value.
func dohMediaType(contentType string) string {
	if i := strings.IndexByte(contentType, ';'); i >= 0 {
		contentType = contentType[:i]
	}
	return strings.ToLower(strings.TrimSpace(contentType))
}

// parseJSONResponse parses JSON DoH response (Google and AliDNS format)
func (r *DoHResolver) parseJSONResponse(body []byte, host string) ([]net.IPAddr, error) {
	type DNSResponse struct {
		Status int `json:"Status"`
		Answer []struct {
			Name string `json:"name"`
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}

	var resp DNSResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parse JSON failed: %w", err)
	}

	if resp.Status != 0 && resp.Status != 3 { // 0 = NOERROR, 3 = NXDOMAIN
		return nil, fmt.Errorf("DNS query returned status %d", resp.Status)
	}

	// BINDING: every answer must resolve the queried name or a CNAME chain
	// target reached from it. Without this check a faulty or malicious
	// endpoint could append another domain's records and have them cached
	// under this host. (Only the FIRST answer was bound previously; records
	// after it were accepted unverified.)
	bound := newBindingSet(host)

	ips := make([]net.IPAddr, 0, 4)
	for _, answer := range resp.Answer {
		if !bound[dnsHostNameKey(answer.Name)] {
			return nil, fmt.Errorf("response answers %q, not the queried host %q", answer.Name, host)
		}
		switch answer.Type {
		case 5: // CNAME: the target's records legitimately follow in this answer
			// A malformed empty target must not put "" into the bound set,
			// where a later empty-named record could ride through.
			if t := dnsHostNameKey(answer.Data); t != "" {
				bound[t] = true
			}
		case 1, 28: // A record (IPv4), AAAA record (IPv6)
			ip := net.ParseIP(answer.Data)
			if ip != nil {
				ips = append(ips, net.IPAddr{
					IP:   ip,
					Zone: "",
				})
			}
		}
	}

	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses found in response")
	}

	return ips, nil
}

// parseWireFormatResponse parses DNS wire format response (RFC 1035)
func (r *DoHResolver) parseWireFormatResponse(body []byte, host string) ([]net.IPAddr, error) {
	if len(body) < 12 {
		return nil, fmt.Errorf("response too short")
	}

	// RCODE lives in the low nibble of byte 3. Non-zero codes (SERVFAIL,
	// REFUSED, ...) must surface as errors — otherwise they parse as empty
	// answers and mask the real failure. NXDOMAIN (3) is tolerated to match
	// the JSON parser, which maps it to "no IP addresses found".
	if rcode := body[3] & 0x0F; rcode != 0 && rcode != 3 {
		return nil, fmt.Errorf("DNS response RCODE %d (%s)", rcode, rcodeName(rcode))
	}

	// Skip header (12 bytes)
	offset := 12

	// Parse question section
	qdCount, err := getUint16(body[4:6])
	if err != nil {
		return nil, fmt.Errorf("invalid question count: %w", err)
	}
	for i := 0; i < int(qdCount); i++ {
		var err error
		_, offset, err = parseDomain(body, offset, 0)
		if err != nil {
			return nil, err
		}
		offset += 4 // QTYPE + QCLASS
	}

	// Parse answer section
	anCount, err := getUint16(body[6:8])
	if err != nil {
		return nil, fmt.Errorf("invalid answer count: %w", err)
	}
	ips := make([]net.IPAddr, 0, 4)

	// BINDING: every answer must resolve the queried name or a CNAME chain
	// target reached from it (same rule as the JSON parser; only the FIRST
	// record was bound previously, so records after it rode in unverified).
	bound := newBindingSet(host)

	for i := 0; i < int(anCount); i++ {
		name, newOffset, err := parseDomain(body, offset, 0)
		if err != nil {
			// Surface the parse error instead of breaking out to the generic
			// "no IP addresses found in response" below: a truncated or
			// corrupt wire response deserves its actual diagnosis, and the
			// caller's fallback path logs it.
			return nil, fmt.Errorf("malformed answer name at %d: %w", offset, err)
		}
		offset = newOffset

		if !bound[dnsHostNameKey(name)] {
			return nil, fmt.Errorf("response answers %q, not the queried host %q", name, host)
		}

		if offset+10 > len(body) {
			return nil, fmt.Errorf("truncated DNS answer record at offset %d", offset)
		}

		// TYPE, CLASS, TTL, RDLENGTH
		recordType := int(body[offset])<<8 | int(body[offset+1])
		rdLength := int(body[offset+8])<<8 | int(body[offset+9])
		offset += 10

		if offset+rdLength > len(body) {
			return nil, fmt.Errorf("DNS RDATA overruns response (offset %d, length %d, body %d)", offset, rdLength, len(body))
		}

		// CNAME (5): the RDATA is a (possibly compressed) domain name whose
		// records legitimately follow in this answer; parse it into the
		// bound set. A malformed target only stops LATER alias records from
		// binding — the A/AAAA extraction below is unaffected, and this
		// record's own name was already checked against the bound set.
		if recordType == 5 {
			if target, _, err := parseDomain(body, offset, 0); err == nil {
				bound[dnsHostNameKey(target)] = true
			}
		}

		// Type 1 = A record (IPv4), Type 28 = AAAA record (IPv6)
		// Copy IP bytes so cached IPs (4/16 bytes, TTL-lifetime) do not pin
		// the up-to-64KiB response body behind them.
		if recordType == 1 && rdLength == 4 {
			ip := make(net.IP, 4)
			copy(ip, body[offset:offset+4])
			ips = append(ips, net.IPAddr{IP: ip, Zone: ""})
		} else if recordType == 28 && rdLength == 16 {
			ip := make(net.IP, 16)
			copy(ip, body[offset:offset+16])
			ips = append(ips, net.IPAddr{IP: ip, Zone: ""})
		}

		offset += rdLength
	}

	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses found in response")
	}

	return ips, nil
}

// dnsHostNameKey canonicalizes a DNS name for binding-set membership:
// ASCII-lowercased and stripped of one optional trailing root dot — DNS
// names are case-insensitive (RFC 1035 §2.3.3) and the trailing dot is
// spelling, so two renderings of one name must map to the same key.
func dnsHostNameKey(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// newBindingSet returns the names a DoH response may answer for host: the
// queried name, its punycode form when the name is non-ASCII (DNS names are
// ASCII on the wire, so a provider may render the answer's name either as the
// queried UTF-8 form or as the xn-- punycode — see validation.ASCIIFromIDN),
// and, as the parsers walk the answer section, every CNAME chain target
// reached from those.
func newBindingSet(host string) map[string]bool {
	bound := map[string]bool{dnsHostNameKey(host): true}
	if ascii := validation.ASCIIFromIDN(host); ascii != host {
		bound[dnsHostNameKey(ascii)] = true
	}
	return bound
}

// rcodeName maps common DNS RCODEs (RFC 1035 §4.1.1, RFC 8914) to their
// mnemonic for clearer error messages.
func rcodeName(rcode byte) string {
	switch rcode {
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return "UNKNOWN"
	}
}

// maxDomainRecursion limits the depth of DNS compression pointer recursion
// to prevent stack overflow from malicious responses with circular pointers.
// RFC 1035 allows compression, but malformed responses could exploit this.
// 16 handles legitimate deeply nested compression while preventing stack overflow.
const maxDomainRecursion = 16

// parseDomain parses a DNS domain name (RFC 1035) with recursion depth limit.
// The depth parameter tracks the current recursion depth to prevent stack overflow
// from malicious DNS responses with circular or deeply nested compression pointers.
func parseDomain(msg []byte, offset int, depth int) (string, int, error) {
	// SECURITY: Check recursion depth to prevent stack overflow from circular pointers
	if depth > maxDomainRecursion {
		return "", offset, fmt.Errorf("compression pointer depth exceeded (max %d)", maxDomainRecursion)
	}

	if offset >= len(msg) {
		return "", offset, fmt.Errorf("offset out of bounds")
	}

	var labels []string
	originalOffset := offset

	for {
		if offset >= len(msg) {
			return "", originalOffset, fmt.Errorf("invalid domain name")
		}

		length := int(msg[offset])
		offset++

		if length == 0 {
			break
		}

		// Check for compression pointer
		if length >= 192 {
			if offset >= len(msg) {
				return "", originalOffset, fmt.Errorf("invalid compression pointer")
			}
			pointer := int(length&0x3F)<<8 | int(msg[offset])
			offset++

			// SECURITY: Pass incremented depth to recursive call
			compressedName, _, err := parseDomain(msg, pointer, depth+1)
			if err != nil {
				return "", originalOffset, err
			}
			labels = append(labels, compressedName)
			break
		}

		// RFC 1035 §4.1.4: label lengths 64..191 (0x40-0xBF) are reserved.
		// Treating them as ordinary labels would silently misread a
		// malformed or hostile message; legitimate responses never carry
		// them (real labels are 1..63 bytes).
		if length >= 64 {
			return "", originalOffset, fmt.Errorf("reserved label length %d", length)
		}

		if offset+length > len(msg) {
			return "", originalOffset, fmt.Errorf("label exceeds message length")
		}

		labels = append(labels, string(msg[offset:offset+length]))
		offset += length
	}

	// Use strings.Join for O(n) allocation instead of O(n²) iterative concatenation
	return strings.Join(labels, "."), offset, nil
}

// getUint16 parses a big-endian 16-bit unsigned integer
func getUint16(b []byte) (uint16, error) {
	if len(b) < 2 {
		return 0, fmt.Errorf("buffer too short")
	}
	return uint16(b[0])<<8 | uint16(b[1]), nil
}

// fallbackLookupTimeout bounds the system-resolver fallback when the caller's
// context carries no deadline. The DoH stage has already spent up to ~15s
// worst case (sequential providers × the 5s per-request HTTP timeout; the
// A/AAAA record types are fetched concurrently, not sequentially); handing a
// deadline-less context to the system resolver can stall the dial far beyond
// DialTimeout. Mirrors the 10s cap the non-DoH dialer path applies to DNS
// (connection/pool.go resolveAndValidateAddress) so both resolution paths
// have consistent worst-case behavior. Note: the DoH stage itself is NOT
// bounded by Config.DialTimeout — only by the per-request timeout above;
// when the caller DOES carry a deadline, lookupViaProviders additionally
// reserves fallbackBudget of the remaining time so this fallback runs with
// live context instead of inheriting an expired one.
const fallbackLookupTimeout = 10 * time.Second

// fallbackLookup falls back to system DNS resolver
func (r *DoHResolver) fallbackLookup(ctx context.Context, host string, lastErr error) ([]net.IPAddr, error) {
	// One-time degradation notice: a DoH-enabled client is about to let the OS
	// resolver answer. Fired at entry — a failing system resolver must stay
	// observable too. singleflight already limits this to the per-host leader;
	// sync.Once collapses it to once per resolver lifetime.
	r.fallbackWarnOnce.Do(func() {
		w := r.warnWriter.Load()
		if w == nil {
			wc := io.Writer(os.Stderr)
			w = &wc
		}
		_, _ = fmt.Fprintf(*w,
			"[httpc] WARNING: all DoH providers failed (%v); falling back to the system resolver for %q. "+
				"Set Connection.DoHFailClosed=true to fail instead of degrading.\n", lastErr, host)
	})
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, fallbackLookupTimeout)
		defer cancel()
	}
	// Use system resolver as fallback
	systemResolver := net.DefaultResolver
	ips, err := systemResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("DoH and system lookup both failed: %w", errors.Join(err, lastErr))
	}
	return ips, nil
}

// ClearCache clears the DNS cache.
// Deletes all entries and decrements the size counter once per removed entry.
//
// The counter is accurate by construction —
// every counter mutation is paired with exactly one successful map mutation:
// admission reserves a slot via CAS and reverts it when its LoadOrStore
// finds the key already stored;
// deletion decrements only when its LoadAndDelete wins the key,
// so two deleters can never double-decrement.
//
// No recount pass runs, and none may be added:
// a recount would resurrect already-consumed decrements under concurrent eviction,
// permanently over-counting and churning maxDoHCacheSize evictions.
func (r *DoHResolver) ClearCache() {
	r.cache.Range(func(key, value any) bool {
		if _, ok := r.cache.LoadAndDelete(key); ok {
			r.cacheSize.Add(-1)
		}
		return true
	})
}

// evictExpiredEntries removes expired cache entries to free space.
// Called proactively when the cache is full to avoid discarding fresh results.
func (r *DoHResolver) evictExpiredEntries() {
	now := time.Now()
	r.cache.Range(func(key, value any) bool {
		if entry, ok := value.(*cacheEntry); ok && entry != nil {
			if now.After(entry.Expires) {
				if _, deleted := r.cache.LoadAndDelete(key); deleted {
					r.cacheSize.Add(-1)
				}
			}
		}
		return true
	})
}

// evictOldestEntry removes the cache entry with the nearest expiry time.
// Used when the cache is full of fresh (unexpired) entries and a new entry
// must be admitted; without it, freshly resolved hosts are silently dropped
// once the cache fills with long-TTL entries. O(n), but only runs on admission
// when the working set exceeds maxDoHCacheSize.
func (r *DoHResolver) evictOldestEntry() {
	var oldestKey any
	var oldestExpiry time.Time
	found := false
	r.cache.Range(func(key, value any) bool {
		entry, ok := value.(*cacheEntry)
		if !ok || entry == nil {
			return true
		}
		if !found || entry.Expires.Before(oldestExpiry) {
			found = true
			oldestKey = key
			oldestExpiry = entry.Expires
		}
		return true
	})
	if found {
		if _, deleted := r.cache.LoadAndDelete(oldestKey); deleted {
			r.cacheSize.Add(-1)
		}
	}
}

// Close releases resources held by the DoHResolver.
// It closes idle connections in the internal HTTP client's transport.
// Safe to call multiple times - subsequent calls are no-ops.
// Implements io.Closer for consistent resource management.
func (r *DoHResolver) Close() error {
	// Use CompareAndSwap to ensure we only close once
	if !r.closed.CompareAndSwap(false, true) {
		return nil // Already closed
	}

	// Close idle connections in the transport
	if r.client != nil {
		if transport, ok := r.client.Transport.(*http.Transport); ok && transport != nil {
			transport.CloseIdleConnections()
		}
	}

	// Clear the cache to release memory
	r.ClearCache()

	return nil
}
