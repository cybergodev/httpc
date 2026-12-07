package security

import (
	"strings"
	"sync"

	"github.com/cybergodev/httpc/internal/validation"
)

// DomainWhitelist manages a list of allowed domains for redirect validation.
// It supports exact matches and wildcard patterns (e.g., *.example.com).
type DomainWhitelist struct {
	mu        sync.RWMutex
	exact     map[string]bool
	wildcards []string
}

// normalizeDomain normalizes a domain for consistent comparison.
// Performs single-pass ASCII whitespace trimming and lowercase conversion
// to avoid intermediate string allocations from chained TrimSpace+ToLower.
func normalizeDomain(domain string) string {
	// Fast path: empty string
	if len(domain) == 0 {
		return ""
	}

	// Find leading/trailing whitespace
	start := 0
	end := len(domain)

	// Skip leading whitespace (ASCII only for performance)
	for start < end && (domain[start] == ' ' || domain[start] == '\t' || domain[start] == '\n' || domain[start] == '\r') {
		start++
	}

	// Skip trailing whitespace
	for end > start && (domain[end-1] == ' ' || domain[end-1] == '\t' || domain[end-1] == '\n' || domain[end-1] == '\r') {
		end--
	}

	// Strip the fully-qualified trailing dot: "example.com." is a legal FQDN
	// spelling of "example.com" and must match a whitelist entry without the
	// dot (the root "." alone is left untouched).
	if end-start > 1 && domain[end-1] == '.' {
		end--
	}

	// Lowercase via the shared helper. Its own fast path returns the input
	// unchanged when no uppercase exists, so the untrimmed input takes one
	// scan total — the former pre-scan here scanned the same bytes a second
	// time inside ASCIILower.
	if start == 0 && end == len(domain) {
		return validation.ASCIILower(domain)
	}
	return validation.ASCIILower(domain[start:end])
}

// normalizeDomainForCompare maps a configured or observed domain to its
// ASCII comparison form: normalizeDomain (trim, lowercase, trailing-dot
// strip) plus IDNA mapping, so a Unicode entry ("münchen.de") matches the
// xn-- punycode form servers emit in Location headers. A wildcard prefix is
// preserved. Conversion failure falls back to the trimmed form — an
// unconvertible name simply never matches (fail-closed).
func normalizeDomainForCompare(domain string) string {
	prefix := ""
	if rest, ok := strings.CutPrefix(domain, "*."); ok {
		prefix, domain = "*.", rest
	}
	domain = normalizeDomain(domain)
	if domain == "" {
		return ""
	}
	// Shared conversion (validation.ASCIIFromIDN): punycode with idna.Lookup,
	// keep the trimmed form verbatim on failure (fail-closed — an
	// unconvertible name simply never matches).
	domain = validation.ASCIIFromIDN(domain)
	return prefix + domain
}

// NewDomainWhitelist creates a new DomainWhitelist from a list of domains.
// Domains can be:
//   - Exact matches: "example.com", "api.example.com"
//   - Wildcard patterns: "*.example.com" matches any strict subdomain of example.com
//     (e.g. api.example.com), but NOT the bare apex example.com.
//     To allow both the apex and its subdomains, list both explicitly:
//     "example.com", "*.example.com".
//
// INVARIANT (deliberate, fail-closed): calling with NO domains returns a whitelist that DENIES every host —
// an empty whitelist means "nothing is allowed", not "everything is allowed".
// This differs from a nil *DomainWhitelist receiver, whose IsAllowed returns true for all hosts
// ("no whitelist configured = no restriction").
// The engine only installs a whitelist when the config lists at least one domain (config_convert.go),
// preserving both semantics.
//
// Example:
//
//	whitelist := security.NewDomainWhitelist("example.com", "*.trusted.org")
func NewDomainWhitelist(domains ...string) *DomainWhitelist {
	n := len(domains)

	// Count wildcards for accurate pre-allocation
	wildcardCount := 0
	for _, domain := range domains {
		if strings.HasPrefix(domain, "*.") {
			wildcardCount++
		}
	}
	exactCap := n - wildcardCount
	wildcardCap := wildcardCount
	if wildcardCap == 0 {
		wildcardCap = 1 // minimum capacity 1
	}

	dw := &DomainWhitelist{
		exact:     make(map[string]bool, exactCap),
		wildcards: make([]string, 0, wildcardCap),
	}

	for _, domain := range domains {
		domain = normalizeDomainForCompare(domain)
		if domain == "" {
			continue
		}

		if strings.HasPrefix(domain, "*.") {
			// Wildcard pattern: store with "." prefix for zero-alloc HasSuffix matching
			pattern := domain[1:] // "*." becomes "."
			if len(pattern) > 1 {
				dw.wildcards = append(dw.wildcards, pattern)
			}
		} else {
			// Exact match
			dw.exact[domain] = true
		}
	}

	return dw
}

// IsAllowed checks if a hostname is in the whitelist.
// The hostname is checked against exact matches first, then wildcards.
// Returns true if the hostname is allowed, false otherwise.
func (w *DomainWhitelist) IsAllowed(hostname string) bool {
	if w == nil {
		return true // No whitelist means all domains are allowed
	}

	hostname = normalizeDomainForCompare(hostname)
	if hostname == "" {
		return false
	}

	w.mu.RLock()
	defer w.mu.RUnlock()

	// Check exact match first
	if w.exact[hostname] {
		return true
	}

	// Check wildcard patterns
	for _, pattern := range w.wildcards {
		if w.matchWildcard(hostname, pattern) {
			return true
		}
	}

	return false
}

// matchWildcard checks if a hostname matches a wildcard pattern.
// pattern includes the "." prefix (e.g., ".example.com") for zero-alloc matching.
// The wildcard matches strict subdomains only: "*.example.com" matches
// "api.example.com" but not the bare apex "example.com". The leading "." in
// pattern guarantees the suffix aligns to a label boundary, so "notexample.com"
// cannot match ".example.com", and the label joined onto that boundary must be
// non-empty, so ".example.com" / "a..example.com" (empty-label spellings of
// the apex) cannot match either. Bare whitelist domains are exact entries (see
// NewDomainWhitelist) — stricter than the NO_PROXY / system-proxy bypass
// matchers in internal/proxy, whose bare entry matches the apex and its
// subdomains. Deliberate: a redirect whitelist must not silently widen.
func (w *DomainWhitelist) matchWildcard(hostname, pattern string) bool {
	// Subdomain match: hostname ends with .pattern (e.g. "api.example.com" / ".example.com")
	return strings.HasSuffix(hostname, pattern) &&
		len(hostname) > len(pattern) &&
		hostname[len(hostname)-len(pattern)-1] != '.'
}
