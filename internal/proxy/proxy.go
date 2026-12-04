// Package proxy detects system proxy configuration for the httpc library.
package proxy

import (
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/cybergodev/httpc/internal/validation"
)

// Detector provides automatic system proxy detection
type Detector struct{}

// NewDetector creates a new system proxy detector
func NewDetector() *Detector {
	return &Detector{}
}

// GetProxyFunc returns a proxy function that automatically detects system proxy settings.
// It returns nil if no proxy is configured, which means direct connection.
//
// Detection runs once per GetProxyFunc call, and the returned closure serves
// the detected result for the closure's lifetime — the Detector itself does
// not memoize. The only production caller (connection.NewPoolManager) calls
// this exactly once per Detector; caching the detection on the Detector
// would additionally freeze the first result for the Detector's lifetime
// (surprising for anything named "auto-detect"), so a fresh call re-detects.
func (d *Detector) GetProxyFunc() func(*http.Request) (*url.URL, error) {
	return d.detect()
}

// detect performs platform-specific proxy detection
func (d *Detector) detect() func(*http.Request) (*url.URL, error) {
	// First try environment variables (works on all platforms)
	if envProxy := d.detectFromEnvironment(); envProxy != nil {
		return envProxy
	}

	// Platform-specific detection (Windows registry, macOS networksetup).
	// NO_PROXY applies to a platform-sourced proxy as well: without this the
	// two detection paths of the same Detector disagree — the common
	// enterprise combination of "proxy from the OS + NO_PROXY for the
	// intranet" silently sent intranet URLs to the corporate proxy, because
	// only the environment path honored NO_PROXY.
	platform := d.detectPlatform()
	if platform == nil {
		return nil
	}
	return applyNoProxy(platform, getEnvAny("NO_PROXY", "no_proxy"))
}

// detectFromEnvironment checks environment variables for proxy settings.
// Unlike http.ProxyFromEnvironment's process-wide sync.Once cache, the
// environment is read at detect time and the values are captured by the
// returned closure, which serves them for the closure's lifetime — later
// os.Setenv calls are not reflected by an already-returned proxy func (a
// fresh GetProxyFunc call re-reads the environment).
func (d *Detector) detectFromEnvironment() func(*http.Request) (*url.URL, error) {
	httpProxy := getEnvAny("HTTP_PROXY", "http_proxy")
	httpsProxy := getEnvAny("HTTPS_PROXY", "https_proxy")
	noProxy := getEnvAny("NO_PROXY", "no_proxy")
	// Capture the CGI indicator once: REQUEST_METHOD is fixed for the process
	// lifetime, and reading os.Getenv per request both costs a syscall and
	// races with any concurrent os.Setenv by the host application.
	inCGI := os.Getenv("REQUEST_METHOD") != ""

	if httpProxy == "" && httpsProxy == "" {
		return nil
	}

	// Pre-parse and normalize proxy URLs at detection time.
	httpURL, httpErr := parseProxyURL(httpProxy)
	httpsURL, httpsErr := parseProxyURL(httpsProxy)
	// NO_PROXY likewise parses once here: the per-request loop below matches
	// pre-parsed entries instead of re-running net.ParseCIDR/ParseIP over the
	// raw list on every call.
	bypassList := parseBypassList(noProxy)

	return func(req *http.Request) (*url.URL, error) {
		// Don't use proxies in a CGI environment. net/http refuses
		// HTTP_PROXY in CGI with an error (see golang.org/s/cgihttpproxy);
		// here both schemes direct-connect — simpler, and it never proxies
		// when the (potentially attacker-controlled) CGI environment would
		// be the one choosing the proxy.
		if inCGI {
			return nil, nil
		}

		host := req.URL.Hostname()

		// localhost and loopback IPs are always direct, matching net/http
		// behavior (x/net httpproxy exempts net.IP.IsLoopback in addition to
		// the literal hostname). Same check as isLoopbackRequest, kept
		// inlined-by-name via the helper rather than a hand copy.
		if isLoopbackRequest(req) {
			return nil, nil
		}

		// Check NO_PROXY exclusions. The port must follow net/http's
		// canonicalAddr semantics (see canonicalPort): httpproxy compares
		// entries against host:port with the scheme's default port filled in
		// ("https://example.com/" is "example.com:443"), so
		// NO_PROXY="example.com:443" must exempt it — the raw
		// req.URL.Port() is "" for implicit ports and never matches a
		// ported entry, diverging from net/http.
		if noProxy != "" && !shouldUseProxyList(host, canonicalPort(req), bypassList) {
			return nil, nil
		}

		// Select the proxy URL with the same scheme-scoped resolution as
		// net/http's httpproxy.proxyForURL: https requests use HTTPS_PROXY
		// only and http requests use HTTP_PROXY only. net/http has NO
		// cross-scheme fallback in either direction — the previous fallback
		// branches routed plaintext http:// traffic into an HTTPS_PROXY-only
		// proxy (and https traffic into an HTTP_PROXY-only proxy), diverging
		// from every standard-library client.
		//
		// A proxy env var that is SET but INVALID must surface its parse
		// error for the schemes it governs rather than silently
		// direct-connecting — net/http's ProxyFromEnvironment does the same.
		// (The previous error checks sat inside the `!= nil` branches where
		// they were unreachable, so an invalid HTTPS_PROXY silently disabled
		// proxying for HTTPS traffic.)
		if req.URL.Scheme == "https" {
			if httpsURL != nil {
				return httpsURL, nil
			}
			if httpsErr != nil {
				return nil, httpsErr
			}
			return nil, nil
		}
		if httpURL != nil {
			return httpURL, nil
		}
		if httpErr != nil {
			return nil, httpErr
		}

		return nil, nil
	}
}

// getEnvAny returns the first non-empty value from the given env var names.
func getEnvAny(names ...string) string {
	for _, n := range names {
		if v := os.Getenv(n); v != "" {
			return v
		}
	}
	return ""
}

// canonicalPort returns the request's port with the scheme's default filled
// in ("" → 443 for https, 80 otherwise), matching net/http's canonicalAddr:
// httpproxy compares NO_PROXY entries against host:port in that form, so
// NO_PROXY="example.com:443" must exempt https://example.com/ whose raw
// req.URL.Port() is "".
//
// Deliberately its own policy, NOT validation.EffectivePort (fail-closed ""
// on unknown schemes) or validation.schemeDefaultPorts (transport-faithful,
// socks:1080): NO_PROXY matching wants net/http's catch-all default. Do not
// unify the three tables.
func canonicalPort(req *http.Request) string {
	if port := req.URL.Port(); port != "" {
		return port
	}
	if req.URL.Scheme == "https" {
		return "443"
	}
	return "80"
}

// applyNoProxy wraps a platform-detected proxy function (Windows registry,
// macOS networksetup) so NO_PROXY is honored exactly as on the
// environment-variable path: the shared shouldUseProxyList rule with
// canonical port semantics, parsed once here at detection time. A noProxy of
// "" returns fn unchanged (zero per-request overhead). Platform bypass
// outcomes (loopback, ProxyOverride / bypass-domains) and detection errors
// pass through untouched — NO_PROXY can only make an outcome more direct,
// never less.
func applyNoProxy(fn func(*http.Request) (*url.URL, error), noProxy string) func(*http.Request) (*url.URL, error) {
	if noProxy == "" {
		return fn
	}
	bypassList := parseBypassList(noProxy)
	return func(req *http.Request) (*url.URL, error) {
		u, err := fn(req)
		if err != nil || u == nil {
			return u, err
		}
		if !shouldUseProxyList(req.URL.Hostname(), canonicalPort(req), bypassList) {
			return nil, nil
		}
		return u, nil
	}
}

// isLoopbackRequest reports whether the request targets localhost or a
// loopback IP. Platform-detected proxies (Windows registry, macOS
// networksetup) bypass such requests, matching net/http behavior and the
// environment-variable path above — without this, an enterprise system proxy
// would route http://127.0.0.1/health calls through the corporate proxy,
// breaking local calls and disclosing internal URLs to the proxy.
func isLoopbackRequest(req *http.Request) bool {
	host := req.URL.Hostname()
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// matchProxyBypassEntry reports whether a single system-proxy bypass entry
// matches host. Shared by the platform detectors (Windows ProxyOverride,
// macOS bypass domains): "<local>" matches dotless intranet hostnames (the
// Windows default rule), "*.suffix" matches strict subdomains (the apex
// itself is not included — list it separately), an entry containing any other
// '*' matches the whole host as an anchored wildcard (the WinINET exception
// forms "192.168.*" / "proxy-*.corp"), and a '*' free entry matches the host
// exactly. Comparison is case-insensitive.
//
// A bare entry is EXACT-only — stricter than shouldUseProxyList's NO_PROXY
// branch (bare = apex + subdomains, net/http convention) and matching the
// redirect whitelist's bare-exact rule. Deliberate; do not unify the three
// matchers.
func matchProxyBypassEntry(host, entry string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	entry = strings.ToLower(strings.TrimSpace(entry))
	if host == "" || entry == "" {
		return false
	}
	switch {
	case entry == "<local>":
		return !strings.Contains(host, ".")
	case strings.HasPrefix(entry, "*."):
		return strings.HasSuffix(host, entry[1:])
	case strings.Contains(entry, "*"):
		return matchBypassGlob(host, entry)
	default:
		return host == entry
	}
}

// matchBypassGlob reports whether host matches pattern as an anchored
// wildcard: each '*' matches any (possibly empty) run of characters and every
// other byte matches literally. Covers bypass entries whose wildcard is not
// name-leading — the WinINET LAN-exception spellings like "192.168.*" or
// "10.*" — which the exact-match arm silently never matched, routing
// explicitly excluded intranet hosts through the proxy.
func matchBypassGlob(host, pattern string) bool {
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(host, parts[0]) {
		return false
	}
	pos := len(parts[0])
	last := len(parts) - 1
	for i := 1; i < last; i++ {
		idx := strings.Index(host[pos:], parts[i])
		if idx < 0 {
			return false
		}
		pos += idx + len(parts[i])
	}
	// The final segment must be a suffix starting at or after the position
	// the middle segments already consumed (stars may match empty).
	tail := parts[last]
	if len(host)-len(tail) < pos {
		return false
	}
	return strings.HasSuffix(host, tail)
}

// matchBypassCIDR (IP/CIDR bypass entries) lives in proxy_darwin.go: only
// macOS bypass lists support that form, so a Windows build would otherwise
// see an unused helper here.

// parseProxyURL parses an environment-sourced proxy URL. All system-source
// normalization (bare host:port, the bare "socks" scheme, case-insensitive
// schemes) and validation (allow-list, host requirement, credential
// redaction in errors) live in validation.ParseSystemProxyURL — the shared
// single point — so the environment and Windows registry detection paths
// cannot drift apart again.
func parseProxyURL(proxy string) (*url.URL, error) {
	return validation.ParseSystemProxyURL(proxy)
}

// bypassKind discriminates one pre-parsed NO_PROXY entry.
type bypassKind uint8

const (
	bypassWildcard bypassKind = iota // "*": bypass every host
	bypassCIDR                       // CIDR match (e.g., 10.0.0.0/8)
	bypassIP                         // IP literal, parsed form (net.IP.Equal)
	bypassDomain                     // suffix match; host starts with "."
)

// bypassEntry is one pre-parsed NO_PROXY pattern. Parsing happens once at
// detection time; shouldUseProxyList runs per request without re-parsing
// (net.ParseCIDR/ParseIP per pattern per request was measurable when a
// system proxy and a long NO_PROXY list were both active).
type bypassEntry struct {
	kind      bypassKind
	net       *net.IPNet // bypassCIDR
	ip        net.IP     // bypassIP
	host      string     // bypassDomain: normalized suffix (".example.com")
	matchHost bool       // bypassDomain: bare entry also matches the apex
	port      string     // optional ":port" qualifier ("" = any port)
}

// parseBypassList parses a NO_PROXY value into match-ready entries,
// porting the per-pattern branch order of the old string-reparse
// implementation verbatim: "*" wildcard, then CIDR, then optional
// host:port split (bracketed IPv6 without a port fails SplitHostPort and
// keeps its brackets stripped), then IP literal, then domain-suffix
// normalization ("*.example.com" → ".example.com"; a bare entry matches
// the apex AND subdomains, net/http convention). Patterns that can never
// match are dropped at parse time, as the old loop's `continue`s did.
func parseBypassList(noProxy string) []bypassEntry {
	var list []bypassEntry
	for pattern := range strings.SplitSeq(noProxy, ",") {
		pattern = strings.ToLower(strings.TrimSpace(pattern))
		if pattern == "" {
			continue
		}
		if pattern == "*" {
			list = append(list, bypassEntry{kind: bypassWildcard})
			continue
		}

		// CIDR match (e.g., 10.0.0.0/8).
		if _, pnet, err := net.ParseCIDR(pattern); err == nil {
			list = append(list, bypassEntry{kind: bypassCIDR, net: pnet})
			continue
		}

		// Split optional host:port in pattern. A bracketed IPv6 entry without
		// a port ("[::1]") fails SplitHostPort — strip the brackets so it
		// still parses as an IP literal below.
		phost, pport := pattern, ""
		if h, p, err := net.SplitHostPort(pattern); err == nil {
			phost, pport = h, p
		} else if unbracketed := strings.TrimSuffix(strings.TrimPrefix(pattern, "["), "]"); unbracketed != pattern {
			phost = unbracketed
		}

		// IP literal match, compared in PARSED form (net.IP.Equal): NO_PROXY
		// entries arrive in arbitrary spellings ("[::1]", "::0:0:...:1") and
		// string equality missed every non-canonical form. Mirrors stdlib
		// httpproxy.
		if pip := net.ParseIP(phost); pip != nil {
			list = append(list, bypassEntry{kind: bypassIP, ip: pip, port: pport})
			continue
		}

		if phost == "" {
			continue
		}

		// Domain suffix match (e.g., ".example.com" or "example.com"). A bare
		// entry matches the apex AND its subdomains (net/http NO_PROXY
		// convention) — deliberately looser than matchProxyBypassEntry
		// (exact-only) and the redirect whitelist; do not unify the three
		// matchers.
		entry := bypassEntry{kind: bypassDomain, port: pport}
		if strings.HasPrefix(phost, "*.") {
			phost = phost[1:] // "*.example.com" -> ".example.com"
		}
		if !strings.HasPrefix(phost, ".") {
			entry.matchHost = true
			phost = "." + phost
		}
		entry.host = phost
		list = append(list, entry)
	}
	return list
}

// shouldUseProxyList reports whether requests to host:port should use the
// proxy, applying pre-parsed NO_PROXY entries (parseBypassList). Supports
// hostname suffix matching, IP addresses, CIDR notation, and the "*"
// wildcard, following net/http's httpproxy conventions.
func shouldUseProxyList(host, port string, list []bypassEntry) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return true
	}

	ip := net.ParseIP(host)

	for _, e := range list {
		switch e.kind {
		case bypassWildcard:
			return false // bypass all hosts
		case bypassCIDR:
			if ip != nil && e.net.Contains(ip) {
				return false
			}
		case bypassIP:
			if ip != nil && ip.Equal(e.ip) && (e.port == "" || e.port == port) {
				return false
			}
		case bypassDomain:
			if ip == nil {
				if strings.HasSuffix(host, e.host) && (e.port == "" || e.port == port) {
					return false
				}
				if e.matchHost && host == e.host[1:] && (e.port == "" || e.port == port) {
					return false
				}
			}
		}
	}

	return true
}

// shouldUseProxy is the parse-and-match convenience form of
// shouldUseProxyList (tests, one-off checks). Per-request callers parse once
// at detection time instead.
func shouldUseProxy(host, port, noProxy string) bool {
	return shouldUseProxyList(host, port, parseBypassList(noProxy))
}
