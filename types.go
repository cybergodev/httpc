package httpc

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"math"
	"net"
	"net/http/cookiejar"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cybergodev/httpc/internal/engine"
	"github.com/cybergodev/httpc/internal/fingerprint"
	"github.com/cybergodev/httpc/internal/proxypool"
	"github.com/cybergodev/httpc/internal/types"
	"github.com/cybergodev/httpc/internal/validation"
)

const (
	maxJSONSize         = 50 * 1024 * 1024   // 50MB
	maxTimeout          = 30 * time.Minute   // 30 minutes
	maxIdleConns        = 1000               // Connection pool limit
	maxConnsPerHost     = 1000               // Per-host connection limit
	maxResponseBodySize = 1024 * 1024 * 1024 // 1GB
	// maxDecompressedBodySize is the validation ceiling for Security.MaxDecompressedBodySize.
	// It intentionally matches the engine's runtime default (engine.defaultMaxDecompressedSize in response.go):
	// the default must stay admissible. Keep the two in sync when changing either.
	maxDecompressedBodySize = 100 * 1024 * 1024 // 100MB default for decompressed bodies
	maxRetryAttempts        = 10                // Maximum retry attempts
	minBackoffFactor        = 1.0               // Minimum backoff multiplier
	maxBackoffFactor        = 10.0              // Maximum backoff multiplier
	maxUserAgentLen         = 512               // User-Agent header limit
	maxRedirectLimit        = 50                // Maximum redirect limit
)

// TimeoutConfig configures timeout behavior for HTTP requests.
// All duration values use time.Duration (e.g., 30 * time.Second).
type TimeoutConfig struct {
	// Request is the overall request timeout including retries.
	// Default: 180s. Set to 0 for no timeout (not recommended for production).
	Request time.Duration

	// Dial is the maximum time to wait for a TCP connection.
	// Default: 10s.
	Dial time.Duration

	// TLSHandshake is the maximum time to wait for TLS handshake.
	// Default: 10s. Only applies to HTTPS connections.
	TLSHandshake time.Duration

	// ResponseHeader caps the wait for response headers after the request is fully written.
	// It is enforced at the transport level, applies to ALL requests sharing the same client,
	// and cannot be overridden per-request via WithTimeout.
	//
	// At 0 (default), the context timeout (Timeouts.Request or WithTimeout()) is the sole mechanism,
	// giving per-request control over how long to wait for a response.
	//
	// Set a positive value ONLY for a hard transport-level cap beyond the request timeout;
	// e.g. defense-in-depth against slowloris attacks.
	// Be aware this overrides WithTimeout when the ResponseHeader value is shorter.
	ResponseHeader time.Duration

	// IdleConn is the maximum time an idle connection remains open.
	// Default: 90s.
	IdleConn time.Duration
}

// ProxyStrategy selects the algorithm for choosing a proxy from a proxy pool.
// Alias for proxypool.Strategy to avoid importing the internal package.
type ProxyStrategy = proxypool.Strategy

const (
	// ProxyStrategyRoundRobin cycles through proxies in order (default);
	// each selection advances to the next proxy, so retries land on different IPs with no extra wiring.
	ProxyStrategyRoundRobin = proxypool.StrategyRoundRobin
	// ProxyStrategyRandom picks a healthy proxy uniformly at random.
	ProxyStrategyRandom = proxypool.StrategyRandom
)

// ConnectionConfig configures connection pooling and proxy behavior.
type ConnectionConfig struct {
	// MaxIdleConns is the maximum number of idle connections across all hosts.
	// Default: 50.
	MaxIdleConns int

	// MaxConnsPerHost is the maximum connections per host (idle + active).
	// Default: 10.
	MaxConnsPerHost int

	// ProxyURL specifies an explicit proxy server URL (e.g., "http://proxy:8080").
	// Takes precedence over EnableSystemProxy. Default: "" (no proxy).
	ProxyURL string

	// EnableSystemProxy enables automatic detection of system proxy settings. Default: false.
	//
	// Detection reads a STATIC system proxy: environment variables (HTTP_PROXY/HTTPS_PROXY/NO_PROXY),
	// the Windows registry's ProxyEnable/ProxyServer, or macOS's per-service Web/Secure Web Proxy.
	// PAC scripts ("Use automatic configuration script",
	// AutoConfigURL) and WPAD ("Automatically detect settings") are NOT evaluated;
	// when only those are configured, no proxy is detected and requests connect directly.
	// Set ProxyURL (or the environment variables) explicitly on PAC-only networks.
	EnableSystemProxy bool

	// ProxyPool specifies a list of proxy servers for rotation. When set,
	// requests are distributed across the proxies using ProxyPoolStrategy.
	// Connection failures (dial/TLS) to a proxy trigger passive circuit breaking:
	// after ProxyFailureThreshold consecutive failures, the proxy leaves rotation temporarily,
	// and is restored after ProxyCooldown.
	//
	// HTTP/2 is automatically disabled while a pool of more than one proxy is active (see EnableHTTP2):
	// the standard library's h2 connection pool is keyed by target host only,
	// and would otherwise pin all requests to whichever proxy's tunnel connected first,
	// silently bypassing proxy selection — including rotation retries.
	// Set EnableProxyPoolHTTP2 to restore HTTP/2 with per-proxy connection isolation instead.
	//
	// Priority: lower than ProxyURL, higher than EnableSystemProxy.
	// If both ProxyURL and ProxyPool are set, ProxyURL wins (single-proxy mode).
	// Default: nil (no proxy pool).
	ProxyPool []string

	// ProxyPoolStrategy selects how proxies are chosen from ProxyPool.
	// RoundRobin (default) advances one entry per selection.
	// Random draws a healthy proxy uniformly at random, including under per-request rotation:
	// each request's base proxy is drawn at random, and retry attempts walk forward from it deterministically.
	// Default: ProxyStrategyRoundRobin.
	ProxyPoolStrategy ProxyStrategy

	// ProxyFailureThreshold is the number of consecutive connection failures (dial/TLS) to a proxy,
	// after which it is temporarily removed from rotation. Zero defaults to 3.
	// HTTP status codes do NOT trigger this — use ProxyRotateOnStatus for status-based rotation.
	ProxyFailureThreshold int

	// ProxyCooldown is how long a circuit-broken proxy stays out of rotation,
	// before being retried (half-open probe). Zero defaults to 30s.
	ProxyCooldown time.Duration

	// ProxyRotatePerRequest ensures each independent request —
	// e.g., each Get/Post call — uses a different proxy from the pool.
	// Without this, HTTP connection reuse is a problem:
	// consecutive requests to the same host reuse the previous request's proxy tunnel,
	// bypassing Proxy() selection.
	//
	// When enabled, idle connections are closed at the start of each request,
	// so the transport re-evaluates the proxy pool. This adds a small overhead (no connection reuse),
	// but guarantees per-request rotation.
	//
	// Requires ProxyPool to be set. Has no effect with ProxyURL or when no proxy pool is configured.
	// Default: false.
	ProxyRotatePerRequest bool

	// ProxyRotateOnStatus specifies HTTP status codes that trigger a retry with a different proxy.
	// When a response returns one of these codes and Retry.MaxRetries > 0, the request is retried;
	// under round-robin or random strategy the retry naturally selects a different proxy IP.
	//
	// Typical use: []int{403} for IP-based blocking. Unlike connection failures,
	// status-based rotation does NOT circuit-break the proxy,
	// because blocks are often target-specific (a proxy blocked on one site may work fine on another).
	// Requires Retry.MaxRetries > 0 to take effect,
	// except that a ProxyPool larger than 1 raises the budget to len(ProxyPool)-1,
	// capped at maxRetryAttempts (10), even from an explicit 0.
	// Note: the codes become retryable regardless of whether a proxy is configured —
	// with no proxy pool, each retry re-hits the same server. Default: nil.
	ProxyRotateOnStatus []int

	// EnableProxyPoolHTTP2 restores HTTP/2 support for a multi-proxy pool,
	// giving each proxy its own transport, and therefore its own HTTP/2 connection pool,
	// behind a per-request dispatcher.
	// Proxy rotation, ProxyRotateOnStatus, and Meta.ProxyURL reporting behave as with the default forced HTTP/1;
	// the difference: concurrent requests to the same proxy multiplex over one HTTP/2 tunnel,
	// instead of opening one HTTP/1 connection each.
	//
	// Trade-offs:
	//   - Requests routed to the same proxy share that proxy's connections —
	//     including concurrent ones (an in-flight tunnel is joined by the next same-proxy request),
	//     which correlates them at the network level. When requests must not be correlatable,
	//     leave this off. ProxyRotatePerRequest alone does NOT prevent the sharing:
	//     rotation indexes repeat every pool-size requests,
	//     and its idle-connection drain only reaches connections that are no longer in flight.
	//   - The public connection limit (MaxConnsPerHost) applies per proxy transport,
	//     and per-host idle connections are derived from it;
	//     the process-wide ceiling becomes limit × pool size.
	//     An internal process-wide dial ceiling (default 1000) caps all connections regardless.
	//
	// Requires EnableHTTP2 (the combination is rejected by ValidateConfig),
	// a ProxyPool with more than one entry and no ProxyURL;
	// it has no effect outside a multi-proxy pool. With Security.TLSFingerprint,
	// the fingerprint transport's own per-proxy backends apply and this field is ignored.
	// Default: false (the pool uses HTTP/1, where every new connection re-consults the pool).
	EnableProxyPoolHTTP2 bool

	// EnableHTTP2 enables HTTP/2 protocol support.
	// Default: true.
	//
	// Forced off while a rotating proxy pool is active (ProxyPool with more than one entry and no ProxyURL),
	// unless EnableProxyPoolHTTP2 is set —
	// see ProxyPool for the reason and EnableProxyPoolHTTP2 for the opt-in.
	EnableHTTP2 bool

	// EnableCookies enables automatic cookie handling with a cookie jar.
	// Default: false.
	EnableCookies bool

	// PublicSuffixList supplies the cookie jar's public-suffix database (see net/http/cookiejar.PublicSuffixList).
	// Without one, the jar accepts cookies on public suffixes and applies looser domain matching,
	// which can leak cookies across unrelated subdomains (Domain=com supercookies).
	// Recommended value: golang.org/x/net/publicsuffix.List.
	// Default: nil, but the cookie-enabled presets (SecureConfig, PerformanceConfig) wire it for you;
	// set it explicitly when enabling EnableCookies by hand.
	PublicSuffixList cookiejar.PublicSuffixList

	// EnableDoH enables DNS-over-HTTPS for DNS resolution.
	// Default: false.
	EnableDoH bool

	// DoHCacheTTL is the cache duration for DoH DNS responses. Default: 5 minutes.
	// The TTL is applied to every record uniformly,
	// overriding the authoritative record TTL from the DNS answer,
	// so a record with a 30s server TTL is cached for the full DoHCacheTTL,
	// and a record with a 24h TTL is re-queried after DoHCacheTTL.
	DoHCacheTTL time.Duration

	// DoHFailClosed changes what happens when every DoH provider fails.
	// Default (false): the lookup falls back to the system resolver —
	// the behavior of all previous releases — and emits a one-time warning to
	// stderr when the fallback actually runs.
	// When true, the lookup fails with the providers' joined errors and the
	// system resolver is never consulted: silently resolving through the OS
	// bypasses the DoH policy and can return answers the DoH providers would
	// never give (e.g. a network-level attacker blocking the DoH endpoints to
	// force plaintext DNS).
	// Has no effect when EnableDoH is false. Default: false.
	DoHFailClosed bool

	// MaxResponseHeaderBytes limits the maximum size of the server's response headers.
	// This protects against malicious servers sending excessively large headers.
	// Default: 0 (uses Go stdlib default of 1MB, net/http.DefaultMaxHeaderBytes).
	MaxResponseHeaderBytes int64
}

// SecurityConfig configures TLS, validation, and SSRF protection.
type SecurityConfig struct {
	// TLSConfig provides custom TLS configuration. When set,
	// MinTLSVersion and MaxTLSVersion are ignored. Default: nil.
	TLSConfig *tls.Config

	// MinTLSVersion is the minimum TLS version. Default: TLS 1.2.
	MinTLSVersion uint16

	// MaxTLSVersion is the maximum TLS version. Default: TLS 1.3.
	MaxTLSVersion uint16

	// InsecureSkipVerify disables TLS certificate verification.
	// WARNING: Only use in testing. Default: false.
	InsecureSkipVerify bool

	// TLSFingerprint enables browser transport fingerprinting: the TLS ClientHello (JA3/JA4),
	// HTTP/2 frames (SETTINGS order and values, connection window, initial stream id,
	// pseudo-header order), and a browser-coherent ordered header block,
	// with the browser's exact wire casing and a version-matched User-Agent.
	// Example:
	//
	//	cfg.Security.TLSFingerprint = "chrome-windows"
	//
	// The transport is github.com/bogdanfinn/tls-client; httpc supplies the ClientHello spec,
	// the HTTP/2 SETTINGS, and the header tables itself, so profile data lives in this library,
	// and can target a browser build ahead of any upstream release.
	//
	// Values are preset names for the shipped browser profiles ("chrome", "firefox"),
	// optionally with an OS suffix ("chrome-windows", "chrome-macos", "chrome-linux",
	// "chrome-android", "chrome-ios", and the firefox-* equivalents), plus version aliases;
	// the preset registry (fingerprint.ResolvePresetName) is authoritative for the full list.
	// Empty string (default) uses the standard Go stack with no spoofing.
	// The iOS presets speak WebKit (as every iOS browser must):
	// Safari's TLS and HTTP/2 shapes with CriOS/FxiOS User-Agents,
	// and "safari-ios" is Safari itself on that same data. There is no desktop-Safari profile.
	//
	// Behavior notes when set:
	//   - The httpc engine (redirects, retries, middleware, streaming) stays in control,
	//     with only the transport layer replaced.
	//   - Proxy pools, rotation, and circuit breaking keep working (HTTP, HTTPS, and SOCKS5 proxies,
	//     socks5/socks5h; socks4/socks4a rejected); the proxy is fixed per connection pool,
	//     and rotation selects a different pool, never re-pointing a live one.
	//   - The preset's header set is authoritative: same-named request headers, e.g. User-Agent,
	//     are replaced by the profile's values (an explicit User-Agent does NOT override the preset),
	//     custom headers outside the preset set pass through untouched,
	//     and Result.Request.Headers reports these wire headers, not engine-side defaults.
	//   - Header names are written with the browser's own casing (lower-case sec-ch-ua,
	//     Title-Case everything else), including on HTTP/1.1.
	//   - Redirect hops stay browser-coherent: sec-fetch-site tracks the previous hop's URL,
	//     sec-fetch-user is dropped after the first hop; after a 301/302/303 downgrade to GET,
	//     the request keeps its fetch-style headers; a cross-origin hop rewrites Origin to "null"
	//     and recomputes Referer under the declared Referrer-Policy
	//     (Security.DisableRedirectOriginRefererRewrite restores plain header inheritance).
	//   - Protocol selection follows the transport's ALPN negotiation; no manual fallback,
	//     no replay behind the engine's back, and HTTP/3 is never attempted:
	//     a QUIC connection uses a separate TLS stack that bypasses CertificatePinner,
	//     and losing the pin silently is worse than not racing protocols.
	//   - Certificate pinning works on this path: CertificatePinner runs on each fingerprinted handshake,
	//     the only verification gate under InsecureSkipVerify.
	//   - Connection.EnableHTTP2=false pins the fingerprint path to HTTP/1.1,
	//     rewriting the ClientHello's ALPN list to match the standard stack's protocol choice.
	//   - The fingerprint path sizes its own connection pools (MaxIdleConns 512, MaxConnsPerHost 128);
	//     Connection.MaxIdleConns and Connection.MaxConnsPerHost apply to the standard transport only.
	//   - TLSConfig is mutually exclusive with this field (validation rejects the combination);
	//     MinTLSVersion/MaxTLSVersion are silently ignored (the preset dictates the version range).
	//   - SSRF protection holds on this path: direct dials connect to the pre-validated IP literal (no TOCTOU window),
	//     the proxy path is enforced by the pre-flight check, and redirects are re-checked per hop.
	//   - Response bodies are decoded by httpc itself (gzip/deflate/br/zstd),
	//     handed to the engine as identity bodies.
	//
	// Low-frequency details: see the internal/fingerprint and internal/connection package documentation in the source tree.
	TLSFingerprint string

	// TLSFingerprintDisableSessionTickets turns off TLS session ticket caching and resumption;
	// it applies to the fingerprint path. By default (false),
	// the Chrome profiles cache session tickets per connection pool, like real browsers;
	// a repeat connection to a host resumes with a PSK instead of a full handshake;
	// profiles whose ClientHello carries no pre_shared_key extension (Firefox,
	// the iOS WebKit profiles) always full-handshake regardless.
	// Set true to force a full handshake on every connection —
	// for fingerprint-rotation pipelines that want each connection fully independent,
	// or to rule resumption out while debugging a target.
	TLSFingerprintDisableSessionTickets bool

	// DisableRedirectOriginRefererRewrite turns off the browser-fetch redirect
	// semantics for Origin and Referer on the fingerprint path. By default
	// (false), a redirect hop that crosses an origin rewrites both headers the
	// way Chrome and Firefox do:
	//   - Origin, when the chain's first request carried one (fetch/XHR/CORS),
	//     becomes "null" on the cross-origin hop; requests without Origin
	//     (GET navigations) never gain one.
	//   - Referer is recomputed under the nearest Referrer-Policy declared on
	//     the redirect chain (default strict-origin-when-cross-origin): a
	//     cross-origin hop sends the previous hop's origin form
	//     (scheme://host[:port]); no-referrer and same-origin policies delete
	//     it; unsafe-url keeps the full URL.
	// Same-origin hops and first-hop bytes are never touched.
	// Set true to restore the byte-for-byte header copying of previous
	// releases — the original Origin riding next to the recomputed
	// sec-fetch-site on a cross-origin 307 POST chain, a combination no real
	// browser emits.
	DisableRedirectOriginRefererRewrite bool

	// MaxResponseBodySize limits response body size in bytes. Default: 10MB.
	MaxResponseBodySize int64

	// MaxRequestBodySize limits request body size in bytes.
	// Default: 0 (no request body limit). Unlike MaxResponseBodySize there is NO automatic fallback —
	// set it explicitly to enforce an upload cap.
	MaxRequestBodySize int64

	// MaxDecompressedBodySize limits decompressed response body size in bytes.
	// This prevents decompression bomb (zip bomb) attacks. Default: 100MB.
	// It applies only to compressed responses (the size after inflation);
	// non-compressed bodies are always limited by MaxResponseBodySize.
	MaxDecompressedBodySize int64

	// AllowPrivateIPs disables ALL SSRF protection when set to true,
	// including localhost, loopback, link-local, and private/reserved IP checks.
	// Default: false (SSRF protection enabled).
	// Set to true only when connecting to internal services (VPNs, proxies, corporate networks).
	// WARNING: this completely bypasses the connection-level SSRF dialer validation,
	// not just private IP blocking; use SSRFExemptCIDRs for selective allowlisting instead.
	AllowPrivateIPs bool

	// DisablePerRequestSSRFOverride locks the client's SSRF posture;
	// per-request WithAllowPrivateIPs overrides are ignored entirely, in BOTH directions —
	// WithAllowPrivateIPs(true) no longer permits private targets,
	// and WithAllowPrivateIPs(false) on an AllowPrivateIPs=true client no longer tightens it.
	// Default: false (the per-request override is honored).
	// Set true in security-sensitive services,
	// so request handlers cannot relax the configured SSRF policy for a single call.
	DisablePerRequestSSRFOverride bool

	// BlockBenchmarkRange additionally blocks 198.18.0.0/15 (the RFC 2544 benchmarking range) in every SSRF layer:
	// URL validation, dial validation, the proxied-target guard, and the TLS-fingerprint pre-flight.
	//
	// Default: false —
	// Clash/Surge-style proxy tools allocate their fake-IP pool in that range,
	// and blocking it by default would break those setups.
	// Enable it when the runtime does NOT run such a tool;
	// in enterprise networks, that range can be real internal infrastructure,
	// one that would otherwise bypass SSRF filtering entirely.
	// The range stays exemptable via SSRFExemptCIDRs when individual hosts must remain reachable,
	// even with this flag set.
	BlockBenchmarkRange bool

	// SSRFExemptCIDRs specifies CIDR ranges exempted from SSRF blocking.
	// When AllowPrivateIPs is false, IPs matching these CIDRs are still allowed.
	// Useful for VPN/Tailscale (100.64.0.0/10) or VPC (10.0.0.0/8) access.
	// Invalid CIDRs cause New() to return an error.
	SSRFExemptCIDRs []string

	// SSRFResolveCacheEnabled opts the two per-request SSRF VALIDATION layers —
	// the proxied-target guard and the TLS-fingerprint pre-flight —
	// into a bounded, TTL-based cache of resolve-and-filter verdicts,
	// so repeat requests to the same hostname do not each pay a DNS resolution.
	// No effect when AllowPrivateIPs is true (nothing resolves) or for IP-literal targets.
	//
	// Security residual, accepted by opting in: a cached verdict is trusted for the TTL;
	// if a hostname rebinds to a private address within the TTL window,
	// these validation layers do not catch it until the entry expires;
	// this is the same residual every DNS cache carries.
	// On PROXIED targets the residual stacks: both validation layers are
	// pre-flight checks, and the proxy's remote resolver answers independently —
	// so a rebinding attacker differentiating resolvers is only bounded by the
	// TTL, not by per-request freshness. Against an untrusted egress proxy,
	// shorten the TTL (the floor is 1s) or leave the cache off; the proxy's
	// own resolution is a trust-the-proxy residual either way.
	// The enforcing DIAL layers are NOT cached.
	// Direct and proxied dials still resolve fresh per connection,
	// preserving the anti-rebinding guarantee at connect time. DNS errors are never cached. Default: false.
	SSRFResolveCacheEnabled bool

	// SSRFResolveCacheTTL is how long a cached resolve-and-filter verdict stays trusted.
	// Zero takes the default (60s) when SSRFResolveCacheEnabled is set;
	// validated to [1s, 10m] otherwise. On proxied targets the TTL is the
	// staleness bound of the proxy-path pre-check — see the residual note on
	// SSRFResolveCacheEnabled.
	SSRFResolveCacheTTL time.Duration

	// SSRFResolveCacheMaxEntries bounds the cache; on overflow, expired entries are dropped first,
	// and an at-capacity cache refuses new entries — a fail-open to uncached resolution —
	// rather than evicting live verdicts.
	// Zero takes the default (1024) when SSRFResolveCacheEnabled is set;
	// validated to [1, 65536] otherwise.
	SSRFResolveCacheMaxEntries int

	// ValidateURL enables URL validation. Default: true.
	ValidateURL bool

	// ValidateHeaders enables header validation. Default: true.
	ValidateHeaders bool

	// StrictContentLength enables strict Content-Length validation. Default: true.
	StrictContentLength bool

	// CertificatePinner, when set, enables certificate pinning:
	// the TLS handshake is rejected unless the server presents a pinned key/certificate,
	// defending against MITM even if a trusted CA is compromised.
	// Construct one with NewSPKIHashPinner, NewPublicKeyPinner, or NewCertificatePinnerChain.
	// Default: nil (pinning disabled).
	//
	// Combines with TLSFingerprint:
	// on the fingerprint path the pinner runs as the spoofed handshake's VerifyPeerCertificate hook;
	// when InsecureSkipVerify is also set, the pinner is the only verification gate;
	// it pins the leaf certificate (verified chains are unavailable when verification is skipped).
	//
	// The pinner is shared by reference across clients created from the same Config (it is not deep-copied);
	// pinner implementations are safe for concurrent use by multiple clients.
	CertificatePinner CertificatePinner

	// RedirectWhitelist specifies allowed domains for redirects.
	// Entries are bare hostnames ("example.com", "api.example.com") or wildcard
	// patterns ("*.example.com", strict subdomains only); an empty whitelist
	// means every redirect is blocked. Entries are compared against the
	// redirect target's url.URL.Hostname() — no scheme, port, brackets, or path —
	// so spellings like "https://example.com" or "example.com:8443" are rejected
	// by ValidateConfig: they can never match and would silently block all redirects.
	// Default: nil (all redirects allowed).
	RedirectWhitelist []string

	// SensitiveHeaders extends the set of header names treated as credentials on cross-origin redirects.
	// The built-in set (Authorization, Proxy-Authorization, Cookie,
	// X-Api-Key, X-Auth-Token) is always stripped on such hops;
	// net/http itself covers only the first three,
	// so a custom credential header such as "X-Secret-Key" would otherwise be forwarded verbatim —
	// to whatever the Location header points at (open-redirect credential leak, CWE-525).
	// Entries are canonicalized (matching is case-insensitive) and deduped;
	// the built-in set is always stripped regardless. Default: nil.
	//
	// Masking: Result.String() masks these names alongside the built-in set.
	// Audit middleware output does not — DefaultAuditConfig has no config access;
	// merge these names into AuditConfig.MaskHeaders yourself when using AuditMiddleware.
	SensitiveHeaders []string

	// FollowRedirects controls automatic redirect following. Default: true.
	FollowRedirects bool

	// MaxRedirects limits automatic redirects. Default: 10.
	// 0 at the config level is the unset sentinel and maps to the default of 10,
	// so a handwritten zero-value Config must not silently disable redirects;
	// to disable redirect following use FollowRedirects=false, or the per-request WithMaxRedirects(0).
	MaxRedirects int
}

// RetryConfig configures retry behavior for transient failures.
type RetryConfig struct {
	// MaxRetries is the maximum retry attempts. Default: 3.
	// Set to 0 to disable, except in one case:
	// when ProxyRotateOnStatus or ProxyRotatePerRequest is set and the ProxyPool is larger than 1,
	// the budget is raised to min(len(ProxyPool)-1, maxRetryAttempts (10)) so every proxy
	// is tried at least once, even from an explicit 0.
	MaxRetries int

	// Delay is the initial retry delay. Default: 1s.
	Delay time.Duration

	// BackoffFactor multiplies Delay after each failed attempt. Default: 2.0.
	BackoffFactor float64

	// EnableJitter enables jitter in retry delay. Default: true.
	EnableJitter bool

	// MaxRetryDelay caps the maximum delay between retry attempts. Default: 30s.
	// A value of 0 selects the 30s default — the cap cannot be disabled through this field,
	// because the config conversion replaces 0 with the default before the engine sees it.
	MaxRetryDelay time.Duration

	// MaxRetryBodySize caps the retry pre-buffer of io.Reader bodies in bytes;
	// the engine buffers such bodies once (up to this cap) so retries can replay them.
	// Default: 0 (8MB). Negative values are rejected by ValidateConfig.
	//
	// Ownership: an io.Reader body is consumed and CLOSED by the engine, matching
	// net/http semantics for request bodies — a retry-enabled request cannot reuse
	// the reader afterwards. To retain a reusable body, pass []byte (or a fresh
	// *bytes.Reader per request) instead.
	MaxRetryBodySize int64

	// RetryNonIdempotent allows retrying non-idempotent methods (POST, PATCH, and custom methods).
	// Default: false — such requests execute exactly once,
	// because a timeout or retryable 5xx may arrive after the server already committed the operation,
	// and replaying the body would duplicate it (duplicate payment, double insert, ...).
	// Enable only when the endpoint is known to tolerate replay, or guard it with an idempotency key.
	// Idempotent methods (GET, HEAD, PUT, DELETE, OPTIONS, TRACE) are always retried subject to MaxRetries.
	RetryNonIdempotent bool

	// CustomPolicy overrides the built-in retry logic. Default: nil.
	// Like the built-in policy, it is only consulted for idempotent methods;
	// a custom policy does not re-enable retries for POST/PATCH,
	// unless RetryNonIdempotent (or WithRetryNonIdempotent) is also set.
	CustomPolicy RetryPolicy
}

// MiddlewareConfig configures the middleware chain applied to every outgoing request.
// Request defaults (User-Agent, headers) live on Config.Defaults (RequestDefaults);
// the redirect policy lives on Config.Security (FollowRedirects, MaxRedirects).
type MiddlewareConfig struct {
	// Middlewares contains middleware functions for request/response interception.
	// Default: nil.
	Middlewares []MiddlewareFunc
}

// RequestDefaults configures per-request defaults applied to every outgoing request:
// the User-Agent header and default headers.
// The redirect policy is NOT part of this struct;
// it lives on Config.Security (FollowRedirects, MaxRedirects).
//
// This is the canonical location for request defaults.
// Use DefaultConfig() to obtain sensible values for all fields, then modify as needed.
type RequestDefaults struct {
	// UserAgent sets the User-Agent header. Default: "httpc/1.0".
	UserAgent string

	// Headers contains default headers added to every request.
	// Default: empty (no default headers).
	Headers map[string]string
}

// Config defines the HTTP client configuration organized into logical groups.
// Use DefaultConfig() for sensible defaults, or a preset such as SecureConfig(),
// PerformanceConfig(), or MinimalConfig(). New validates the configuration before use;
// call Validate to pre-check a Config without constructing a client.
//
// Example:
//
//	cfg := httpc.DefaultConfig()
//	cfg.Timeouts.Request = 60 * time.Second
//	cfg.Retry.MaxRetries = 5
//	cfg.Connection.ProxyURL = "http://proxy:8080"
//	client, err := httpc.New(cfg)
type Config struct {
	// ⚠️ Always start from DefaultConfig() (or a preset: SecureConfig, PerformanceConfig,
	// MinimalConfig, TestingConfig) and change fields, never from a hand-built struct literal.
	// Every bool documented "Default: true" (Security.ValidateURL, Security.ValidateHeaders,
	// Security.StrictContentLength, Security.FollowRedirects, Connection.EnableHTTP2,
	// and the Security.MaxResponseBodySize cap of 10MB) is true ONLY in those constructors;
	// a struct literal's zero value is false/0;
	// ValidateConfig cannot distinguish "deliberately off" from "never set".
	// A literal that sets only one field, e.g. Retry.BackoffFactor, passes validation,
	// with URL pre-validation (including the SSRF host pre-check), header validation,
	// strict Content-Length, redirects, HTTP/2, and the response-size cap ALL silently disabled.
	// New prints a one-time [CONFIG WARNING] when it detects that exact all-off signature.

	// Timeouts configures request, dial, TLS-handshake, response-header, and idle-connection timeouts.
	Timeouts TimeoutConfig
	// Connection configures pooling, proxies, HTTP/2, cookies, and DNS-over-HTTPS.
	Connection ConnectionConfig
	// Security configures TLS, SSRF protection, and body-size limits.
	Security SecurityConfig
	// Retry configures automatic retries of retryable failures.
	Retry RetryConfig
	// Middleware configures the per-client middleware chain.
	Middleware MiddlewareConfig
	// Defaults holds per-request defaults (User-Agent, default headers) applied to every outgoing request.
	// The redirect policy lives on Security, not here.
	Defaults RequestDefaults

	// MaxRoutedClients caps the package-level routed-client cache — the dedicated
	// clients that WithProxy / WithSystemProxy / WithTLSFingerprint create for
	// package-level calls (Get, Post, ...). The cache grows one full client
	// (transport + connection pool) per distinct routing key; without a cap, an
	// application routing per-user through user-supplied proxy URLs would pin
	// one live client per distinct URL for the process lifetime.
	//
	// When the cap is exceeded, the oldest entries are evicted FIFO — WITHOUT
	// closing them (closing could kill an in-flight request on that route):
	// evicted clients release their idle connections via the idle timeout,
	// and CloseRoutedClients() closes everything deterministically at shutdown.
	//
	// The cap is a package-global setting: any New/NewDomain whose config
	// carries a non-zero value updates it (the last explicit value wins).
	// Zero leaves the current cap unchanged — DefaultConfig and the presets
	// leave it at 0, so the package default (DefaultMaxRoutedClients, 64) applies
	// unless some config raised or lowered it. Negative values are rejected.
	MaxRoutedClients int

	// parsedCIDRs caches parsed SSRFExemptCIDRs to avoid double parsing.
	// Filled by parseSSRFExemptCIDRs; consumed by convertToEngineConfig.
	parsedCIDRs []*net.IPNet
}

// RequestOption is a value that modifies a request before it is sent.
// It is a named interface —
// DomainClient's session capture type-switches over the built-in option types,
// extracting cookies/headers without executing the option.
// The unexported apply method means only this package (and RequestOptionFunc) can implement it;
// custom behavior is expressed as a function adapted by RequestOptionFunc.
//
//	client.Get(url, httpc.RequestOptionFunc(func(req httpc.RequestMutator) error {
//	    req.SetHeader("X-Custom", "value")
//	    return nil
//	}))
type RequestOption interface {
	apply(RequestMutator) error
}

// RequestOptionFunc adapts a function literal to the RequestOption interface,
// mirroring net/http's Handler/HandlerFunc split.
// Use it to write a custom per-request option without naming the internal request type.
//
//	client.Get(url, httpc.RequestOptionFunc(func(req httpc.RequestMutator) error {
//	    req.SetHeader("X-Custom", "value")
//	    return nil
//	}))
//
// A nil RequestOptionFunc is a no-op when applied.
type RequestOptionFunc func(RequestMutator) error

// apply implements RequestOption.
func (f RequestOptionFunc) apply(r RequestMutator) error {
	if f == nil {
		return nil
	}
	return f(r)
}

// toEngineOptions adapts the facade's options — []RequestOption —
// to the engine's options ([]engine.RequestOption) at the boundary.
// Every public option carries an apply(RequestMutator) error method;
// the engine's RequestOption is the func(types.RequestMutator) error type,
// so each public option is re-expressed as a function that calls its apply method.
// nil options are dropped, matching the engine ApplyOptions nil-skip.
//
// All options are folded into ONE engine option rather than one per public option:
// a closure per option would force a heap allocation on every call —
// measured at 10 allocations for a 10-option request —
// and this boundary sits on the hot path of every request.
// Folding preserves the engine's contract exactly —
// engine.ApplyOptions applies the slice in order and stops at the first error,
// so the loop below runs the same options in the same order with the same short-circuit.
func toEngineOptions(options []RequestOption) []engine.RequestOption {
	if len(options) == 0 {
		return nil
	}
	out := make([]engine.RequestOption, 1)
	out[0] = func(r RequestMutator) error {
		for _, opt := range options {
			if opt == nil {
				continue
			}
			if err := opt.apply(r); err != nil {
				return err
			}
		}
		return nil
	}
	return out
}

// RetryPolicy defines the interface for custom retry behavior.
// Alias for types.RetryPolicy to avoid importing the internal package.
type RetryPolicy = types.RetryPolicy

// CookieSecurityConfig configures cookie security attribute validation.
// Use DefaultCookieSecurityConfig() or StrictCookieSecurityConfig() to create instances.
// Alias for validation.CookieSecurityConfig to avoid importing the internal package.
//
// Example:
//
//	cfg := httpc.DefaultCookieSecurityConfig()
//	cfg.RequireSecure = true
//	result, err := client.Get(url, httpc.WithSecureCookie(cfg))
type CookieSecurityConfig = validation.CookieSecurityConfig

// DefaultCookieSecurityConfig returns a CookieSecurityConfig with default settings.
// By default, no security attributes are required.
func DefaultCookieSecurityConfig() *CookieSecurityConfig {
	return validation.DefaultCookieSecurityConfig()
}

// StrictCookieSecurityConfig returns a CookieSecurityConfig with strict security settings.
// Requires Secure, HttpOnly, and SameSite=Strict attributes.
func StrictCookieSecurityConfig() *CookieSecurityConfig {
	return validation.StrictCookieSecurityConfig()
}

// FormData represents multipart form data for HTTP requests.
// Alias for types.FormData to avoid importing the internal package.
//
// Example:
//
//	form := &httpc.FormData{
//	    Fields: map[string]string{"key": "value"},
//	    Files: map[string]*httpc.FileData{
//	        "file": {Filename: "test.txt", Content: []byte("hello")},
//	    },
//	}
type FormData = types.FormData

// FileData represents a file to be uploaded in a multipart form.
// Alias for types.FileData to avoid importing the internal package.
type FileData = types.FileData

// StreamFileData is one streamed multipart file upload,
// with content from an io.Reader or a file path.
// Alias for types.StreamFileData;
// see that type's doc for the retry/redirect semantics of each source kind.
type StreamFileData = types.StreamFileData

// RequestReader provides read-only access to request data.
// Alias for types.RequestReader to avoid importing the internal package.
type RequestReader = types.RequestReader

// RequestWriter provides write-only access to request data.
// Alias for types.RequestWriter to avoid importing the internal package.
type RequestWriter = types.RequestWriter

// RequestMutator provides read-write access to request data for middleware.
// Alias for types.RequestMutator to avoid importing the internal package.
type RequestMutator = types.RequestMutator

// ResponseReader provides read-only access to response data for middleware.
// Alias for types.ResponseReader to avoid importing the internal package.
type ResponseReader = types.ResponseReader

// ResponseWriter provides write-only access to response data.
// Alias for types.ResponseWriter to avoid importing the internal package.
type ResponseWriter = types.ResponseWriter

// ResponseMutator provides read-write access to response data for middleware.
// Alias for types.ResponseMutator to avoid importing the internal package.
type ResponseMutator = types.ResponseMutator

// Handler processes an HTTP request and returns a response.
// Alias for types.Handler to avoid importing the internal package.
type Handler = types.Handler

// MiddlewareFunc wraps a Handler with pre/post-processing logic.
// Alias for types.MiddlewareFunc to avoid importing the internal package.
type MiddlewareFunc = types.MiddlewareFunc

// BodyKind represents the type of request body for WithBody.
type BodyKind int

const (
	// BodyAuto auto-detects body type based on input data.
	// Auto-detection rules:
	//   - string → text/plain
	//   - []byte → application/octet-stream
	//   - map[string]string → application/x-www-form-urlencoded
	//   - *FormData → multipart/form-data
	//   - io.Reader → passed through (no Content-Type set)
	//   - other types → application/json
	BodyAuto BodyKind = iota

	// BodyJSON forces JSON encoding regardless of input type.
	BodyJSON

	// BodyXML forces XML encoding regardless of input type.
	BodyXML

	// BodyForm forces application/x-www-form-urlencoded encoding.
	// Input must be map[string]string or compatible type.
	BodyForm

	// BodyBinary forces binary/octet-stream encoding.
	// Input must be []byte or string.
	BodyBinary

	// BodyMultipart forces multipart/form-data encoding.
	// Input must be *FormData.
	BodyMultipart
)

// DefaultConfig returns a Config with sensible defaults.
// The returned config is safe for modification.
//
// SSRF protection is on by default (AllowPrivateIPs=false); see SecurityConfig.AllowPrivateIPs.
func DefaultConfig() Config {
	return Config{
		Timeouts: TimeoutConfig{
			Request:        180 * time.Second,
			Dial:           10 * time.Second,
			TLSHandshake:   10 * time.Second,
			ResponseHeader: 0, // Disabled: rely on context timeout (Timeouts.Request / WithTimeout)
			IdleConn:       90 * time.Second,
		},
		Connection: ConnectionConfig{
			MaxIdleConns:      50,
			MaxConnsPerHost:   10,
			ProxyURL:          "",
			EnableSystemProxy: false,
			EnableHTTP2:       true,
			EnableCookies:     false,
			EnableDoH:         false,
			DoHCacheTTL:       5 * time.Minute,
		},
		Security: SecurityConfig{
			TLSConfig:                     nil,
			MinTLSVersion:                 tls.VersionTLS12,
			MaxTLSVersion:                 tls.VersionTLS13,
			InsecureSkipVerify:            false,
			MaxResponseBodySize:           10 * 1024 * 1024,  // 10MB
			MaxDecompressedBodySize:       100 * 1024 * 1024, // 100MB
			AllowPrivateIPs:               false,
			DisablePerRequestSSRFOverride: false,
			ValidateURL:                   true,
			ValidateHeaders:               true,
			StrictContentLength:           true,
			FollowRedirects:               true,
			MaxRedirects:                  10,
		},
		Retry: RetryConfig{
			MaxRetries:         3,
			Delay:              1 * time.Second,
			BackoffFactor:      2.0,
			EnableJitter:       true,
			MaxRetryDelay:      30 * time.Second,
			MaxRetryBodySize:   8 * 1024 * 1024,
			RetryNonIdempotent: false,
			CustomPolicy:       nil,
		},
		Middleware: MiddlewareConfig{
			Middlewares: nil,
		},
		Defaults: RequestDefaults{
			// Shared constant: the fingerprint adapter matches this value exactly,
			// dropping the engine default in favor of the browser preset's UA (see types.DefaultUserAgent).
			UserAgent: types.DefaultUserAgent,
			Headers:   make(map[string]string),
		},
	}
}

// validateDuration validates that a duration is within [0, max].
func validateDuration(field string, d, max time.Duration) error {
	if d < 0 || d > max {
		return fmt.Errorf("%w: %s must be 0-%v, got %v", ErrInvalidTimeout, field, max, d)
	}
	return nil
}

// validateRange validates that an integer is within [0, max].
func validateRange(field string, v, max int) error {
	if v < 0 || v > max {
		return fmt.Errorf("%w: %s must be 0-%d, got %d", ErrInvalidConnection, field, max, v)
	}
	return nil
}

// redirectWhitelistEntryProblem reports why a Security.RedirectWhitelist entry
// can never match a redirect target host, or "" for a usable spelling.
// The whitelist compares url.URL.Hostname() values — a lowercase bare host with
// no scheme, port, brackets, or path — and stores unusable spellings verbatim,
// so they silently block every redirect (fail-closed) with no hint at construction.
// A single colon is a host:port spelling; IPv6 literals carry two or more colons
// and stay valid, as do Unicode (IDN) hosts and "*.wildcard" patterns.
func redirectWhitelistEntryProblem(entry string) string {
	trimmed := strings.TrimSpace(entry)
	switch {
	case trimmed == "":
		return "empty entry"
	case strings.Contains(entry, "://"):
		return "carries a scheme; use the bare hostname (\"example.com\", not \"https://example.com\")"
	case strings.ContainsAny(entry, `/\`):
		return "carries a path separator; use the bare hostname"
	case strings.ContainsAny(entry, "[]"):
		return "uses the bracketed IPv6 form; write the address without brackets (\"2001:db8::1\")"
	case strings.Count(entry, ":") == 1:
		return "carries a port; use the bare hostname (\"example.com\", not \"example.com:8443\")"
	case strings.ContainsAny(trimmed, " \t\n\r"):
		return "contains embedded whitespace"
	}
	return ""
}

// Validate checks the configuration and returns an error describing the first invalid value found,
// or nil if the configuration is valid.
// It is the method form of ValidateConfig, which New and NewDomain call internally;
// call it directly to pre-check a Config before construction (e.g., at startup or config-load time).
//
// Calling Validate on a nil *Config is safe and returns ErrNilConfig.
func (c *Config) Validate() error {
	return ValidateConfig(c)
}

// ValidateConfig validates the configuration and returns an error if invalid.
// A nil cfg returns ErrNilConfig.
// This is called internally by New() but can also be called explicitly.
// Equivalent to (*Config).Validate, which is preferred in new code.
func ValidateConfig(cfg *Config) error {
	if cfg == nil {
		return ErrNilConfig
	}

	// Validate timeouts
	for _, err := range []error{
		validateDuration("Timeouts.Request", cfg.Timeouts.Request, maxTimeout),
		validateDuration("Timeouts.Dial", cfg.Timeouts.Dial, maxTimeout),
		validateDuration("Timeouts.TLSHandshake", cfg.Timeouts.TLSHandshake, maxTimeout),
		validateDuration("Timeouts.ResponseHeader", cfg.Timeouts.ResponseHeader, maxTimeout),
		validateDuration("Timeouts.IdleConn", cfg.Timeouts.IdleConn, maxTimeout),
	} {
		if err != nil {
			return err
		}
	}

	// Validate connection settings
	for _, err := range []error{
		validateRange("Connection.MaxIdleConns", cfg.Connection.MaxIdleConns, maxIdleConns),
		validateRange("Connection.MaxConnsPerHost", cfg.Connection.MaxConnsPerHost, maxConnsPerHost),
	} {
		if err != nil {
			return err
		}
	}
	if cfg.Connection.ProxyURL != "" {
		if _, err := validation.ValidateProxyURL(cfg.Connection.ProxyURL); err != nil {
			return fmt.Errorf("%w: Connection.ProxyURL: %w", ErrInvalidConnection, err)
		}
	}
	for _, proxyURL := range cfg.Connection.ProxyPool {
		if _, err := validation.ValidateProxyURL(proxyURL); err != nil {
			// SECURITY: sanitize before echoing. A misconfigured proxy URL with userinfo,
			// if echoed raw, would print its password into application logs.
			return fmt.Errorf("%w: Connection.ProxyPool entry %q: %w", ErrInvalidConnection, validation.SanitizeURL(proxyURL), err)
		}
	}
	if cfg.Connection.ProxyFailureThreshold < 0 {
		return fmt.Errorf("%w: Connection.ProxyFailureThreshold cannot be negative, got %d", ErrInvalidConnection, cfg.Connection.ProxyFailureThreshold)
	}
	if cfg.Connection.ProxyCooldown < 0 || cfg.Connection.ProxyCooldown > maxTimeout {
		return fmt.Errorf("%w: Connection.ProxyCooldown must be 0-%v, got %v", ErrInvalidConnection, maxTimeout, cfg.Connection.ProxyCooldown)
	}
	for _, code := range cfg.Connection.ProxyRotateOnStatus {
		if code < 100 || code > 599 {
			return fmt.Errorf("%w: Connection.ProxyRotateOnStatus contains invalid HTTP status code %d (must be 100-599)", ErrInvalidConnection, code)
		}
	}
	// Fail fast on the contradictory combination instead of silently ignoring the flag:
	// EnableProxyPoolHTTP2 exists to bring HTTP/2 back for pools,
	// so requesting it while HTTP/2 is off is always a configuration mistake.
	if cfg.Connection.EnableProxyPoolHTTP2 && !cfg.Connection.EnableHTTP2 {
		return fmt.Errorf("%w: Connection.EnableProxyPoolHTTP2 requires Connection.EnableHTTP2 to be set", ErrInvalidConnection)
	}
	if cfg.Connection.DoHCacheTTL < 0 {
		return fmt.Errorf("%w: Connection.DoHCacheTTL cannot be negative, got %v", ErrInvalidConnection, cfg.Connection.DoHCacheTTL)
	}
	if cfg.Connection.MaxResponseHeaderBytes < 0 {
		return fmt.Errorf("%w: Connection.MaxResponseHeaderBytes cannot be negative, got %d", ErrInvalidConnection, cfg.Connection.MaxResponseHeaderBytes)
	}
	if cfg.MaxRoutedClients < 0 {
		// Dual sentinel: ErrInvalidMaxRoutedClients is the correctly-named
		// match; ErrInvalidConnection keeps older errors.Is callers working.
		return fmt.Errorf("%w: MaxRoutedClients cannot be negative, got %d",
			pairedSentinel(ErrInvalidMaxRoutedClients, ErrInvalidConnection), cfg.MaxRoutedClients)
	}

	// Validate security settings
	if cfg.Security.MaxResponseBodySize < 0 || cfg.Security.MaxResponseBodySize > maxResponseBodySize {
		return fmt.Errorf("%w: Security.MaxResponseBodySize must be 0-1GB, got %d", ErrInvalidSecurity, cfg.Security.MaxResponseBodySize)
	}
	if cfg.Security.MaxDecompressedBodySize < 0 || cfg.Security.MaxDecompressedBodySize > maxDecompressedBodySize {
		return fmt.Errorf("%w: Security.MaxDecompressedBodySize must be 0-100MB, got %d", ErrInvalidSecurity, cfg.Security.MaxDecompressedBodySize)
	}
	if cfg.Security.MaxRequestBodySize < 0 || cfg.Security.MaxRequestBodySize > maxResponseBodySize {
		return fmt.Errorf("%w: Security.MaxRequestBodySize must be 0-1GB, got %d", ErrInvalidSecurity, cfg.Security.MaxRequestBodySize)
	}
	if cfg.Security.MinTLSVersion != 0 && cfg.Security.MaxTLSVersion != 0 {
		if cfg.Security.MinTLSVersion > cfg.Security.MaxTLSVersion {
			return fmt.Errorf("%w: Security.MinTLSVersion (%d) must not exceed MaxTLSVersion (%d)", ErrInvalidSecurity, cfg.Security.MinTLSVersion, cfg.Security.MaxTLSVersion)
		}
	}
	// Validate the EFFECTIVE pair too:
	// resolveTLSVersions fills the defaults (0 → min TLS 1.2 / max TLS 1.3),
	// so a hand-built Config with only one bound set, e.g. MaxTLSVersion = TLS 1.1,
	// passes the raw comparison above yet yields min > max —
	// which would otherwise surface as a confusing handshake-time failure,
	// instead of a construction-time error.
	if minV, maxV := resolveTLSVersions(cfg); minV > maxV {
		return fmt.Errorf("%w: Security.MinTLSVersion (effective %s) must not exceed MaxTLSVersion (effective %s)", ErrInvalidSecurity, tls.VersionName(minV), tls.VersionName(maxV))
	}
	// Reject values outside the tls.VersionTLS* constant range;
	// crypto/tls would otherwise fail only at handshake time with a confusing error.
	// Extend the bounds when Go defines new TLS versions.
	for _, v := range []struct {
		name  string
		value uint16
	}{
		{"Security.MinTLSVersion", cfg.Security.MinTLSVersion},
		{"Security.MaxTLSVersion", cfg.Security.MaxTLSVersion},
	} {
		if v.value != 0 && (v.value < tls.VersionTLS10 || v.value > tls.VersionTLS13) {
			return fmt.Errorf("%w: %s must be a tls.VersionTLS* constant (TLS 1.0-1.3), got %d", ErrInvalidSecurity, v.name, v.value)
		}
	}
	// TLS 1.0/1.1 are deprecated (RFC 8996): reject an explicit floor below TLS 1.2 at construction,
	// instead of surfacing handshake-time weaknesses.
	if cfg.Security.MinTLSVersion != 0 && cfg.Security.MinTLSVersion < tls.VersionTLS12 {
		return fmt.Errorf("%w: Security.MinTLSVersion (%s) is below the supported floor (TLS 1.2); TLS 1.0/1.1 are deprecated (RFC 8996)", ErrInvalidSecurity, tls.VersionName(cfg.Security.MinTLSVersion))
	}
	// Parse each CIDR solely to validate it here; parseSSRFExemptCIDRs re-parses it after copyConfig,
	// building the engine-side cache. The double parse is accepted:
	// ValidateConfig must work standalone, and this runs only once per client construction.
	for _, cidr := range cfg.Security.SSRFExemptCIDRs {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("%w: Security.SSRFExemptCIDRs: invalid CIDR %q: %w", ErrInvalidSecurity, cidr, err)
		}
	}
	for _, entry := range cfg.Security.RedirectWhitelist {
		if reason := redirectWhitelistEntryProblem(entry); reason != "" {
			return fmt.Errorf("%w: Security.RedirectWhitelist entry %q: %s", ErrInvalidSecurity, entry, reason)
		}
	}

	// Opt-in resolve cache: only validated when enabled;
	// zero TTL/entries take documented defaults at conversion time.
	if cfg.Security.SSRFResolveCacheEnabled {
		if ttl := cfg.Security.SSRFResolveCacheTTL; ttl != 0 && (ttl < time.Second || ttl > 10*time.Minute) {
			return fmt.Errorf("%w: Security.SSRFResolveCacheTTL must be 0 (default 60s) or in [1s, 10m], got %v", ErrInvalidSecurity, ttl)
		}
		if n := cfg.Security.SSRFResolveCacheMaxEntries; n != 0 && (n < 1 || n > 65536) {
			return fmt.Errorf("%w: Security.SSRFResolveCacheMaxEntries must be 0 (default 1024) or in [1, 65536], got %d", ErrInvalidSecurity, n)
		}
	}

	// SensitiveHeaders entries are header names only;
	// validate them with the same key rules as WithHeader (empty value passes: only the key is checked).
	// Canonicalization happens in convertToEngineConfig.
	for _, h := range cfg.Security.SensitiveHeaders {
		if err := validation.ValidateHeaderKeyValue(h, ""); err != nil {
			return fmt.Errorf("%w: Security.SensitiveHeaders %q: %w", ErrInvalidSecurity, h, err)
		}
	}

	// Validate the TLS fingerprint against the preset registry (short aliases resolve first).
	// Values that shape the ClientHello via a custom TLSConfig are mutually exclusive with spoofing:
	// silently ignoring either side would produce a fingerprint neither party configured.
	// Certificate pinning combines with spoofing:
	// the pinner runs as VerifyPeerCertificate on the fingerprinted handshake.
	if fp := cfg.Security.TLSFingerprint; fp != "" {
		if _, ok := fingerprint.ResolvePresetName(fp); !ok {
			return fmt.Errorf("%w: Security.TLSFingerprint %q is not a known browser preset (examples: chrome-latest, chrome-windows, chrome-android, firefox-latest; short aliases: chrome, firefox)", ErrInvalidSecurity, fp)
		}
		if cfg.Security.TLSConfig != nil {
			return fmt.Errorf("%w: Security.TLSFingerprint and Security.TLSConfig are mutually exclusive — a custom tls.Config cannot shape a spoofed ClientHello", ErrInvalidSecurity)
		}
	}

	// Validate retry settings
	if cfg.Retry.MaxRetries < 0 || cfg.Retry.MaxRetries > maxRetryAttempts {
		return fmt.Errorf("%w: Retry.MaxRetries must be 0-%d, got %d", ErrInvalidRetry, maxRetryAttempts, cfg.Retry.MaxRetries)
	}
	if cfg.Retry.Delay < 0 || cfg.Retry.Delay > maxTimeout {
		return fmt.Errorf("%w: Retry.Delay must be 0-%v, got %v", ErrInvalidRetry, maxTimeout, cfg.Retry.Delay)
	}
	// NaN escapes both range comparisons (every NaN comparison is false),
	// and would collapse retry backoff to ~zero from the second attempt on —
	// silently losing thundering-herd protection. ±Inf is caught by the range check itself.
	if math.IsNaN(cfg.Retry.BackoffFactor) {
		return fmt.Errorf("%w: Retry.BackoffFactor must be %.1f-%.1f, got NaN", ErrInvalidRetry, minBackoffFactor, maxBackoffFactor)
	}
	if cfg.Retry.BackoffFactor < minBackoffFactor || cfg.Retry.BackoffFactor > maxBackoffFactor {
		return fmt.Errorf("%w: Retry.BackoffFactor must be %.1f-%.1f, got %.1f", ErrInvalidRetry, minBackoffFactor, maxBackoffFactor, cfg.Retry.BackoffFactor)
	}
	if cfg.Retry.MaxRetryDelay < 0 || cfg.Retry.MaxRetryDelay > maxTimeout {
		return fmt.Errorf("%w: Retry.MaxRetryDelay must be 0-%v, got %v", ErrInvalidRetry, maxTimeout, cfg.Retry.MaxRetryDelay)
	}
	if cfg.Retry.MaxRetryBodySize < 0 {
		return fmt.Errorf("%w: Retry.MaxRetryBodySize must be >= 0, got %d", ErrInvalidRetry, cfg.Retry.MaxRetryBodySize)
	}

	// Validate redirects and request defaults
	if cfg.Security.MaxRedirects < 0 || cfg.Security.MaxRedirects > maxRedirectLimit {
		return fmt.Errorf("%w: Security.MaxRedirects must be 0-%d, got %d", ErrInvalidMaxRedirects, maxRedirectLimit, cfg.Security.MaxRedirects)
	}
	if len(cfg.Defaults.UserAgent) > maxUserAgentLen || !validation.IsValidHeaderString(cfg.Defaults.UserAgent) {
		// Dual sentinel: ErrInvalidUserAgent is the correctly-named match;
		// ErrInvalidMiddleware keeps older errors.Is callers working.
		return fmt.Errorf("%w: Defaults.UserAgent invalid: max %d chars, no control characters",
			pairedSentinel(ErrInvalidUserAgent, ErrInvalidMiddleware), maxUserAgentLen)
	}
	// Sorted order (see sortedKeys / WithHeaderMap) makes the reported offending key deterministic,
	// regardless of Go's randomized map iteration.
	for _, key := range sortedKeys(cfg.Defaults.Headers) {
		if err := validation.ValidateHeaderKeyValue(key, cfg.Defaults.Headers[key]); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrInvalidHeader, key, err)
		}
	}

	return nil
}

// parseSSRFExemptCIDRs parses and caches CIDR networks from SSRFExemptCIDRs.
// Called after copyConfig (in validatedCopy),
// so the cache is stored on the private copy rather than the caller's original Config.
// ValidateConfig parses the same strings independently (see the note there);
// this pass stores the parsed *net.IPNet values for the engine.
func (c *Config) parseSSRFExemptCIDRs() error {
	if len(c.Security.SSRFExemptCIDRs) == 0 {
		return nil
	}
	c.parsedCIDRs = make([]*net.IPNet, 0, len(c.Security.SSRFExemptCIDRs))
	for _, cidr := range c.Security.SSRFExemptCIDRs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			return fmt.Errorf("%w: Security.SSRFExemptCIDRs: invalid CIDR %q: %w", ErrInvalidSecurity, cidr, err)
		}
		c.parsedCIDRs = append(c.parsedCIDRs, network)
	}
	return nil
}

// String returns a safe string representation of the Config.
// Sensitive values are masked:
//   - ProxyURL credentials (user:pass@host -> ***:***@host)
//   - TLSConfig displays as <configured> or <default>
//   - Headers are not displayed (may contain sensitive data)
func (c *Config) String() string {
	if c == nil {
		return "Config{<nil>}"
	}

	b, ok := configBuilderPool.Get().(*bytes.Buffer)
	if !ok || b == nil {
		b = &bytes.Buffer{}
	}
	b.Reset()
	b.Grow(512)

	var numBuf [20]byte

	b.WriteString("Config{Timeouts:{Request: ")
	b.WriteString(c.Timeouts.Request.String())
	b.WriteString(", Dial: ")
	b.WriteString(c.Timeouts.Dial.String())
	b.WriteString(", TLSHandshake: ")
	b.WriteString(c.Timeouts.TLSHandshake.String())

	b.WriteString("}, Connection:{MaxIdleConns: ")
	b.Write(strconv.AppendInt(numBuf[:0], int64(c.Connection.MaxIdleConns), 10))
	b.WriteString(", MaxConnsPerHost: ")
	b.Write(strconv.AppendInt(numBuf[:0], int64(c.Connection.MaxConnsPerHost), 10))
	b.WriteString(", ProxyURL: ")
	b.WriteString(maskProxyURL(c.Connection.ProxyURL))
	b.WriteString(", ProxyPool: ")
	b.Write(strconv.AppendInt(numBuf[:0], int64(len(c.Connection.ProxyPool)), 10))

	b.WriteString("}, Security:{TLSConfig: ")
	if c.Security.TLSConfig != nil {
		b.WriteString("<configured>")
	} else {
		b.WriteString("<default>")
	}
	b.WriteString(", InsecureSkipVerify: ")
	b.WriteString(strconv.FormatBool(c.Security.InsecureSkipVerify))
	b.WriteString(", TLSFingerprint: ")
	if c.Security.TLSFingerprint == "" {
		b.WriteString("<disabled>")
	} else {
		b.WriteString(c.Security.TLSFingerprint)
	}
	b.WriteString(", AllowPrivateIPs: ")
	b.WriteString(strconv.FormatBool(c.Security.AllowPrivateIPs))
	b.WriteString(", DisablePerRequestSSRFOverride: ")
	b.WriteString(strconv.FormatBool(c.Security.DisablePerRequestSSRFOverride))
	b.WriteString(", CertPinning: ")
	if c.Security.CertificatePinner != nil {
		b.WriteString("<configured>")
	} else {
		b.WriteString("<disabled>")
	}
	b.WriteString(", FollowRedirects: ")
	b.WriteString(strconv.FormatBool(c.Security.FollowRedirects))

	b.WriteString("}, Retry:{MaxRetries: ")
	b.Write(strconv.AppendInt(numBuf[:0], int64(c.Retry.MaxRetries), 10))
	b.WriteString(", BackoffFactor: ")
	b.WriteString(strconv.FormatFloat(c.Retry.BackoffFactor, 'f', 1, 64))

	b.WriteString("}, Middleware:{Middlewares: ")
	b.Write(strconv.AppendInt(numBuf[:0], int64(len(c.Middleware.Middlewares)), 10))

	b.WriteString("}, Defaults:{UserAgent: ")
	// Cut at a rune boundary; a byte-split of a multi-byte UA renders as mojibake in the debug string.
	ua := truncateAtRuneBoundary(c.Defaults.UserAgent, 50)
	if len(c.Defaults.UserAgent) > 50 {
		ua += "..."
	}
	b.WriteString(ua)

	b.WriteString("}}")
	result := b.String() // String() copies; nothing aliases the pooled buffer
	// Guard against retaining an oversized backing array in the pool —
	// matches the cap guards on resultBuilderPool, formBuilderPool, and the engine text-buffer pool.
	if b.Cap() <= maxConfigBuilderCap {
		configBuilderPool.Put(b)
	}
	return result
}

// maxConfigBuilderCap bounds the backing array retained by configBuilderPool,
// mirroring the cap guards on resultBuilderPool / formBuilderPool.
const maxConfigBuilderCap = 1024

// configBuilderPool reduces buffer allocations in Config.String(). It pools *bytes.Buffer —
// NOT strings.Builder (whose Reset discards the backing array, retaining only the ~32-byte header);
// bytes.Buffer.Reset keeps the backing slice, so reused buffers skip the regrow.
// String() itself returns an independent copy — only Bytes() aliases the live buffer.
var configBuilderPool = sync.Pool{
	New: func() any {
		return &bytes.Buffer{}
	},
}

// maskProxyURL masks credentials in a proxy URL for safe logging.
// Returns the URL with credentials replaced by "***:***".
func maskProxyURL(proxyURL string) string {
	return validation.SanitizeURL(proxyURL)
}
