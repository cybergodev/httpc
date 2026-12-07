# Configuration

This guide covers all configuration options for HTTPC clients.

> **Prerequisite**: This guide assumes you understand the [Client Setup pattern](01_getting-started.md#common-patterns) from the Getting Started guide.

## Table of Contents

- [Default Configuration](#default-configuration)
- [Security Presets](#security-presets)
- [Custom Configuration](#custom-configuration)
- [TLS Configuration](#tls-configuration)
- [Configuration Reference](#configuration-reference)

## Default Configuration

The library provides secure and optimized defaults that work for most use cases:

```go
client, err := httpc.NewDefault()
if err != nil {
    log.Fatal(err)
}
defer client.Close()
```

**Default values:**

Timeouts:
- Timeouts.Request: 180 seconds (3 minutes)
- Timeouts.Dial: 10 seconds
- Timeouts.TLSHandshake: 10 seconds
- Timeouts.ResponseHeader: 0 (disabled, uses context-level timeout)
- Timeouts.IdleConn: 90 seconds

Connection:
- Connection.MaxIdleConns: 50
- Connection.MaxConnsPerHost: 10
- Connection.EnableHTTP2: true
- Connection.EnableCookies: false

Security:
- Security.MinTLSVersion: TLS 1.2
- Security.MaxTLSVersion: TLS 1.3
- Security.MaxResponseBodySize: 10 MB
- Security.AllowPrivateIPs: false
- Security.StrictContentLength: true
- Security.ValidateURL: true
- Security.ValidateHeaders: true
- Security.MaxDecompressedBodySize: 100 MB

Retry:
- Retry.MaxRetries: 3
- Retry.Delay: 1 second
- Retry.BackoffFactor: 2.0
- Retry.EnableJitter: true
- Retry.MaxRetryDelay: 30 seconds
- Retry.RetryNonIdempotent: false (POST/PATCH execute exactly once)

Defaults (Request Defaults):
- Defaults.UserAgent: "httpc/1.0"

Redirect policy (Security):
- Security.FollowRedirects: true
- Security.MaxRedirects: 10

## Security Presets

Choose the right security level for your use case.

### Permissive (Development/Testing)

For development environments and internal APIs:

```go
client, err := httpc.New(httpc.TestingConfig())
if err != nil {
    log.Fatal(err)
}
defer client.Close()
```

**Settings:**
- TLS: 1.2-1.3 (Security.InsecureSkipVerify: true)
- Timeouts.Request: 180 seconds (inherited from default)
- Timeouts.Dial: 5 seconds
- Timeouts.TLSHandshake: 5 seconds
- Timeouts.ResponseHeader: 0 (disabled, uses context-level timeout)
- Timeouts.IdleConn: 30 seconds
- Retry.MaxRetries: 1
- Retry.Delay: 100 milliseconds
- Retry.BackoffFactor: 2.0 (inherited)
- Retry.EnableJitter: false
- Retry.MaxRetryDelay: 30 seconds (inherited)
- Connection.MaxIdleConns: 10
- Connection.MaxConnsPerHost: 5
- Security.MaxResponseBodySize: 10 MB
- Security.AllowPrivateIPs: true
- Security.ValidateURL: false
- Security.ValidateHeaders: false
- Security.MaxDecompressedBodySize: 100 MB
- Connection.EnableHTTP2: false
- Connection.EnableCookies: true
- Defaults.UserAgent: "httpc-test/1.0"

**Use Cases:**
- Development environments
- Testing with localhost/127.0.0.1
- Local development
- Testing with self-signed certificates

**⚠️ WARNING:** This config disables security features and should NEVER be used in production.

### Balanced (Default)

For most applications:

```go
client, err := httpc.NewDefault()  // Uses balanced defaults
// Or explicitly:
client, err := httpc.New(httpc.DefaultConfig())
```

**Settings:**
- TLS: 1.2-1.3 (modern security)
- Timeouts.Request: 180 seconds (3 minutes)
- Retry.MaxRetries: 3
- Retry.Delay: 1 second
- Retry.BackoffFactor: 2.0
- Connection.MaxIdleConns: 50
- Connection.MaxConnsPerHost: 10
- Security.MaxResponseBodySize: 10 MB
- Security.AllowPrivateIPs: false
- Connection.EnableHTTP2: true
- Security.FollowRedirects: true
- Security.MaxRedirects: 10
- Connection.EnableCookies: false

**Use Cases:**
- Most applications
- Public APIs
- Standard web services
- Microservices communication

**✅ Recommended:** This is the default and works for 90% of use cases.

### High Throughput (Performance)

For high-throughput scenarios with larger connection pools:

```go
client, err := httpc.New(httpc.PerformanceConfig())
if err != nil {
    log.Fatal(err)
}
defer client.Close()
```

**Settings:**
- TLS: 1.2-1.3 (modern security)
- Timeouts.Request: 60 seconds
- Timeouts.Dial: 15 seconds
- Timeouts.TLSHandshake: 15 seconds
- Timeouts.ResponseHeader: 0 (disabled, uses context-level timeout)
- Timeouts.IdleConn: 120 seconds
- Connection.MaxIdleConns: 100
- Connection.MaxConnsPerHost: 20
- Connection.EnableCookies: true
- Security.MaxResponseBodySize: 50 MB
- Security.StrictContentLength: false
- Security.ValidateURL: true
- Security.ValidateHeaders: true
- Retry.MaxRetries: 3 (inherited)
- Retry.Delay: 500 milliseconds
- Retry.BackoffFactor: 1.5
- Retry.EnableJitter: true
- Retry.MaxRetryDelay: 30 seconds (inherited)

**Use Cases:**
- High-throughput API clients
- Microservices communication with low latency
- Batch processing with many concurrent requests
- CDN or internal service polling

### Minimal (Lightweight)

For simple, one-off requests without retries or redirects:

```go
client, err := httpc.New(httpc.MinimalConfig())
if err != nil {
    log.Fatal(err)
}
defer client.Close()
```

**Settings:**
- TLS: 1.2-1.3 (modern security)
- Timeouts.Request: 180 seconds (inherited from default)
- Timeouts.Dial: 5 seconds
- Timeouts.TLSHandshake: 5 seconds
- Timeouts.ResponseHeader: 0 (disabled, uses context-level timeout)
- Timeouts.IdleConn: 30 seconds
- Connection.MaxIdleConns: 10
- Connection.MaxConnsPerHost: 2
- Security.MaxResponseBodySize: 1 MB
- Security.ValidateURL: true
- Security.ValidateHeaders: true
- Retry.MaxRetries: 0 (disabled)
- Retry.Delay: 0
- Retry.BackoffFactor: 1.0
- Retry.EnableJitter: false
- Security.FollowRedirects: false

**Use Cases:**
- Simple one-off HTTP requests
- CLI tools with minimal overhead
- Embedded devices with limited resources
- Scripts that don't need retries

### Strict (High Security)

For high-security environments and compliance:

```go
client, err := httpc.New(httpc.SecureConfig())
if err != nil {
    log.Fatal(err)
}
defer client.Close()
```

**Settings:**
- TLS: 1.2-1.3 (modern security)
- Timeouts.Request: 15 seconds
- Timeouts.Dial: 5 seconds
- Timeouts.TLSHandshake: 5 seconds
- Timeouts.ResponseHeader: 10 seconds (transport-level defense-in-depth)
- Timeouts.IdleConn: 30 seconds
- Retry.MaxRetries: 1
- Retry.Delay: 2 seconds
- Retry.BackoffFactor: 2.0 (inherited)
- Retry.EnableJitter: true
- Retry.MaxRetryDelay: 30 seconds (inherited)
- Connection.MaxIdleConns: 20
- Connection.MaxConnsPerHost: 5
- Security.MaxResponseBodySize: 5 MB
- Security.AllowPrivateIPs: false
- Security.ValidateURL: true
- Security.ValidateHeaders: true
- Connection.EnableHTTP2: true
- Security.FollowRedirects: false
- Connection.EnableCookies: true (jar wired with `publicsuffix.List`)
- Security.BlockBenchmarkRange: true

**Use Cases:**
- Financial services (PCI DSS compliance)
- Healthcare (HIPAA compliance)
- Government systems (FIPS compliance)
- High-security environments
- Payment processing

**🔒 Security:** Maximum security with minimal attack surface.

## Custom Configuration

For fine-grained control, create a custom configuration:

```go
config := httpc.Config{
    // Network settings
    Timeouts: httpc.TimeoutConfig{
        Request: 30 * time.Second,
    },
    Connection: httpc.ConnectionConfig{
        MaxIdleConns:    100,
        MaxConnsPerHost: 20,
        EnableHTTP2:     true,
        EnableCookies:   false,
    },

    // Security settings
    Security: httpc.SecurityConfig{
        MinTLSVersion:       tls.VersionTLS12,
        MaxTLSVersion:       tls.VersionTLS13,
        InsecureSkipVerify:  false,
        MaxResponseBodySize: 50 * 1024 * 1024, // 50 MB
        AllowPrivateIPs:     false,
        StrictContentLength: true,
        FollowRedirects:     true,

        // Full-stack browser transport fingerprinting (TLS + HTTP/2 +
        // ordered header block). Empty = standard stack. See README section
        // "Browser Transport Fingerprinting" for preset names and semantics.
        // TLSFingerprint: "chrome-latest",
    },

    // Retry settings
    Retry: httpc.RetryConfig{
        MaxRetries:    3,
        Delay:         1 * time.Second,
        BackoffFactor: 2.0,
    },

    // Request defaults
    Defaults: httpc.RequestDefaults{
        UserAgent: "MyApp/1.0",
        Headers: map[string]string{
            "Accept": "application/json",
        },
    },
}

client, err := httpc.New(config)
if err != nil {
    log.Fatal(err)
}
defer client.Close()
```

### Modifying Presets

Start with a preset and customize:

```go
config := httpc.DefaultConfig()
config.Timeouts.Request = 30 * time.Second
config.Retry.MaxRetries = 3
config.Defaults.UserAgent = "MyApp/1.0"

client, err := httpc.New(config)
```

## TLS Configuration

### Basic TLS Configuration

```go
import "crypto/tls"

config := httpc.DefaultConfig()
config.Security.TLSConfig = &tls.Config{
    MinVersion: tls.VersionTLS12,
    MaxVersion: tls.VersionTLS13,
}

client, err := httpc.New(config)
```

### Custom Cipher Suites

```go
config := httpc.DefaultConfig()
config.Security.TLSConfig = &tls.Config{
    MinVersion: tls.VersionTLS12,
    CipherSuites: []uint16{
        tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    },
}

client, err := httpc.New(config)
```

### Client Certificates

```go
cert, err := tls.LoadX509KeyPair("client.crt", "client.key")
if err != nil {
    log.Fatal(err)
}

config := httpc.DefaultConfig()
config.Security.TLSConfig = &tls.Config{
    Certificates: []tls.Certificate{cert},
}

client, err := httpc.New(config)
```

### Custom CA Certificates

```go
caCert, err := os.ReadFile("ca.crt")
if err != nil {
    log.Fatal(err)
}

caCertPool := x509.NewCertPool()
caCertPool.AppendCertsFromPEM(caCert)

config := httpc.DefaultConfig()
config.Security.TLSConfig = &tls.Config{
    RootCAs: caCertPool,
}

client, err := httpc.New(config)
```

### Skip TLS Verification (Testing Only)

```go
// WARNING: Only for testing! Never use in production!
config := httpc.DefaultConfig()
config.Security.InsecureSkipVerify = true

client, err := httpc.New(config)
```

## Configuration Reference

### Timeouts

| Field                        | Type            | Default | Description                      |
|------------------------------|-----------------|---------|----------------------------------|
| `Timeouts.Request`           | `time.Duration` | 180s    | Overall request timeout (including retries) |
| `Timeouts.Dial`              | `time.Duration` | 10s     | Dial timeout                     |
| `Timeouts.TLSHandshake`     | `time.Duration` | 10s     | TLS handshake timeout            |
| `Timeouts.ResponseHeader`    | `time.Duration` | 0       | Response header timeout (0 = disabled, uses context-level timeout) |
| `Timeouts.IdleConn`          | `time.Duration` | 90s     | Idle connection timeout          |

### Connection

| Field                              | Type            | Default | Description                                  |
|------------------------------------|-----------------|---------|----------------------------------------------|
| `Connection.MaxIdleConns`          | `int`           | 50      | Max idle connections (all hosts)             |
| `Connection.MaxConnsPerHost`       | `int`           | 10      | Max connections per host                     |
| `Connection.ProxyURL`              | `string`        | ""      | Proxy server URL                             |
| `Connection.EnableSystemProxy`     | `bool`          | false   | Use system proxy settings (static proxy only — no PAC/WPAD; see [Proxy](12_proxy.md)) |
| `Connection.ProxyPool`             | `[]string`      | nil     | Proxy server URLs for rotation (priority: lower than ProxyURL, higher than EnableSystemProxy) |
| `Connection.ProxyPoolStrategy`     | `ProxyStrategy` | RoundRobin | Strategy for selecting proxies from pool |
| `Connection.ProxyFailureThreshold` | `int`           | 0 (defaults to 3) | Consecutive connection failures before circuit-breaking a proxy |
| `Connection.ProxyCooldown`         | `time.Duration` | 0 (defaults to 30s) | How long a circuit-broken proxy stays out of rotation |
| `Connection.ProxyRotateOnStatus`   | `[]int`         | nil     | HTTP status codes that trigger proxy rotation (with a pool longer than 1 and no `ProxyURL`, the retry budget is raised to `len(ProxyPool)-1` even from an explicit `Retry.MaxRetries = 0`; status-based rotation does not circuit-break the proxy, unlike connection failures) |
| `Connection.ProxyRotatePerRequest` | `bool`          | false   | Close idle connections before each request so the transport re-evaluates the proxy pool, guaranteeing per-request rotation (adds overhead: no connection reuse). Requires ProxyPool; no effect with ProxyURL |
| `Connection.EnableHTTP2`           | `bool`          | true    | Enable HTTP/2                                |
| `Connection.EnableCookies`         | `bool`          | false   | Enable automatic cookie jar                  |
| `Connection.PublicSuffixList`      | `cookiejar.PublicSuffixList` | nil | Public-suffix database for the cookie jar (recommended: `golang.org/x/net/publicsuffix.List`); without one the jar accepts cookies on public suffixes (supercookies). Zero-dependency field — the type is the stdlib interface. The cookie-enabled presets (`SecureConfig()`, `PerformanceConfig()`) wire `publicsuffix.List` for you |
| `Connection.EnableDoH`             | `bool`          | false   | Enable DNS-over-HTTPS resolution             |
| `Connection.DoHCacheTTL`           | `time.Duration` | 5m      | DoH DNS cache TTL                            |
| `Connection.DoHFailClosed`         | `bool`          | false   | When every DoH provider fails: false (default) falls back to the system resolver — with a one-time stderr warning when the degradation actually runs; true returns the joined provider errors and never consults the OS resolver (a network-level blocker can otherwise force plaintext DNS). No effect when `EnableDoH` is false |
| `Connection.MaxResponseHeaderBytes`| `int64`         | 0       | Max server response header size (0 = Go stdlib default 1MB) |

### Security

| Field                           | Type          | Default | Description                        |
|---------------------------------|---------------|---------|------------------------------------|
| `Security.MinTLSVersion`        | `uint16`      | TLS 1.2 | Minimum TLS version (floor TLS 1.2 — explicit 1.0/1.1 rejected; deprecated by RFC 8996) |
| `Security.MaxTLSVersion`        | `uint16`      | TLS 1.3 | Maximum TLS version                |
| `Security.InsecureSkipVerify`   | `bool`        | false   | Skip TLS verification (dangerous)  |
| `Security.MaxResponseBodySize`  | `int64`       | 10 MB   | Max response body size             |
| `Security.MaxRequestBodySize`   | `int64`       | 0 (no limit; no fallback) | Max request body size. Known body types are sized before sending; `io.Reader` bodies are enforced at send time by a counting reader that aborts the transfer once the limit is crossed |
| `Security.MaxDecompressedBodySize` | `int64`    | 100 MB  | Max decompressed response body size for gzip/deflate/br/zstd responses (decompression bomb protection) |
| `Security.AllowPrivateIPs`      | `bool`        | false   | Allow private IP addresses (SSRF protection) |
| `Security.DisablePerRequestSSRFOverride` | `bool` | false | Ignore per-request `WithAllowPrivateIPs` overrides entirely (both directions) — locks the client's configured SSRF stance (`SecureConfig` sets this) |
| `Security.BlockBenchmarkRange`  | `bool`        | false   | Also block 198.18.0.0/15 (RFC 2544 benchmarking range) in every SSRF layer. Default false because Clash/Surge-style proxy tools allocate their fake-IP pool there; enable it when the runtime does not run such a tool — in enterprise networks the range can be real internal infrastructure. Set to true by `SecureConfig()`; still exemptable via `SSRFExemptCIDRs` |
| `Security.SSRFExemptCIDRs`      | `[]string`    | nil     | CIDR ranges exempt from private IP blocking |
| `Security.SSRFResolveCacheEnabled` | `bool`     | false   | Cache SSRF resolve-and-filter verdicts for the per-request validation layers (proxied-target guard, fingerprint pre-flight) so repeat hostnames do not each pay a DNS resolution. Residual, accepted by opting in: a verdict is trusted for the TTL, so DNS rebinding within the window is not caught by these layers; the enforcing dial layers always resolve fresh. No effect when `AllowPrivateIPs` is true or for IP-literal targets; DNS errors are never cached |
| `Security.SSRFResolveCacheTTL`  | `time.Duration` | 60s (when enabled) | Trust window for cached verdicts (0 = default; range [1s, 10m]) |
| `Security.SSRFResolveCacheMaxEntries` | `int`  | 1024 (when enabled) | Cache bound; at capacity expired entries are dropped first and new entries are served uncached (0 = default; range [1, 65536]) |
| `Security.StrictContentLength`  | `bool`        | true    | Enforce Content-Length validation  |
| `Security.TLSConfig`            | `*tls.Config` | nil     | Custom TLS configuration           |
| `Security.ValidateURL`          | `bool`        | true    | Enable URL validation              |
| `Security.ValidateHeaders`      | `bool`        | true    | Enable header validation (CRLF prevention) |
| `Security.RedirectWhitelist`    | `[]string`    | nil     | Allowed domains for redirects      |
| `Security.SensitiveHeaders`     | `[]string`    | nil     | Extra header names stripped on cross-origin redirects, in addition to the built-in set (Authorization, Proxy-Authorization, Cookie, X-Api-Key, X-Auth-Token). Use for custom credential headers (e.g. `X-Secret-Key`) so an open redirect cannot leak them; matching is case-insensitive |
| `Security.FollowRedirects`      | `bool`        | true    | Follow HTTP redirects              |
| `Security.MaxRedirects`         | `int`         | 10      | Maximum redirects to follow        |
| `Security.CertificatePinner`    | `CertificatePinner` | nil | Certificate pinning for MITM defense (see `NewSPKIHashPinner`, `NewPublicKeyPinner`) |
| `Security.TLSFingerprint`       | `string`      | ""      | Browser TLS-fingerprint preset (e.g. `chrome-latest`, `firefox-windows`); replaces the transport with a browser emulation — see the README section "Browser Transport Fingerprinting" |
| `Security.TLSFingerprintDisableSessionTickets` | `bool` | false | Force a full TLS handshake on every fingerprinted connection (Chrome profiles resume sessions by default) |
| `Security.DisableRedirectOriginRefererRewrite` | `bool` | false | Opt out of the browser-fetch redirect rewrite on the fingerprint path: by default a cross-origin hop sets `Origin: null` and recomputes `Referer` under the declared `Referrer-Policy` (same-origin hops and first hops keep their bytes); true restores the byte-for-byte inheritance of earlier releases |

**Note:** URL and header validation are enabled by default for security.

**SSRF and proxies:** when a proxy (`Connection.ProxyURL`, `ProxyPool`, or system proxy) is active, httpc resolves and validates the target hostname locally before the proxy carries the request, rejecting it when every resolved address is blocked — the same private/reserved/link-local rules as the direct path. This runs only while `AllowPrivateIPs` is `false` (the default) and honors the per-request `WithAllowPrivateIPs` override — unless `Security.DisablePerRequestSSRFOverride` is set, which locks the client's configured SSRF stance. Two caveats: the check is **fail-closed on local DNS** (a hostname this process cannot resolve is rejected even if the proxy could resolve it — reach intranet hosts via `Security.SSRFExemptCIDRs` or opt out with `AllowPrivateIPs: true`), and the direct path's **DNS-rebinding guarantee does not extend** to proxied requests (the proxy still performs its own second resolution). See `SECURITY.md` §2.

### Retry

| Field                    | Type            | Default | Description                |
|--------------------------|-----------------|---------|----------------------------|
| `Retry.MaxRetries`       | `int`           | 3       | Maximum retry attempts     |
| `Retry.Delay`            | `time.Duration` | 1s      | Initial retry delay        |
| `Retry.BackoffFactor`    | `float64`       | 2.0     | Exponential backoff factor |
| `Retry.EnableJitter`     | `bool`          | true    | Enable jitter in retry delay |
| `Retry.MaxRetryDelay`    | `time.Duration` | 30s     | Cap on maximum delay between retries |
| `Retry.MaxRetryBodySize` | `int64`         | 8 MB    | Cap on the retry pre-buffer of `io.Reader` bodies in bytes (0 = 8MB default); a body exceeding the cap fails before the first attempt. Ownership: an `io.Reader` body is consumed and closed by the engine (net/http semantics); pass `[]byte`/`*bytes.Reader` to retain reuse |
| `Retry.RetryNonIdempotent` | `bool`        | false   | Retry non-idempotent methods (POST/PATCH/custom) — see note below |
| `Retry.CustomPolicy`     | `RetryPolicy`   | nil     | Custom retry logic override |

**Note:** If Retry-After header is present in the response, its value takes precedence (capped at 60s).

**Retry idempotency (default since v1.6.3):** retries apply only to idempotent methods (GET, HEAD, OPTIONS, TRACE, PUT, DELETE). A POST or PATCH executes exactly once even when `MaxRetries > 0` — a timeout or retryable 5xx may arrive *after* the server committed the operation, and replaying the body could duplicate it (double payment, double insert). To opt in for a replay-tolerant endpoint, set `Retry.RetryNonIdempotent: true` on the Config, or scope it to a single request with `WithRetryNonIdempotent(true)`. Idempotency keys are the safer server-side companion either way.

### Middleware

| Field                        | Type                | Default     | Description                      |
|------------------------------|---------------------|-------------|----------------------------------|
| `Middleware.Middlewares`     | `[]MiddlewareFunc`  | nil         | Middleware chain for request/response interception |

### Defaults (Request Defaults)

Per-request defaults applied to every outgoing request: User-Agent and default
headers. Redirect policy lives under Security (see the Security table above).

| Field                        | Type                | Default     | Description                      |
|------------------------------|---------------------|-------------|----------------------------------|
| `Defaults.UserAgent`         | `string`            | "httpc/1.0" | User-Agent header                |
| `Defaults.Headers`           | `map[string]string` | empty map (initialized) | Default headers for all requests |

### Top-Level (Routing Cache)

| Field                        | Type                | Default     | Description                      |
|------------------------------|---------------------|-------------|----------------------------------|
| `MaxRoutedClients`           | `int`               | 0 (→ 64)    | Capacity of the package-level routed-client cache (`WithProxy` / `WithSystemProxy` / `WithTLSFingerprint` clients created by package-level calls). Eviction is FIFO without Close (in-flight requests keep working; idle connections drain via the idle timeout) — call `CloseRoutedClients()` for deterministic shutdown. Zero leaves the current cap unchanged; any `New`/`NewDomain` with a non-zero value adopts it (last explicit value wins). Default when never set: `DefaultMaxRoutedClients` (64) |

## Best Practices

### DO

- Use `DefaultConfig()` for production
- Use `SecureConfig()` for compliance requirements
- Set appropriate timeouts for your use case
- Enable TLS 1.2+ in production
- Validate URLs and headers
- Use custom User-Agent to identify your app

### DON'T

- Use `Security.InsecureSkipVerify` in production
- Set very long timeouts without good reason
- Disable header validation
- Use `TestingConfig()` for external APIs
- Set excessive connection limits without testing

---

