# Security Policy

## Security Architecture

HTTPC implements defense-in-depth security with multiple layers of protection:

### 1. Transport Layer Security (TLS)

**Default Configuration:**
- Minimum TLS version: **TLS 1.2**
- Maximum TLS version: **TLS 1.3**
- Certificate verification: **Enabled**
- Secure cipher suites only
- Session ticket caching for performance
- TLS renegotiation: **Disabled** (prevents renegotiation attacks)

**Cipher Suites (Priority Order):**
```
TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305
TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305
```

**Elliptic Curves:**
- X25519 (preferred)
- P-256
- P-384

### 2. SSRF (Server-Side Request Forgery) Protection

HTTPC implements **two-layer SSRF protection**:

#### Layer 1: Pre-DNS Validation
Located in `internal/security/validator.go`:
- Blocks the `localhost` hostname unconditionally; IP-literal loopback/private addresses (`127.0.0.1`, `::1`) are blocked unless their network is listed in `SSRFExemptCIDRs` — the same exemption rules the dial layer applies, so a loopback target validates identically whether spelled as a literal or resolved from a hostname (the bare `localhost` name stays blocked: a hostname has no IP an exemption could cover)
- Validates direct IP addresses before DNS resolution
- Rejects invalid URL schemes (only `http` and `https` allowed)

#### Layer 2: Post-DNS Validation (Critical Security Boundary)
Located in `internal/connection/pool.go`:
- Validates **resolved IP addresses** after DNS lookup but **before connection**
- Prevents DNS rebinding attacks
- Blocks connections to:
  - Loopback addresses (`127.0.0.0/8`, `::1`)
  - Private IP ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
  - Link-local addresses (`169.254.0.0/16`, `fe80::/10`)
  - Multicast addresses
  - Reserved IP ranges (Class E: `240.0.0.0/4`, `0.0.0.0/8`)
  - Unspecified addresses (`0.0.0.0`, `::`)

**Configuration:**
```go
config := httpc.DefaultConfig()
config.Security.AllowPrivateIPs = false  // blocks private IPs (production default)
// Set to true only for development/testing environments
```

**Attack Scenarios Prevented:**
- Cloud metadata service access (`169.254.169.254`)
- Internal network scanning
- DNS rebinding attacks
- Time-of-check-time-of-use (TOCTOU) vulnerabilities

#### Proxied-target SSRF protection

When a proxy is configured (`Connection.ProxyURL`, `Connection.ProxyPool`, or
`Connection.EnableSystemProxy`), the proxy resolves the target hostname remotely,
so the connection-layer check (`Layer 2` above) never runs for it — without a
guard, a request to a hostname resolving to a private/link-local address (e.g.
`metadata.google.internal`, or any name pointing at `169.254.169.254`) would be
forwarded by the proxy and complete a full SSRF.

To close this, httpc wraps the transport's `Proxy` callback with a guard
(`ssrfGuardProxyFunc` in `internal/connection/pool.go`) that resolves and
validates the target hostname locally before the proxy carries the request,
rejecting it when every resolved address is blocked. This runs only while
`Security.AllowPrivateIPs` is `false` (the default) and honors the per-request
`WithAllowPrivateIPs` override — unless `Security.DisablePerRequestSSRFOverride`
is set, which ignores per-request overrides in both directions and locks the
client's configured SSRF stance.

Known limitations (deliberate, security-first):

- **Fail-closed on local DNS.** A hostname this process cannot resolve is
  rejected even if the proxy could resolve it. Reach intranet-only hostnames via
  `Security.SSRFExemptCIDRs` (which exempts the resolved private IPs), or opt out
  with `Security.AllowPrivateIPs: true`.
- **No DNS-rebinding guarantee on this path.** The proxy still performs its own
  second resolution for the actual dial, so the direct path's
  resolve-once-and-dial-the-validated-IP defense does not extend to proxied
  requests. The guard re-closes the deterministic hostname→private-IP bypass; a
  rebinding-hardened proxy requires the proxy itself to honor pinned IPs.

#### Fingerprint-path parity

The TLS-fingerprint transport (`Security.TLSFingerprint`) runs outside the
standard dialer, so it carries the same defense itself
(`internal/fingerprint/directdial.go`): direct connections resolve once,
filter to SSRF-allowed IPs, and dial only the validated IP literals — the
same no-TOCTOU, no-mixed-record guarantee as Layer 2, enforced inside the
backend transport's dial hook. A request-time pre-flight
(`internal/fingerprint/ssrf.go`) fails blocked targets before any dial and
re-runs on every redirect hop. Proxied fingerprint requests use the
pre-flight as their enforcement, with exactly the proxied-target rule and
residuals described above.

#### The 198.18.0.0/15 benchmarking range

The RFC 2544 benchmarking range is **allowed by default** across every SSRF
layer: Clash/Surge-style proxy tools allocate their fake-IP pool there, and
blocking it by default would break those setups. In enterprise networks the
range can be real internal infrastructure that would otherwise bypass SSRF
filtering entirely — `Security.BlockBenchmarkRange = true` (set by
`SecureConfig()`) additionally blocks it in URL validation, dial validation,
the proxied-target guard, the TLS-fingerprint pre-flight, and the resolve
cache, with `SSRFExemptCIDRs` still able to re-admit specific hosts.

### 3. CRLF Injection Prevention

Comprehensive validation prevents HTTP header injection attacks:

**Protected Components:**
- HTTP headers (keys and values)
- User-Agent strings
- Cookie names, values, domains, and paths
- Basic authentication credentials
- Bearer tokens
- Query parameters
- Form field names and filenames

**Validation Rules:**
- Rejects `\r` (carriage return), `\n` (line feed), `\x00` (null byte)
- Enforces size limits to prevent DoS
- Validates character sets for header keys
- Blocks pseudo-headers (`:authority`, `:method`, etc.)
- Prevents automatic header override (`Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`)

**Implementation:**
```go
// All user inputs are validated
if strings.ContainsAny(value, "\r\n\x00") {
    return fmt.Errorf("invalid characters detected")
}
```

### 4. Path Traversal Protection

File download operations include robust path validation:

**Protection Mechanisms:**
- Path normalization using `filepath.Clean()`
- Absolute path resolution and validation
- Working directory boundary enforcement
- System path access prevention
- Volume-aware validation (Windows compatibility)

**Blocked Paths:**
- `/etc/`, `/sys/`, `/proc/`, `/dev/`, `/boot/`, `/root/`
- `/usr/bin/`, `/usr/sbin/`, `/bin/`, `/sbin/`
- `C:\Windows\`, `C:\System32\`, `C:\Program Files\`
- `/Library/`, `/System/`, `/Applications/` (macOS)

**Implementation:**
```go
// Validates file paths before write operations
if err := prepareFilePath(filePath); err != nil {
    return fmt.Errorf("path validation failed: %w", err)
}
```

### 5. Resource Exhaustion Protection

**Response Size Limits:**
- Default: 10 MB per response
- Configurable via `Security.MaxResponseBodySize`
- JSON parsing limited to 50 MB
- Prevents memory exhaustion attacks

**Connection Limits:**
- `MaxIdleConns`: 50 (default)
- `MaxConnsPerHost`: 10 (default)
- `MaxIdleConnsPerHost`: Calculated optimally
- Prevents connection pool exhaustion

**Timeout Protection:**
- Default request timeout: 30 seconds
- Dial timeout: 10 seconds
- TLS handshake timeout: 10 seconds
- Response header timeout: 30 seconds
- Idle connection timeout: 90 seconds
- Prevents slowloris and slow-read attacks

**Size Validation:**
- URL length: max 2048 characters
- Header key: max 256 characters
- Header value: max 8 KB
- Query key: max 256 characters
- Query value: max 8 KB
- Cookie name: max 256 characters
- Cookie value: max 4 KB
- User-Agent: max 512 characters

### 6. Input Validation

**URL Validation:**
- Required scheme (`http` or `https` only)
- Required host component
- Length limits (max 2048 characters)
- Format validation via `url.Parse()`
- Prevents protocol smuggling

**Header Validation:**
- Character set validation (alphanumeric and hyphens only for keys)
- CRLF injection prevention
- Size limits enforcement
- Pseudo-header blocking
- Automatic header protection

**Cookie Validation:**
- Name and value character validation
- Domain and path validation
- Size limits enforcement
- Secure defaults (`HttpOnly`, `SameSite=Lax`)

### 7. Retry Security

**Exponential Backoff with Jitter:**
- Prevents thundering herd problem
- Configurable retry limits (default: 3, max: 10)
- Exponential delay calculation
- Random jitter to distribute load
- Maximum retry delay cap (30 seconds)

**Retryable Conditions:**
- Network errors (connection refused, timeout)
- Transient HTTP errors (429, 500, 502, 503, 504)
- Non-retryable: client errors (4xx except 429)

## Security Presets

### SecureConfig() - Maximum Security
```go
client, err := httpc.New(httpc.SecureConfig())
```
- TLS 1.2+ enforced
- Certificate verification required
- Private IPs blocked (SSRF protection), including the 198.18.0.0/15 benchmarking range (`Security.BlockBenchmarkRange = true`)
- Cookie jar with a Public Suffix List (`golang.org/x/net/publicsuffix`) — a compromised host cannot set cookies for sibling domains
- Strict validation enabled
- Redirects disabled
- Conservative resource limits
- **Use for:** Production, external APIs, financial services, healthcare
- **Note:** For TLS 1.3-only, set `cfg.Security.MinTLSVersion = tls.VersionTLS13`. Explicit `MinTLSVersion` values below TLS 1.2 are rejected at construction (TLS 1.0/1.1 are deprecated per RFC 8996)

### DefaultConfig() - Balanced Security
```go
client, err := httpc.New(httpc.DefaultConfig())
```
- TLS 1.2-1.3 supported
- Certificate verification enabled
- **Private IPs blocked** (`Security.AllowPrivateIPs` defaults to `false`)
- Full validation enabled
- Reasonable resource limits
- **Use for:** Most applications, microservices, web services
- **⚠️ Only opt into `Security.AllowPrivateIPs = true` when your deployment must reach intranet/VPN/corporate addresses; keep the default (`false`) for user-provided URLs or use `SecureConfig()`**

### TestingConfig() - Development Only
```go
client, err := httpc.New(httpc.TestingConfig())
```
- Relaxed validation
- Private IPs allowed
- Insecure TLS verification
- **⚠️ NEVER use in production**

## Compliance

### PCI DSS (Payment Card Industry Data Security Standard)
- ✅ TLS 1.2+ enforced by default
- ✅ Strong cipher suites only
- ✅ Certificate verification required
- ✅ No weak cryptography
- ✅ Secure key management support (via custom `TLSConfig`)

### HIPAA (Health Insurance Portability and Accountability Act)
- ✅ Encryption in transit (TLS 1.2+)
- ✅ Certificate validation
- ✅ Audit trail support (via custom logging)
- ✅ Access controls (via authentication options)

### GDPR (General Data Protection Regulation)
- ✅ Data protection in transit
- ✅ Secure communication channels
- ✅ No unnecessary data logging
- ⚠️ Application-level data minimization required

### OWASP Top 10 Protection

| Risk                                 | Protection                                          |
|--------------------------------------|-----------------------------------------------------|
| A01:2021 - Broken Access Control     | SSRF protection, private IP blocking                |
| A02:2021 - Cryptographic Failures    | TLS 1.2+, strong ciphers, cert verification         |
| A03:2021 - Injection                 | CRLF prevention, input validation                   |
| A04:2021 - Insecure Design           | Secure defaults, defense-in-depth                   |
| A05:2021 - Security Misconfiguration | Secure presets, validation enforcement              |
| A06:2021 - Vulnerable Components     | Pinned dependency set; govulncheck gate in CI       |
| A07:2021 - Authentication Failures   | Secure auth helpers, credential validation          |
| A08:2021 - Software/Data Integrity   | TLS verification, no insecure defaults              |
| A09:2021 - Logging Failures          | Error classification, structured errors             |
| A10:2021 - SSRF                      | Two-layer SSRF protection, DNS rebinding prevention |

## Security Best Practices

### 1. Always Use TLS in Production
```go
// ✅ Good
resp, err := client.Get("https://api.example.com")

// ❌ Bad (unless necessary)
resp, err := client.Get("http://api.example.com")
```

### 2. Never Disable Certificate Verification
```go
// ❌ NEVER do this in production
config := httpc.DefaultConfig()
config.Security.InsecureSkipVerify = true  // Vulnerable to MITM attacks
```

### 3. Block Private IPs for External APIs
```go
// ✅ Good for production
config := httpc.DefaultConfig()
config.Security.AllowPrivateIPs = false

// ⚠️ Only for development/testing
config.Security.AllowPrivateIPs = true
```

On enterprise networks, also block the RFC 2544 benchmarking range — it is
allowed by default (Clash/Surge fake-IP compatibility) but can be real
internal infrastructure that bypasses SSRF filtering:
```go
config.Security.BlockBenchmarkRange = true // see "The 198.18.0.0/15 benchmarking range" above
```

### 4. Set Appropriate Timeouts
```go
// ✅ Good - prevents hanging requests
resp, err := client.Get(url, 
    httpc.WithTimeout(30*time.Second),
)

// ❌ Bad - no timeout protection
resp, err := client.Get(url)  // Uses default, but be explicit
```

### 5. Limit Response Sizes
```go
// ✅ Good - prevents memory exhaustion
config := httpc.DefaultConfig()
config.Security.MaxResponseBodySize = 10 * 1024 * 1024  // 10 MB
```

### 6. Validate User-Provided URLs
```go
// ✅ Good - additional application-level validation
if !strings.HasPrefix(userURL, "https://trusted-domain.com") {
    return errors.New("untrusted URL")
}
resp, err := client.Get(userURL)
```

### 7. Use Secure Authentication
```go
// ✅ Good - Bearer token
resp, err := client.Get(url,
    httpc.WithBearerToken(token),
)

// ✅ Good - Basic auth over HTTPS only
resp, err := client.Get("https://api.example.com",
    httpc.WithBasicAuth(username, password),
)

// ❌ Bad - credentials in URL
resp, err := client.Get("https://user:pass@api.example.com")
```

### 8. Handle Errors Securely
```go
// ✅ Good - don't expose sensitive details
if err != nil {
    log.Printf("Request failed: %v", err)
    return errors.New("service unavailable")  // Generic message to user
}

// ❌ Bad - exposes internal details
if err != nil {
    return fmt.Errorf("failed to connect to %s: %v", internalURL, err)
}
```

### 9. Use Connection Pooling Wisely
```go
// ✅ Good - reuse client instances
var httpClient httpc.Client

func init() {
    httpClient, _ = httpc.New()
}

// ❌ Bad - creates new client per request
func makeRequest() {
    client, _ := httpc.New()
    defer client.Close()
    // ...
}
```

### 10. Implement Rate Limiting
```go
// ✅ Good - limit concurrent requests
config := httpc.DefaultConfig()
config.Connection.MaxConnsPerHost = 10  // Limit per host
config.Connection.MaxIdleConns = 50     // Total pool limit
```

## Security Testing

### Automated Security Tests

HTTPC includes comprehensive security tests:
- SSRF protection validation
- CRLF injection prevention
- TLS configuration verification
- Input validation testing
- Path traversal prevention
- Resource limit enforcement

Run security tests:
```bash
go test -v -run TestSecurity ./...
```

### Manual Security Review Checklist

- [ ] TLS 1.2+ enforced
- [ ] Certificate verification enabled
- [ ] Private IPs blocked (production)
- [ ] URL validation enabled
- [ ] Header validation enabled
- [ ] Response size limits configured
- [ ] Timeouts set appropriately
- [ ] Connection limits configured
- [ ] No hardcoded credentials
- [ ] Error messages sanitized
- [ ] Logging doesn't expose sensitive data
- [ ] Authentication uses secure methods
- [ ] HTTPS used for all external APIs

## Dependency & Supply-Chain Policy

### Pinned dependency set

The library deliberately keeps a small, pinned dependency set
(`go.mod`): `bogdanfinn/fhttp`, `bogdanfinn/tls-client`,
`bogdanfinn/utls`, `bogdanfinn/quic-go-utls` (the TLS-fingerprint stack),
`andybalholm/brotli` and `klauspost/compress` (content codings), and
`golang.org/x/net`, `golang.org/x/sys` (no other runtime dependencies).
Adding a dependency is a security decision, not a convenience one.

### Fork-maintained stacks — patch-latency risk

The TLS-fingerprint stack is built on **forks** of net/http, crypto/tls,
and quic-go. This is what browser impersonation requires, and it carries a
structural risk class the standard library does not:

- **Upstream lag:** protocol-level fixes that land in Go's net/http (and
  x/net/http2 — stream-concurrency and rapid-reset-class DoS hardening) or
  crypto/tls (handshake parsing) reach these forks on the fork
  maintainers' schedule, not Go's release schedule.
- **Independent handshake state machine:** utls implements its own TLS
  client handshake; a class of parsing/verification bugs the standard
  library has hardened against must be fixed separately there.
- **Bus factor:** the fork family has effectively one maintainer; extended
  maintainer absence would leave the fingerprint stack frozen.

Mitigations in place: the fingerprint stack is **opt-in**
(`Security.TLSFingerprint` — the default transport is the standard
library's), `govulncheck` runs as a blocking CI gate on every push, and the
audit trail in `CHANGES.md` records each upstream bump.

### Monitoring and upgrade procedure

1. `govulncheck ./...` runs in CI against the current stable Go toolchain
   and blocks merges on any reachable known vulnerability; run it locally
   with the same tool after any dependency change:
   `go run golang.org/x/vuln/cmd/govulncheck@latest ./...`
2. Watch upstream releases: `golang.org/x/net` (imported directly —
   security releases are frequent), the `bogdanfinn/*` forks, and Go
   toolchain patch releases. A release containing protocol-level fixes is
   an upgrade candidate, not an optional one.
3. Upgrading: bump the module, run the full gate
   (`go vet ./... && go test -race ./... && golangci-lint run`), and pay
   particular attention to the TLS-fingerprint preset verification suite
   (`internal/fingerprint`) — it pins JA4, HTTP/2 Akamai fingerprint, and
   header-order coherence, which upstream changes can silently drift.
4. The `198.18.0.0/15` carve-out documented above is the one intentional
   default-open range; review it if the fake-IP proxy ecosystem moves.

## Additional Resources

- [OWASP HTTP Security Headers](https://owasp.org/www-project-secure-headers/)
- [Mozilla TLS Configuration](https://wiki.mozilla.org/Security/Server_Side_TLS)
- [NIST TLS Guidelines](https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final)
- [CWE-918: SSRF](https://cwe.mitre.org/data/definitions/918.html)
- [CWE-93: CRLF Injection](https://cwe.mitre.org/data/definitions/93.html)

---

**Security Contact**: cybergodev@gmail.com
