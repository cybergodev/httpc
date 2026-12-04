# Migrations

How to upgrade between httpc versions that changed the public API or default
behavior. Versions are listed newest-first; only releases with breaking
changes are covered — see [CHANGES.md](../CHANGES.md) for the full history.
Run `go build ./...` after applying the mechanical changes; the compiler
catches every rename in this guide.

## Upgrading from v1.6.x to v1.7.x

No breaking changes — v1.7.x is additive (package-level routing options,
proxied-target SSRF guard, fingerprint-path SSRF parity). If you skipped the
v1.6.x config restructure, do that migration first (below).

## Upgrading from v1.5.x to v1.6.x

### Config sub-configs: pointer types → value types (v1.6.1)

`DefaultConfig()` returns a `Config` value (not `*Config`), and every
sub-config is a value struct. Nil-pointer filling from v1.5.1 is gone:

```go
// v1.5.x
cfg := httpc.DefaultConfig()          // *Config
cfg.Timeouts.Request = 30 * time.Second

// v1.6.x+
cfg := httpc.DefaultConfig()          // Config (value)
cfg.Timeouts.Request = 30 * time.Second
```

```go
// v1.5.x — pointer sub-config literals, nil auto-filled
cfg := httpc.Config{
    Timeouts: &httpc.TimeoutConfig{Request: 30 * time.Second},
}
client, err := httpc.New(cfg)          // New(cfg *Config)

// v1.6.x+ — value sub-configs; zero fields mean "use the default"
cfg := httpc.Config{
    Timeouts: httpc.TimeoutConfig{Request: 30 * time.Second},
}
client, err := httpc.New(cfg)          // New(cfg Config)
```

`NewDomain(baseURL string, cfg *Config)` → `NewDomain(baseURL string, cfg Config)`
for the same reason — a single required value parameter, not a variadic.

### Request defaults moved to `Config.Defaults` (v1.6.1)

`MiddlewareConfig` lost its request-default fields (`UserAgent`, `Headers`,
`FollowRedirects`, `MaxRedirects`); they live on `Config.Defaults`
(`RequestDefaults`) now:

```go
// v1.5.x
cfg.Middleware.UserAgent = "my-app/1.0"

// v1.6.x+
cfg.Defaults.UserAgent = "my-app/1.0"
```

### `WithCookie` removed (v1.6.3)

Use `WithCookies([]http.Cookie{c})` — validation semantics are unchanged.

### Non-idempotent retry is opt-in (v1.6.3)

POST/PATCH are no longer retried by default. Opt in per call with
`WithRetryNonIdempotent(true)` or globally with
`cfg.Retry.RetryNonIdempotent = true`. Idempotent methods (GET/PUT/DELETE/...)
keep retrying.

### Go minimum raised (v1.6.3: 1.26; v1.7.x: 1.27)

`golang.org/x/sys` requires it; the `go` directive in `go.mod` is the source
of truth for your toolchain (currently `go 1.27`).

## Upgrading within v1.5.x

### v1.5.2: deprecated download functions and sentinels removed

```go
// removed — use the canonical form
httpc.DownloadFile(url, path)                     → httpc.Download(ctx, url, &httpc.DownloadConfig{FilePath: path})
httpc.DownloadWithOptions(url, path, opts)        → httpc.Download(ctx, url, cfg, options...)
httpc.DownloadFileWithContext(ctx, url, path)     → httpc.Download(ctx, url, &httpc.DownloadConfig{FilePath: path})
```

`ErrInvalidURL` was never returned anywhere and is gone — delete any
`errors.Is(err, httpc.ErrInvalidURL)` checks.

Panics on the public request/download path are returned as errors since
v1.5.2 (always-on recover at each execution boundary) — no signature change,
but code that wrapped calls in its own recover can drop it.

### v1.5.1 pointer configs are superseded

v1.5.1 switched sub-configs to pointer types; v1.6.1 switched them back to
values. If you are on v1.5.1/1.5.2 literals (`&httpc.TimeoutConfig{...}`),
drop the `&` when moving to v1.6.x.

## Dependency footprint note

v1.5.0 briefly removed all third-party dependencies. Later releases
reintroduced them deliberately: uTLS/tls-client/fhttp behind
`Security.TLSFingerprint`, and brotli/compress for response decompression —
see the dependency row in the README for the current, pinned set
(7 direct modules, govulncheck-gated in CI).
