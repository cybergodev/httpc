# Request Options

This guide covers all available request options in HTTPC for customizing HTTP requests.

> **Prerequisite**: Before diving into request options, make sure you understand the [Common Patterns from Getting Started](01_getting-started.md#common-patterns), especially the Client Setup and Error Handling patterns.

## Table of Contents

- [Overview](#overview)
- [Headers](#headers)
- [Authentication](#authentication)
- [Query Parameters](#query-parameters)
- [Request Body](#request-body)
- [File Upload](#file-upload)
- [Streaming Request Bodies](#streaming-request-bodies)
- [Timeout & Context](#timeout--context)
- [Retry Options](#retry-options)
- [SSRF Override](#ssrf-override)
- [Package-Level Routing Options](#package-level-routing-options)
- [Cookies](#cookies)
- [Request Callbacks](#request-callbacks)
- [Advanced Body Options](#advanced-body-options)
- [Complete Reference](#complete-reference)
- [Best Practices](#best-practices)

## Overview

Request options are functions that modify request behavior. They follow the functional options pattern:

```go
resp, err := client.Get(url,
    httpc.WithTimeout(10*time.Second),
    httpc.WithHeader("X-Custom", "value"),
    httpc.WithBearerToken("token"),
)
```

**Key Concepts:**
- Options are applied in order
- Later options can override earlier ones — with one exception: the routing options (`WithProxy`, `WithSystemProxy`, `WithTLSFingerprint`) are first-wins among their own kind (see [Package-Level Routing Options](#package-level-routing-options))
- Options are reusable across requests
- All options are optional (sensible defaults apply)

## Headers

### Single Header

```go
resp, err := client.Get(url,
    httpc.WithHeader("X-API-Key", "your-key"),
)
```

### Multiple Headers

```go
resp, err := client.Get(url,
    httpc.WithHeader("X-API-Key", "key"),
    httpc.WithHeader("X-Request-ID", "123"),
)
```

### Header Map

```go
headers := map[string]string{
    "X-API-Key":    "your-key",
    "X-Request-ID": "123",
    "X-Client":     "MyApp",
}

resp, err := client.Get(url,
    httpc.WithHeaderMap(headers),
)
```

### Common Headers

```go
// User-Agent
httpc.WithUserAgent("MyApp/1.0")

// Content-Type (set via body options)
httpc.WithJSON(data)  // Sets Content-Type: application/json
httpc.WithXML(data)   // Sets Content-Type: application/xml
```

## Authentication

### Bearer Token

```go
resp, err := client.Get(url,
    httpc.WithBearerToken("your-jwt-token"),
)
```

### Basic Authentication

```go
resp, err := client.Get(url,
    httpc.WithBasicAuth("username", "password"),
)
```

### Dynamic Auth (WithAuthFunc)

`WithAuthFunc` runs a hook before the request is built and again on every
retry attempt — the escape hatch for schemes the built-ins do not cover
(HMAC signatures, AWS SigV4, time-based tokens). The hook receives the
request's context and mutator; a `WithOnRequest` that also writes
`Authorization` wins (it runs after).

```go
resp, err := client.Get(url,
    httpc.WithAuthFunc(func(ctx context.Context, req httpc.RequestMutator) error {
        req.SetHeader("Authorization", "Bearer "+mintToken(ctx))
        return nil
    }),
)
```

Semantics: the closure is not captured into Session/DomainClient state;
cross-origin redirects strip `Authorization` exactly as for static auth
options.

### Digest Authentication (RFC 7616)

httpc ships stateless Digest helpers — the two-step challenge/response flow
is driven by your code (the library does not track nonce counts):

```go
// 1. Draw the challenge (expect a 401).
var challenge httpc.DigestChallenge
client.Get(url, httpc.WithOnResponse(func(resp httpc.ResponseMutator) error {
    challenge, _ = httpc.ParseWWWAuthenticate(resp.Headers().Get("WWW-Authenticate"))
    return nil
}))

// 2. Answer it on the follow-up request.
cnonce, _ := httpc.NewDigestCNonce()
auth, err := httpc.BuildDigestAuthorization(challenge, "user", "pass",
    "GET", "/protected", cnonce, 1)
if err != nil { /* unknown algorithm, auth-int-only qop, ... */ }
client.Get(url, httpc.WithHeader("Authorization", auth))
```

Supported algorithms: MD5 (default), MD5-sess, SHA-256, SHA-256-sess;
`qop=auth` and the legacy no-qop form; `auth-int` (body hashing) is
rejected. `ParseWWWAuthenticate` handles comma-separated multi-challenge
headers and quoted-string escaping.

### API Key

```go
// Header-based API key
resp, err := client.Get(url,
    httpc.WithHeader("X-API-Key", "your-api-key"),
)

// Query parameter API key
resp, err := client.Get(url,
    httpc.WithQuery("api_key", "your-api-key"),
)

// Note: Use WithCookies for cookie-based authentication
resp, err := client.Get(url,
    httpc.WithCookies([]http.Cookie{{Name: "session", Value: "your-session"}}),
)
```

### Custom Authentication

```go
// Custom auth header
resp, err := client.Get(url,
    httpc.WithHeader("Authorization", "Custom "+token),
)
```

## Query Parameters

### Single Parameter

```go
resp, err := client.Get(url,
    httpc.WithQuery("page", 1),
    httpc.WithQuery("limit", 20),
)
```

### Query Map

```go
params := map[string]any{
    "page":   1,
    "limit":  20,
    "sort":   "name",
    "active": true,
}

resp, err := client.Get(url,
    httpc.WithQueryMap(params),
)
```

### Complex Query Parameters

```go
// Multiple query parameters
resp, err := client.Get(url,
    httpc.WithQuery("category", "books"),
    httpc.WithQuery("sort", "price"),
    httpc.WithQuery("order", "desc"),
)
```

### Repeated Query Keys

`WithQuery`/`WithQueryMap` hold one value per key. For keys that repeat
(`?tag=a&tag=b`), use `WithQueryValues` with `url.Values` semantics:

```go
resp, err := client.Get(url,
    httpc.WithQuery("category", "books"),
    httpc.WithQueryValues(url.Values{
        "tag": []string{"go", "http"},
    }),
)
```

Values validate with the same rules as `WithQuery` (key charset, per-element
value length) and merge with entries already set for the same key.

## Request Body

### JSON Body

```go
user := map[string]interface{}{
    "name":  "John Doe",
    "email": "john@example.com",
    "age":   30,
}

resp, err := client.Post(url,
    httpc.WithJSON(user),
)
```

**Automatic Features:**
- Sets `Content-Type: application/json`
- Marshals data to JSON automatically
- Works with structs, maps, slices

### XML Body

```go
type User struct {
    XMLName xml.Name `xml:"user"`
    Name    string   `xml:"name"`
    Email   string   `xml:"email"`
}

user := User{Name: "John", Email: "john@example.com"}

resp, err := client.Post(url,
    httpc.WithXML(user),
)
```

### Form Data

```go
formData := map[string]string{
    "username": "john",
    "password": "secret",
    "remember": "true",
}

resp, err := client.Post(url,
    httpc.WithForm(formData),
)
```

**Sets:** `Content-Type: application/x-www-form-urlencoded`

### Binary Data

```go
imageData, _ := os.ReadFile("image.png")

// With explicit content type
resp, err := client.Post(url,
    httpc.WithBinary(imageData, "image/png"),
)

// With default content type (application/octet-stream)
resp, err := client.Post(url,
    httpc.WithBinary(imageData),
)
```

### Raw Body

```go
resp, err := client.Post(url,
    httpc.WithBody([]byte("raw data")),  // Auto-detects as application/octet-stream
)
```

## File Upload

### Single File

```go
fileContent, _ := os.ReadFile("document.pdf")

resp, err := client.Post(url,
    httpc.WithFile("file", "document.pdf", fileContent),
)
```

### Streamed Uploads (constant memory)

`WithFile` buffers the whole file in memory. For large uploads, stream
instead — content is read at send time and never buffered:

```go
// From disk: exact Content-Length, 307/308 redirect replay, retry-safe
// (each attempt re-opens the file). The filename defaults to the file's
// base name; a file that changes size between build and send fails the
// request instead of uploading truncated content.
resp, err := client.Post(url, httpc.WithFileFromPath("file", "/data/movie.mp4"))

// From any io.Reader: sent chunked (no Content-Length). Single-shot —
// 307/308 redirects are returned unfollowed, and enabling retries on the
// request fails fast with an actionable error (use WithFileFromPath for
// retryable uploads).
resp, err := client.Post(url,
    httpc.WithFileStream("file", "report.csv", bigReader))
```

Streamed parts merge with `WithFormData`/`WithFile` like `WithFile` does
(fields, then buffered files, then streamed parts); a field name used by a
buffered file cannot be reused by a stream and vice versa.

### Multiple Files with Form Fields

```go
file1, _ := os.ReadFile("doc1.pdf")
file2, _ := os.ReadFile("doc2.pdf")

formData := &httpc.FormData{
    Fields: map[string]string{
        "title":       "My Documents",
        "description": "Important files",
    },
    Files: map[string]*httpc.FileData{
        "document1": {
            Filename:    "doc1.pdf",
            Content:     file1,
            ContentType: "application/pdf",
        },
        "document2": {
            Filename:    "doc2.pdf",
            Content:     file2,
            ContentType: "application/pdf",
        },
    },
}

resp, err := client.Post(url,
    httpc.WithFormData(formData),
)
```

## Streaming Request Bodies

`WithBody` accepts an `io.Reader` directly — the body is streamed instead of
buffered. Content-Type is **not** auto-detected for readers, so set it
explicitly:

```go
// Stream from a file or any io.Reader
result, err := httpc.Post("https://example.com/upload",
    httpc.WithBody(file),
    httpc.WithHeader("Content-Type", "application/octet-stream"),
)
```

Zero-copy streaming with `io.Pipe` — the producer goroutine writes while the
HTTP transport consumes concurrently:

```go
pr, pw := io.Pipe()
go func() {
    defer pw.Close()
    // Write chunks to pw ...
}()

result, err := httpc.Post("https://example.com/upload",
    httpc.WithBody(pr),
    httpc.WithHeader("Content-Type", "application/octet-stream"),
)
```

> **Ownership:** an `io.Reader` body is consumed and closed by the client,
> matching net/http semantics for request bodies. On a retry-enabled request
> the engine buffers it in memory (capped by `Retry.MaxRetryBodySize`,
> default 8MB) before the first send; larger streams fail fast as a
> validation error — pass `[]byte` or `*bytes.Reader` to retain a reusable,
> size-known body.
>
> **Security:** when `Security.MaxRequestBodySize > 0`, `io.Reader` bodies are
> enforced at send time by a counting reader that aborts the transfer once the
> limit is crossed (the pre-send validator can only size known body types).
> The default limit is 0 — no limit; wrap untrusted readers with
> `io.LimitReader` or set the config limit to enforce a cap:
> `httpc.WithBody(io.LimitReader(reader, 10<<20))` limits the body to 10 MB.

> **Response side:** regular `Get` / `Post` always buffer the full response
> body. `WithStreamBody(true)` is effective only with `Download`, which streams
> the response to disk — see [07_file-download.md](07_file-download.md).

## Timeout & Context

### Request Timeout

```go
// Timeout for this specific request
resp, err := client.Get(url,
    httpc.WithTimeout(30*time.Second),
)
```

### Context

```go
// With cancellation
ctx, cancel := context.WithCancel(context.Background())
defer cancel()

resp, err := client.Get(url,
    httpc.WithContext(ctx),
)

// With deadline
timeoutCtx, timeoutCancel := context.WithTimeout(context.Background(), 1*time.Minute)
defer timeoutCancel()

resp, err = client.Get(url,
    httpc.WithContext(timeoutCtx),
)
```

### Context with Values

```go
// Use a custom key type — never a bare string — as the context key
type ctxKey string

ctx := context.WithValue(context.Background(), ctxKey("request-id"), "12345")

resp, err := client.Get(url,
    httpc.WithContext(ctx),
)
```

### Two Ways to Pass Context

HTTPC offers two equivalent ways to attach a context to a request. Pick one and use
it consistently:

```go
// (1) Explicit context argument — preferred for long-running or cancellable calls
ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
defer cancel()
resp, err := client.Request(ctx, "GET", url)

// (2) Context option — convenient when chaining convenience verbs (Get/Post/...)
resp, err := client.Get(url, httpc.WithContext(ctx))
```

Both reach the same execution path (`executeRequest`); there is no behavioral
difference. `Request` additionally accepts an arbitrary method string (e.g.
`"PROPFIND"`), so prefer it for non-standard verbs.

### Per-Request Override Priority

A handful of request options override values set on the client `Config`. When both
are present, the per-request option wins for that single request only — the client's
configuration is unchanged:

| Per-request option | Overrides Config field |
|--------------------|------------------------|
| `WithTimeout(d)` | `Config.Timeouts.Request` — `d` must be > 0 (zero returns `ErrInvalidTimeout`; use `WithNoTimeout()` to disable the timeout for this request) |
| `WithMaxRetries(n)` | `Config.Retry.MaxRetries` |
| `WithFollowRedirects(b)` | `Config.Security.FollowRedirects` |
| `WithMaxRedirects(n)` | `Config.Security.MaxRedirects` — per-request `n` = 0 disables following; the config-level 0 means "not configured" (default 10) |
| `WithContext(ctx)` | the client's default background context |

All other options (headers, body, query, auth, cookies, callbacks) are request-only
and have no corresponding `Config` field.

> **Exception:** `Config.Timeouts.ResponseHeader`, when set to a positive value, is a
> transport-level cap that applies to **all** requests sharing the client and
> **cannot** be relaxed per request via `WithTimeout`. Leave it at `0` (the default)
> if you need full per-request timeout control.

## Retry Options

### Max Retries

```go
resp, err := client.Get(url,
    httpc.WithMaxRetries(3),
)
```

### Retry with Timeout

```go
resp, err := client.Get(url,
    httpc.WithMaxRetries(3),
    httpc.WithTimeout(10*time.Second),
)
```

**Note:** Retry behavior is also configured at the client level. Request-level options override client configuration.

## SSRF Override

### Allow Private IPs (Per-Request)

By default, HTTPC blocks connections to private/reserved IP ranges (SSRF protection).
Use `WithAllowPrivateIPs` to override this for a single request — for example, to reach
a localhost development server or internal service without relaxing the entire client.
Clients built with `Security.DisablePerRequestSSRFOverride=true` ignore this option in
both directions (the client's configured stance always applies):

```go
// Client uses secure defaults (AllowPrivateIPs=false)
client, err := httpc.NewDefault()

// Override for one request to reach localhost
result, err := client.Get("http://localhost:8080/health",
    httpc.WithAllowPrivateIPs(true),
)
```

> **SECURITY:** Only enable this on requests whose URL is trusted and not derived
> from untrusted user input. For whole-client access to internal services, prefer
> setting `Security.AllowPrivateIPs = true` on the `Config`.

## Package-Level Routing Options

`WithProxy`, `WithSystemProxy`, and `WithTLSFingerprint` are **routing options**:
they apply only to the package-level functions (`httpc.Get`, `httpc.Post`,
`httpc.Request`, `httpc.Download`, ...), which use a shared default client. Each
routes a single call to a dedicated client, leaving the default client (and any
other in-flight calls) untouched.

```go
// Route through an explicit proxy (http/https/socks5/socks5h)
result, err := httpc.Get("https://api.example.com/data",
    httpc.WithProxy("http://127.0.0.1:7890"),
)

// Route through the system proxy (env vars + platform settings)
result, err := httpc.Get("https://api.example.com/data",
    httpc.WithSystemProxy(),
)

// Route through a browser TLS-fingerprint client (impersonate Chrome/Firefox)
result, err := httpc.Get("https://api.example.com/data",
    httpc.WithTLSFingerprint("chrome-windows"),
)

// Composable: explicit proxy + browser fingerprint
result, err := httpc.Get("https://api.example.com/data",
    httpc.WithProxy("http://127.0.0.1:7890"),
    httpc.WithTLSFingerprint("chrome"),
)
```

**Semantics:**

- Each distinct `(proxy, fingerprint)` combination is cached as its own client,
  with isolated connection pools and TLS sessions, inheriting the default
  client's secure defaults (SSRF protection, TLS 1.2+, timeouts, retries).
- Priority: `WithProxy` > `WithSystemProxy` (matches `Config`'s
  `ProxyURL` > `EnableSystemProxy`).
- The fingerprint value is validated against the preset registry — an unknown
  preset fails with `ErrInvalidSecurity`; an invalid proxy URL fails with
  `ErrInvalidConnection`.
- Close all routed clients with `httpc.CloseRoutedClients()`.
- On an explicit client instance (`client.Get`, `DomainClient`, ...) these
  options return an error — they are package-level routing, not per-request
  modifiers. Use `Config.Connection.ProxyURL`,
  `Config.Connection.EnableSystemProxy`, and `Config.Security.TLSFingerprint`
  there instead.

## Cookies

### Send Cookies

Use `WithCookies` for any number of cookies — it pre-allocates capacity and
validates all cookies in a single pass:

```go
// Single cookie
resp, err := client.Get(url,
    httpc.WithCookies([]http.Cookie{{Name: "session_id", Value: "abc123"}}),
)

// Multiple cookies
cookies := []http.Cookie{
    {Name: "session_id", Value: "abc123"},
    {Name: "user_pref", Value: "dark_mode"},
    {Name: "lang", Value: "en"},
}

resp, err = client.Get(url,
    httpc.WithCookies(cookies),
)
```

### Cookie Map

Convenient way to set multiple simple cookies from a map:

```go
cookies := map[string]string{
    "session_id": "abc123",
    "user_pref":  "dark_mode",
    "lang":       "en",
}

resp, err := client.Get(url,
    httpc.WithCookieMap(cookies),
)
```

### Cookie String (From Browser)

Parse and send multiple cookies from a cookie string (e.g., copied from browser dev tools):

```go
resp, err := client.Get(url,
    httpc.WithCookieString("session=abc123; token=xyz789; user_id=12345"),
)
```

### Cookie Security Validation

Validate cookie security attributes (Secure, HttpOnly, SameSite) per request with `WithSecureCookie`. It validates the cookies already added to the request, so it must be placed **after** the cookie options:

```go
// Strict preset: requires Secure, HttpOnly, and SameSite=Strict
security := httpc.StrictCookieSecurityConfig()
// Or start from defaults and customize:
// security := httpc.DefaultCookieSecurityConfig()
// security.RequireSecure = true

result, err := client.Get(url,
    httpc.WithCookies([]http.Cookie{{
        Name:     "session",
        Value:    "abc123",
        Secure:   true,
        HttpOnly: true,
        SameSite: http.SameSiteStrictMode,
    }}),
    httpc.WithSecureCookie(security), // must come after the cookie options
)
```

For session-level validation that applies to every cookie regardless of option order, configure `SessionConfig.CookieSecurity` (see the [Cookie Management guide](06_cookie-api.md)):

```go
cfg := httpc.DefaultSessionConfig()
cfg.CookieSecurity = httpc.StrictCookieSecurityConfig()
sm, err := httpc.NewSessionManager(cfg)
```

## Request Callbacks

### Pre-Request Callback

Execute code before the request is sent:

```go
result, err := client.Get("https://api.example.com",
    httpc.WithOnRequest(func(req httpc.RequestMutator) error {
        log.Printf("Sending %s request to %s", req.Method(), req.URL())
        // Optionally modify the request
        req.SetHeader("X-Request-ID", generateID())
        return nil
    }),
)
```

### Post-Response Callback

Execute code after the response is received:

```go
result, err := client.Get("https://api.example.com",
    httpc.WithOnResponse(func(resp httpc.ResponseMutator) error {
        log.Printf("Received response: %d %s", resp.StatusCode(), resp.Status())
        // Optionally inspect or modify the response
        return nil
    }),
)
```

### Chained Callbacks

Multiple callbacks are executed in order:

```go
result, err := client.Get(url,
    httpc.WithOnRequest(loggingMiddleware),
    httpc.WithOnRequest(authMiddleware),
    httpc.WithOnResponse(metricsMiddleware),
)
```

## Advanced Body Options

### WithBody (Auto-Detect Body Type)

Use `WithBody` for automatic body type detection:

```go
// Auto-detect body type (default — same as omitting the kind argument)
result, err := client.Post(url,
    httpc.WithBody(data),  // Auto-detects based on type
)

// Explicit body type — pass exactly one kind to override auto-detection
result, err = client.Post(url, httpc.WithBody(data, httpc.BodyJSON))
result, err = client.Post(url, httpc.WithBody(data, httpc.BodyXML))
result, err = client.Post(url, httpc.WithBody(data, httpc.BodyForm))
result, err = client.Post(url, httpc.WithBody(data, httpc.BodyBinary))
result, err = client.Post(url, httpc.WithBody(data, httpc.BodyMultipart))
```

> **Note:** Only one `WithBody` (or body-setting option like `WithJSON`/`WithXML`)
> should be used per request. If multiple are passed, the last one wins —
> except `WithFile`/`WithFileStream`/`WithFileFromPath`, which **merge** into
> an existing `*FormData` body (a buffered file with the same field name
> overwrites the previous one; stream field names must be unique and cannot
> collide with buffered file field names). If no form body exists yet, they
> create one — replacing any earlier non-form body (e.g. a prior `WithJSON`).

**Auto-detection rules:**
- `string` → text/plain; charset=utf-8
- `[]byte` → application/octet-stream
- `map[string]string` → application/x-www-form-urlencoded
- `*FormData` → multipart/form-data
- `io.Reader` → passed through (no Content-Type set)
- Other types → application/json

## Complete Reference

### All Request Options

| Option                           | Description          | Example                                 |
|----------------------------------|----------------------|-----------------------------------------|
| `WithHeader(key, value)`         | Set single header    | `WithHeader("X-API-Key", "key")`        |
| `WithHeaderMap(headers)`         | Set multiple headers | `WithHeaderMap(map[string]string{...})` |
| `WithUserAgent(ua)`              | Set User-Agent       | `WithUserAgent("MyApp/1.0")`            |
| `WithBearerToken(token)`         | Bearer auth          | `WithBearerToken("jwt-token")`          |
| `WithBasicAuth(u, p)`            | Basic auth           | `WithBasicAuth("user", "pass")`         |
| `WithQuery(key, value)`          | Add query param      | `WithQuery("page", 1)`                  |
| `WithQueryMap(params)`           | Add multiple params  | `WithQueryMap(map[string]any{...})`     |
| `WithQueryValues(values)`        | Add params with repeated keys | `WithQueryValues(url.Values{"tag": []string{"a","b"}})` |
| `WithJSON(data)`                 | JSON body            | `WithJSON(struct{...})`                 |
| `WithXML(data)`                  | XML body             | `WithXML(struct{...})`                  |
| `WithForm(data)`                 | Form data            | `WithForm(map[string]string{...})`      |
| `WithBinary(data, ct...)`        | Binary data          | `WithBinary([]byte{...}, "image/png")`  |
| `WithBody(data, kind...)` | Auto-detect or explicit body type | `WithBody(data)` or `WithBody(data, httpc.BodyJSON)` |
| `WithFile(field, name, content)` | Single file          | `WithFile("file", "doc.pdf", data)`     |
| `WithFormData(fd)`               | Multipart form       | `WithFormData(&FormData{...})`          |
| `WithTimeout(duration)`          | Request timeout      | `WithTimeout(30*time.Second)`           |
| `WithNoTimeout()`                | Disable client-level timeout for this request (explicit `WithTimeout` and context deadlines still apply) | `WithNoTimeout()` |
| `WithContext(ctx)`               | Request context      | `WithContext(ctx)`                      |
| `WithMaxRetries(n)`              | Max retry attempts (idempotent methods only, unless non-idempotent retry is enabled) | `WithMaxRetries(3)` |
| `WithRetryNonIdempotent(allow)`  | Per-request override of non-idempotent retry (POST/PATCH) | `WithRetryNonIdempotent(true)` |
| `WithCookies(cookies)`           | Add one or more cookies | `WithCookies([]http.Cookie{...})` |
| `WithCookieMap(cookies)`         | Add multiple cookies | `WithCookieMap(map[string]string{...})` |
| `WithCookieString(cookieStr)`    | Parse cookie string  | `WithCookieString("a=1; b=2")`          |
| `WithSecureCookie(cfg)`          | Cookie security      | `WithSecureCookie(httpc.StrictCookieSecurityConfig())` |
| `WithFollowRedirects(follow)`    | Redirect policy      | `WithFollowRedirects(false)`            |
| `WithMaxRedirects(n)`            | Max redirects (0 disables following for this request) | `WithMaxRedirects(0)`                   |
| `WithAllowPrivateIPs(allow)`     | Per-request SSRF override (ignored when the client sets `Security.DisablePerRequestSSRFOverride`) | `WithAllowPrivateIPs(true)`        |
| `WithProxy(url)`                 | Route through an explicit proxy (package-level functions only) | `WithProxy("http://127.0.0.1:7890")` |
| `WithSystemProxy()`              | Route through the system proxy (package-level functions only) | `WithSystemProxy()` |
| `WithTLSFingerprint(preset)`     | Route through a browser fingerprint client (package-level functions only) | `WithTLSFingerprint("chrome")` |
| `WithStreamBody(stream)`         | Stream response body (Download only — see note below) | `WithStreamBody(true)`                  |
| `WithOnRequest(callback)`        | Pre-request callback | `WithOnRequest(func(req) error { ... })` |
| `WithOnResponse(callback)`       | Post-response callback | `WithOnResponse(func(resp) error { ... })` |

> **`WithStreamBody` limitation:** Streaming is only effective through `Download`.
> When used with standard request methods (Get, Post, Put, Patch, Delete, Head,
> Options, or Request), the request fails with `ErrStreamBodyRequiresDownload`
> (detected via `errors.Is`): those methods buffer the body into a `Result` and
> cannot hand the stream to the caller, so an empty body would be returned
> silently. To actually stream a large body without buffering, use `Download`.

## Best Practices

1. **Use appropriate content types**
   ```go
   httpc.WithJSON(data)  // Automatically sets Content-Type
   ```

2. **Set timeouts for external APIs**
   ```go
   httpc.WithTimeout(30*time.Second)
   ```

3. **Use context for cancellation**
   ```go
   httpc.WithContext(ctx)
   ```

4. **Reuse option patterns**
   ```go
   authOption := httpc.WithBearerToken(token)
   resp1, _ := client.Get(url1, authOption)
   resp2, _ := client.Get(url2, authOption)
   ```

---
