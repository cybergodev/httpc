// Package httpc provides an HTTP client library with secure defaults.
//
// # Key Features
//
//   - Secure by default with TLS 1.2+, CRLF injection prevention, header validation
//   - Connection pooling, HTTP/2, and goroutine-safe operations
//   - Automatic retry with exponential backoff;
//     non-idempotent requests (POST/PATCH) execute exactly once by default
//   - Config-struct instance configuration with per-request options
//
// # Quick Start
//
// Basic usage with package-level functions:
//
//	result, err := httpc.Get("https://api.example.com/data")
//	if err != nil {
//	    log.Fatal(err)
//	}
//	fmt.Println(result.Body())
//
// # Two API Layers
//
// httpc offers two equivalent request paths; the split mirrors net/http (http.Get vs http.Client).
//
//   - Package-level functions (httpc.Get, httpc.Post, ...) use a lazily initialized default client;
//     best for scripts and one-off requests.
//   - Client instance methods (client.Get, client.Post, ...) give full control over configuration,
//     connection pooling, and lifecycle.
//
// Both layers accept the same request options (WithHeader, WithJSON, ...) and return the same *Result type:
//
//	// Package-level — zero setup, shared default client
//	result, err := httpc.Get("https://api.example.com/data")
//
//	// Client instance — full control, explicit lifecycle
//	client, err := httpc.NewDefault()
//	defer func() { _ = client.Close() }()
//	result, err = client.Get("https://api.example.com/data")
//
// Package-level functions are thin wrappers around a singleton client;
// see SetDefaultClient and CloseDefaultClient.
// For long-running services, prefer an explicit client instance;
// you then control its configuration and lifetime.
//
// # Client Creation
//
// Create a client with default configuration:
//
//	client, err := httpc.NewDefault()
//	defer func() { _ = client.Close() }()
//
// Create a client with custom configuration:
//
//	cfg := httpc.DefaultConfig()
//	cfg.Timeouts.Request = 60 * time.Second
//	cfg.Retry.MaxRetries = 5
//	client, err := httpc.New(cfg)
//
// Use preset configurations:
//
//	client, err := httpc.New(httpc.SecureConfig())      // Security-focused
//	client, err = httpc.New(httpc.PerformanceConfig()) // High-throughput
//	client, err = httpc.New(httpc.TestingConfig())     // Testing only!
//
// # Configuration Conventions
//
// All httpc constructors follow the same pattern:
//
//   - Instance configuration uses Config structs, not functional options.
//   - Every Config struct has a Default*Config() function returning sensible defaults;
//     start from it, then modify fields as needed.
//   - Middleware config types are named XxxConfig, paired with a DefaultXxxConfig() constructor.
//     TimeoutMiddlewareConfig is the lone exception;
//     it carries the Middleware suffix, avoiding collision with client-level TimeoutConfig,
//     i.e. Config.Timeouts.
//   - The main Config and SessionConfig are passed by value (required).
//     Middleware configs are passed by pointer, and may be nil to accept defaults;
//     DownloadConfig is passed by pointer but is required (FilePath must be set).
//
// Per-request modifiers (WithHeader, WithJSON, WithTimeout, ...) are functional options;
// they apply to individual requests.
// This is a separate concern from instance configuration:
// instance config lives in Config structs; per-request config lives in With* options.
//
//	// Main client: shortcut for defaults
//	client, err := httpc.NewDefault()
//
//	// Main client: Config by value (customized)
//	cfg := httpc.DefaultConfig()
//	cfg.Timeouts.Request = 60 * time.Second
//	client, err = httpc.New(cfg)
//
//	// Session manager: required SessionConfig (NewSessionManagerDefault() for defaults)
//	sm, err := httpc.NewSessionManagerDefault()
//
//	// Download: *DownloadConfig (required, must set FilePath)
//	dcfg := httpc.DefaultDownloadConfig()
//	dcfg.FilePath = "/path/to/file"
//
// # SSRF Protection
//
// By default, AllowPrivateIPs is false;
// this blocks connections to private/reserved IP addresses (127.0.0.1, 10.x, 192.168.x, 169.254.x, etc.).
// This protects against Server-Side Request Forgery attacks.
//
// Set AllowPrivateIPs to true only when connecting to internal services:
//
//	// Allow internal service access (VPNs, proxies, corporate networks)
//	cfg := httpc.DefaultConfig()
//	cfg.Security.AllowPrivateIPs = true
//	client, err := httpc.New(cfg)
//
//	// Or use the secure preset (SSRF protection already enabled)
//	client, err = httpc.New(httpc.SecureConfig())
//
// # Request Options
//
// Core options:
//
//	// Headers
//	httpc.WithHeader("Authorization", "Bearer token")
//	httpc.WithHeaderMap(map[string]string{"X-Custom": "value"})
//	httpc.WithUserAgent("my-app/1.0")
//
//	// Body
//	httpc.WithJSON(data)
//	httpc.WithXML(data)
//	httpc.WithForm(map[string]string{"key": "value"})
//	httpc.WithFormData(multipartData)
//	httpc.WithFile("file", "document.pdf", fileBytes)
//	httpc.WithBody(rawData)
//	httpc.WithBinary(binaryData)
//
//	// Query parameters
//	httpc.WithQuery("page", 1)
//	httpc.WithQueryMap(map[string]any{"page": 1, "limit": 10})
//
//	// Authentication
//	httpc.WithBearerToken(token)
//	httpc.WithBasicAuth(username, password)
//
//	// Cookies
//	httpc.WithCookies([]http.Cookie{{Name: "session", Value: "abc"}})
//	httpc.WithCookieString("session=abc; token=xyz")
//	httpc.WithCookieMap(map[string]string{"session": "abc"})
//	httpc.WithSecureCookie(securityConfig)
//
//	// Request control
//	httpc.WithContext(ctx)
//	httpc.WithTimeout(30 * time.Second)
//	httpc.WithNoTimeout() // lift the client default for one slow call
//	httpc.WithMaxRetries(3)
//	httpc.WithRetryNonIdempotent(true) // opt in to POST retries (replay-safe endpoints only)
//	httpc.WithFollowRedirects(false)
//	httpc.WithMaxRedirects(5)
//	httpc.WithStreamBody(true) // Download only; errors on Get/Post/...
//
//	// Package-level routing (package-level functions only — see below)
//	httpc.WithProxy("http://proxy:8080") // route this call through a proxy
//	httpc.WithSystemProxy()              // use the system-configured proxy, if any
//	httpc.WithTLSFingerprint("chrome")   // impersonate Chrome on this call
//
//	// Callbacks
//	httpc.WithOnRequest(callback)
//	httpc.WithOnResponse(callback)
//
// # Package-Level Routing (WithProxy / WithSystemProxy / WithTLSFingerprint)
//
// The package-level functions (Get, Post, Request, Download, ...) use a shared default client.
// WithProxy, WithSystemProxy, and WithTLSFingerprint route a single call through a dedicated client instead,
// leaving the default client (and any other in-flight calls) untouched:
//
//	result, err := httpc.Get("https://api.example.com/data",
//	    httpc.WithSystemProxy(),
//	    httpc.WithTLSFingerprint("chrome-windows"),
//	)
//
// WithProxy routes through an explicit proxy;
// WithSystemProxy enables automatic system-proxy detection,
// using environment variables and platform settings.
// When both are present, WithProxy wins, matching Config's priority.
// Each distinct (proxy, fingerprint) combination is cached as its own client,
// inheriting the same secure defaults as the default client (SSRF protection, TLS 1.2+, timeouts, retries),
// differing only in the routing options. Close them with CloseRoutedClients.
//
// These are routing options, and only meaningful on package-level functions.
// On an explicit client instance they return an error;
// use Config.Connection.ProxyURL, Config.Connection.EnableSystemProxy,
// or Config.Security.TLSFingerprint there instead.
//
// # DomainClient
//
// For session management across requests to the same domain:
//
//	dc, err := httpc.NewDomain("https://api.example.com", httpc.DefaultConfig())
//	defer func() { _ = dc.Close() }()
//
//	dc.SetHeader("Authorization", "Bearer "+token)
//
//	// Headers automatically included
//	result, err := dc.Request(ctx, "GET", "/users") // ctx: any context.Context
//
// # Context Handling
//
// Use context for timeout and cancellation:
//
//	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
//	defer cancel()
//
//	result, err := client.Request(ctx, "GET", "https://api.example.com/data")
//
// # Timeout Behavior
//
// By default, TimeoutConfig.ResponseHeader is 0 (disabled).
// The context-level timeout is the sole mechanism controlling how long to wait;
// it comes from Timeouts.Request (default 180s) or WithTimeout().
//
// This design ensures WithTimeout() has full control over request duration,
// which is essential for AI APIs and long-polling endpoints,
// i.e. endpoints that need extended response times:
//
//	// AI API that may take minutes to respond
//	result, err := httpc.Post(url,
//	    httpc.WithJSON(payload),
//	    httpc.WithTimeout(900*time.Second),
//	)
//
// For security-critical applications, use SecureConfig();
// it sets a strict transport-level ResponseHeaderTimeout,
// defense-in-depth against slowloris attacks.
//
// # Request Defaults (RequestDefaults)
//
// Per-request defaults (User-Agent, default headers) live on Config.Defaults (RequestDefaults),
// populated by DefaultConfig().
// Redirect policy lives on Config.Security (FollowRedirects, MaxRedirects, RedirectWhitelist):
//
//	cfg := httpc.DefaultConfig()
//	cfg.Defaults.UserAgent = "myapp/2.0"
//	cfg.Security.FollowRedirects = false
//	cfg.Defaults.Headers["Authorization"] = "Bearer token"
//	client, err := httpc.New(cfg)
//
// # Middleware Configuration
//
// Every configurable middleware follows the same pattern: a XxxConfig struct,
// a DefaultXxxConfig() constructor, and a XxxMiddleware(cfg) factory;
// the factory accepts a nil config, selecting defaults.
// Start from the default, modify fields, then pass to the constructor:
//
//	cfg := httpc.DefaultConfig()
//	loggingMw := httpc.LoggingMiddleware(&httpc.LoggingConfig{
//	    LogFunc: log.Printf,
//	})
//	metricsMw := httpc.MetricsMiddleware(&httpc.MetricsConfig{
//	    OnMetrics: func(method, url string, code int, d time.Duration, err error) {
//	        log.Printf("%s %s -> %d (%v)", method, url, code, d)
//	    },
//	})
//	requestIDMw := httpc.RequestIDMiddleware(httpc.DefaultRequestIDConfig())
//	auditCfg := httpc.DefaultAuditConfig()
//	auditCfg.OnAudit = func(event httpc.AuditEvent) {
//	    log.Printf("audit %s %s", event.Method, event.URL)
//	}
//	auditMw := httpc.AuditMiddleware(auditCfg)
//	timeoutMw := httpc.TimeoutMiddleware(&httpc.TimeoutMiddlewareConfig{
//	    Duration: 30 * time.Second,
//	})
//	headerMw := httpc.HeaderMiddleware(&httpc.HeaderConfig{
//	    Headers: map[string]string{"X-Service": "api"},
//	})
//	cfg.Middleware.Middlewares = []httpc.MiddlewareFunc{
//	    loggingMw, metricsMw, requestIDMw, auditMw, timeoutMw, headerMw,
//	}
//	client, err := httpc.New(cfg)
//
// For more information, see https://github.com/cybergodev/httpc
package httpc
