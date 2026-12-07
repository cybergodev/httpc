package httpc

import (
	"context"
	"fmt"
	"net/url"
	stdpath "path"
	"strings"
)

// DomainClient provides a client scoped to a specific domain with session management.
// It maintains cookies and headers across requests.
// Request methods resolve paths against the base URL.
//
// Error semantics match Client: execution failures are classified as a *ClientError,
// and rejected options return their sentinel error (e.g. ErrInvalidTimeout).
//
// Cross-origin safety: on an absolute URL pointing at a host other than the base host,
// session headers and cookies are neither sent nor captured,
// so base-domain credentials cannot leak to third-party origins.
//
// Session capture is STATIC: cookies and headers are captured from the built-in options,
// namely WithCookies, WithCookieMap, WithCookieString, WithHeader, and WithHeaderMap,
// without executing them, so per-request options run exactly once.
// Cookies or headers set by a custom (unrecognized) RequestOption are therefore not persisted;
// register shared session state via SetCookie/SetHeader/SessionManager instead of an inline option.
// *FormData must still not be shared across concurrent requests (see WithFile).
//
// Redirect caveat: only the FINAL response's Set-Cookie enters the session.
// Cookies set on intermediate redirect hops are discarded by the transport
// (the session replaces the engine cookie jar here, and result cookies come
// from the last response alone), so a login flow whose 3xx carries the session
// cookie must land on a final response that re-sets it — otherwise store it
// via SetCookie. A plain Client with Connection.EnableCookies does not have
// this gap: its net/http jar observes every hop.
//
// Use the DomainClienter interface where a substitutable dependency is needed:
//
//	var dc httpc.DomainClienter
//	dc, err := httpc.NewDomain("https://api.example.com", httpc.DefaultConfig())
type DomainClient struct {
	client    Client
	baseURL   string
	parsedURL *url.URL // Cached parsed URL for efficient URL building
	domain    string
	*SessionManager
}

// NewDomain creates a new DomainClient scoped to the specified base URL.
// The client manages cookies and headers across requests via its SessionManager,
// which is the intended single cookie store; DefaultConfig leaves the engine-level
// cookie jar off — keep Connection.EnableCookies false for that single-store contract.
// Pass DefaultConfig() for defaults, or use NewDomainDefault(baseURL) as a shortcut.
//
// Returns an error if baseURL lacks a scheme or host, or if the configuration fails validation;
// see New for configuration error conditions.
// The returned value is a DomainClienter; type-assert to *DomainClient for the concrete type.
//
// Examples:
//
//	// Use default configuration
//	dc, err := httpc.NewDomain("https://api.example.com", httpc.DefaultConfig())
//
//	// Use custom configuration
//	cfg := httpc.DefaultConfig()
//	cfg.Timeouts.Request = 60 * time.Second
//	dc, err = httpc.NewDomain("https://api.example.com", cfg)
//
//	// Set session headers
//	dc.SetHeader("Authorization", "Bearer token")
//
//	// Make requests relative to base URL
//	result, err := dc.Get("/users")
func NewDomain(baseURL string, cfg Config) (DomainClienter, error) {
	parsedURL, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("invalid base URL: %w", err)
	}

	if parsedURL.Scheme == "" || parsedURL.Host == "" {
		return nil, fmt.Errorf("base URL must include scheme and host")
	}

	cfg, err = validatedCopy(cfg)
	if err != nil {
		return nil, err
	}
	// The SessionManager is the DomainClient's intended single cookie store;
	// NewDomain does not force cfg.Connection.EnableCookies off, so a config
	// that enables the engine jar (e.g. SecureConfig) gets a second, independent
	// store. Session cookies still win on the wire — they are applied as
	// per-request cookies and the transport overlay replaces same-name jar
	// entries — so SetCookie/DeleteCookie/ClearCookies take effect either way.
	// The residual overlap: cookies the jar learned that the session excluded
	// (e.g. redirect-hop Set-Cookie from foreign origins) also reach the wire.
	// Keep EnableCookies=false for the strict single-store contract.
	// Automatic management flows through the session capture/replay path:
	// UpdateFromResult → storeCookies → prepareOptions → WithCookies.
	client, err := newFromConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create domain client: %w", err)
	}

	session, err := NewSessionManager(DefaultSessionConfig())
	if err != nil {
		_ = client.Close() // best-effort cleanup
		return nil, fmt.Errorf("failed to create session: %w", err)
	}

	return &DomainClient{
		client:         client,
		baseURL:        baseURL,
		parsedURL:      parsedURL,
		domain:         parsedURL.Hostname(),
		SessionManager: session,
	}, nil
}

// NewDomainDefault creates a DomainClient scoped to baseURL using DefaultConfig().
// It is a convenience shortcut for NewDomain(baseURL, DefaultConfig()),
// mirroring NewDefault() for the main client; see NewDomain for error conditions.
//
// Example:
//
//	dc, err := httpc.NewDomainDefault("https://api.example.com")
//	defer func() { _ = dc.Close() }()
func NewDomainDefault(baseURL string) (DomainClienter, error) {
	return NewDomain(baseURL, DefaultConfig())
}

// Get makes a GET request to the specified path relative to the base URL.
// Path resolution follows Request: a full http/https URL is used directly.
func (dc *DomainClient) Get(path string, options ...RequestOption) (*Result, error) {
	return dc.request("GET", path, options...)
}

// Post makes a POST request to the specified path relative to the base URL.
// Path resolution follows Request: a full http/https URL is used directly.
func (dc *DomainClient) Post(path string, options ...RequestOption) (*Result, error) {
	return dc.request("POST", path, options...)
}

// Put makes a PUT request to the specified path relative to the base URL.
// Path resolution follows Request: a full http/https URL is used directly.
func (dc *DomainClient) Put(path string, options ...RequestOption) (*Result, error) {
	return dc.request("PUT", path, options...)
}

// Patch makes a PATCH request to the specified path relative to the base URL.
// Path resolution follows Request: a full http/https URL is used directly.
func (dc *DomainClient) Patch(path string, options ...RequestOption) (*Result, error) {
	return dc.request("PATCH", path, options...)
}

// Delete makes a DELETE request to the specified path relative to the base URL.
// Path resolution follows Request: a full http/https URL is used directly.
func (dc *DomainClient) Delete(path string, options ...RequestOption) (*Result, error) {
	return dc.request("DELETE", path, options...)
}

// Head makes a HEAD request to the specified path relative to the base URL.
// Path resolution follows Request: a full http/https URL is used directly.
func (dc *DomainClient) Head(path string, options ...RequestOption) (*Result, error) {
	return dc.request("HEAD", path, options...)
}

// Options makes an OPTIONS request to the specified path relative to the base URL.
// Path resolution follows Request: a full http/https URL is used directly.
func (dc *DomainClient) Options(path string, options ...RequestOption) (*Result, error) {
	return dc.request("OPTIONS", path, options...)
}

// Request makes an HTTP request with the specified method and path relative to the base URL.
// If path is a full http/https URL, it is used directly;
// a path with any other scheme resolves against the base URL like a relative path.
// Use ctx for timeout and cancellation control.
// Errors follow the Client semantics documented on the DomainClient type.
// Request lets DomainClient satisfy the Client interface;
// the Get/Post/Put/Patch/Delete/Head/Options convenience methods share this path resolution.
func (dc *DomainClient) Request(ctx context.Context, method, path string, options ...RequestOption) (*Result, error) {
	if err := dc.checkInit(); err != nil {
		return nil, err
	}

	fullURL, err := dc.buildURL(path)
	if err != nil {
		return nil, err
	}

	// Session state (Authorization headers, cookies) is scoped to the base host —
	// see scopedOptions for the credential-leak rationale.
	allOptions, sessionScoped := dc.scopedOptions(fullURL, options)

	result, err := dc.client.Request(ctx, method, fullURL, allOptions...)
	if err != nil {
		return nil, err
	}

	if result != nil && sessionScoped && dc.targetsFinalURL(result) {
		dc.UpdateFromResult(result)
	}

	return result, nil
}

// targetsBaseHost reports whether the fully built URL points at the client's base origin:
// the comparison is authority-only (host:port, case-insensitive).
// Session headers are origin-scoped:
// a different port on the same hostname must not receive them either.
// Scheme is compared only in the downgrade direction:
// an https base must not replay session state over a cleartext http URL on the same host,
// because Authorization headers have no Secure-cookie-style scheme check;
// an http→https upgrade stays matched,
// since that direction only strengthens transport security.
// Unparseable URLs are treated as base-origin, because buildURL already validated them;
// the lenient default avoids withholding session state on false alarms.
func (dc *DomainClient) targetsBaseHost(fullURL string) bool {
	u, err := url.Parse(fullURL)
	if err != nil || u.Host == "" {
		return true
	}
	if !strings.EqualFold(u.Host, dc.parsedURL.Host) {
		return false
	}
	if strings.EqualFold(dc.parsedURL.Scheme, "https") && strings.EqualFold(u.Scheme, "http") {
		return false // https→http downgrade: session headers must not go out in cleartext
	}
	return true
}

// targetsFinalURL reports whether the response landed on the base origin.
// result.Request.URL is the FINAL request URL after redirects,
// which the engine records as httpResp.Request.URL;
// this closes the redirect hole in the initial-URL gate:
// when a base-origin request is redirected to a third-party origin,
// that origin's Set-Cookie must not be captured into the session,
// where it would be replayed to the base origin on the next request (a session-fixation vector).
// The request-header direction needs no equivalent gate,
// because net/http already strips Authorization/Cookie on cross-origin redirects.
// A nil RequestInfo is treated as base-origin:
// capture is the default and must not be withheld on a malformed Result.
func (dc *DomainClient) targetsFinalURL(result *Result) bool {
	if result == nil || result.Request == nil {
		return true
	}
	return dc.targetsBaseHost(result.Request.URL)
}

// scopedOptions applies the cross-origin credential gate shared by Request and Download.
// The gate reads the fully built URL:
// session state (Authorization headers, cookies) is sent only when that URL targets the base origin,
// and only then may response cookies be captured,
// so a single absolute-URL request must not leak credentials cross-origin.
// One implementation serves both call sites,
// so they cannot drift apart on exactly the guarantee that must not diverge.
func (dc *DomainClient) scopedOptions(fullURL string, options []RequestOption) (allOptions []RequestOption, sessionScoped bool) {
	if sessionScoped = dc.targetsBaseHost(fullURL); sessionScoped {
		return dc.prepareSessionOptions(fullURL, options), true
	}
	return options, false
}

// Download downloads a file from the specified path to cfg.FilePath.
// Response cookies are captured into the session only when the final response landed on the base origin;
// result.RequestURL is the URL after redirects.
// Like Request, session capture is static (see the DomainClient type doc): request options run exactly once.
//
// cfg must be non-nil, and cfg.FilePath must be set (ErrEmptyFilePath otherwise);
// use DefaultDownloadConfig() as the starting point, then set FilePath and,
// as needed, ProgressCallback, Overwrite, ResumeDownload, or Checksum.
func (dc *DomainClient) Download(ctx context.Context, path string, cfg *DownloadConfig, options ...RequestOption) (*DownloadResult, error) {
	if err := dc.checkInit(); err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, fmt.Errorf("download config cannot be nil")
	}

	fullURL, err := dc.buildURL(path)
	if err != nil {
		return nil, err
	}

	// Same cross-origin gate as Request (scopedOptions), plus the final-URL check:
	// DownloadResult.RequestURL is the URL after redirects,
	// so a third-party hop's Set-Cookie stays out of the session.
	allOptions, sessionScoped := dc.scopedOptions(fullURL, options)

	result, err := dc.client.Download(ctx, fullURL, cfg, allOptions...)
	if err != nil {
		return nil, err
	}

	if result != nil && sessionScoped && dc.targetsBaseHost(result.RequestURL) {
		dc.captureDownloadCookies(result)
	}
	return result, nil
}

// prepareSessionOptions merges session state (headers, cookies) with user-provided options.
// The read-then-write sequence is intentionally non-atomic:
// session state is eventually consistent by design,
// and a concurrent request may interleave,
// but each request captures a consistent snapshot at prepareOptions() time.
// fullURL scopes cookie replay to the request's path and scheme (see prepareOptions).
func (dc *DomainClient) prepareSessionOptions(fullURL string, options []RequestOption) []RequestOption {
	managedOptions := dc.prepareOptions(fullURL)
	allOptions := append(managedOptions, options...)
	dc.captureFromOptions(options)
	return allOptions
}

// captureDownloadCookies captures response cookies from a download result into the session.
func (dc *DomainClient) captureDownloadCookies(result *DownloadResult) {
	if result != nil {
		dc.UpdateFromCookies(result.ResponseCookies)
	}
}

// request is an internal helper that delegates to Request with a background context.
// This eliminates code duplication between Request() and the convenience methods.
func (dc *DomainClient) request(method, path string, options ...RequestOption) (*Result, error) {
	return dc.Request(backgroundCtx, method, path, options...)
}

// checkInit validates that the DomainClient is properly initialized.
func (dc *DomainClient) checkInit() error {
	if dc == nil {
		return fmt.Errorf("domain client is nil")
	}
	if dc.SessionManager == nil || dc.client == nil {
		return fmt.Errorf("domain client is not properly initialized; use httpc.NewDomain(baseURL, cfg)")
	}
	return nil
}

// hasHTTPSchemePrefix reports whether s begins with an "http://" or "https://" scheme,
// ASCII case-insensitively.
// The match must be case-insensitive because url.Parse lowercases schemes:
// an uppercase "HTTP://host" is still an absolute URL,
// and a case-sensitive prefix check would wrongly join it onto the base path.
func hasHTTPSchemePrefix(s string) bool {
	return (len(s) >= 7 && strings.EqualFold(s[:7], "http://")) ||
		(len(s) >= 8 && strings.EqualFold(s[:8], "https://"))
}

func (dc *DomainClient) buildURL(pathStr string) (string, error) {
	if pathStr == "" {
		return dc.baseURL, nil
	}

	// Full http/https URL: use it verbatim.
	if hasHTTPSchemePrefix(pathStr) {
		parsedURL, err := url.Parse(pathStr)
		if err == nil && parsedURL.Scheme != "" && parsedURL.Host != "" {
			return pathStr, nil
		}
	}

	// Use cached parsed URL (initialized in NewDomain, read-only here)
	if dc.parsedURL == nil {
		return "", fmt.Errorf("base URL was not properly initialized")
	}

	// Clone the cached URL to avoid modifying the original
	result := *dc.parsedURL

	// Parse pathStr to separate path from query/fragment.
	// PATH FIDELITY NOTE: joining happens on the DECODED form,
	// where url.Parse hands us parsed.Path with %2F already decoded to "/",
	// so an encoded slash inside one segment is rejoined as a SEGMENT SEPARATOR,
	// e.g. "/files/a%2Fb" becomes "/files/a/b".
	// Resource identifiers containing literal slashes are addressed as different resources,
	// so callers that need slash-preserving segments must pass the path pre-joined,
	// in a form the server accepts, or use Client.Request with the full URL,
	// which does not re-join paths.
	// Traversal defense is unaffected:
	// a decoded ".." is cleaned by the Join below and scope-checked afterward.
	parsed, err := url.Parse(pathStr)
	if err != nil {
		return "", fmt.Errorf("invalid path %q: %w", pathStr, err)
	}
	wantTrailingSlash := strings.HasSuffix(parsed.Path, "/")
	result.Path = stdpath.Join(dc.parsedURL.Path, parsed.Path)
	// path.Join strips trailing slashes; restore if the original path had one.
	if wantTrailingSlash && !strings.HasSuffix(result.Path, "/") {
		result.Path += "/"
	}
	// Prevent path traversal: ensure result stays within base path scope.
	// Use path-separator-aware comparison to block prefix collisions,
	// e.g. base "/a" must not allow escape to "/ab".
	// The scope is compared in CLEANED form, because stdpath.Join cleans its output:
	// a base of "/v1/" joins with "users" into "/v1/users",
	// so the base's trailing slash does not survive the join.
	// Comparing against the RAW base path would demand a "/v1//" prefix that can never match,
	// rejecting every non-empty request path for trailing-slash bases,
	// the most common REST spelling ("https://api.example.com/v1/").
	// stdpath.Clean("") is ".": both spellings mean "no path scope" and skip the check,
	// exactly as the raw empty path does.
	baseScope := stdpath.Clean(dc.parsedURL.Path)
	if baseScope != "" && baseScope != "/" && baseScope != "." {
		if result.Path != baseScope && !strings.HasPrefix(result.Path, baseScope+"/") {
			return "", fmt.Errorf("path %q escapes base URL scope", pathStr)
		}
	}
	// Preserve trailing slash from base URL when request path is empty
	if parsed.Path == "" && strings.HasSuffix(dc.parsedURL.Path, "/") &&
		!strings.HasSuffix(result.Path, "/") {
		result.Path += "/"
	}
	// Merge query params: base URL params + path params
	if parsed.RawQuery != "" {
		if result.RawQuery != "" {
			result.RawQuery = result.RawQuery + "&" + parsed.RawQuery
		} else {
			result.RawQuery = parsed.RawQuery
		}
	}
	if parsed.Fragment != "" {
		result.Fragment = parsed.Fragment
	}
	return result.String(), nil
}

// URL returns the base URL.
// Returns empty string if the receiver is nil.
func (dc *DomainClient) URL() string {
	if dc == nil {
		return ""
	}
	return dc.baseURL
}

// Domain returns the domain name (host without port).
// Returns empty string if the receiver is nil.
func (dc *DomainClient) Domain() string {
	if dc == nil {
		return ""
	}
	return dc.domain
}

// Session returns the underlying SessionManager for direct session management.
// Returns nil if the receiver is nil.
func (dc *DomainClient) Session() *SessionManager {
	if dc == nil {
		return nil
	}
	return dc.SessionManager
}

// Compile-time interface check to ensure DomainClient implements Client.
var _ Client = (*DomainClient)(nil)

// Compile-time interface check to ensure DomainClient implements DomainClienter.
var _ DomainClienter = (*DomainClient)(nil)

// Close closes the underlying HTTP client and releases resources.
// Returns nil if the receiver or underlying client is nil,
// and otherwise returns the underlying client's Close error.
func (dc *DomainClient) Close() error {
	if dc == nil || dc.client == nil {
		return nil
	}
	return dc.client.Close()
}
