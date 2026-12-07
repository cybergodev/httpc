package httpc

import (
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cybergodev/httpc/internal/validation"
)

// SessionConfig configures SessionManager behavior.
// See DefaultSessionConfig for the defaults.
type SessionConfig struct {
	// CookieSecurity configures cookie security validation.
	// If nil, no cookie security validation is performed.
	CookieSecurity *CookieSecurityConfig
}

// DefaultSessionConfig returns a SessionConfig with default settings.
// By default, no cookie security validation is performed.
//
// Example:
//
//	cfg := httpc.DefaultSessionConfig()
//	cfg.CookieSecurity = httpc.StrictCookieSecurityConfig()
//	sm, err := httpc.NewSessionManager(cfg)
func DefaultSessionConfig() SessionConfig {
	return SessionConfig{}
}

// SessionManager manages session state (cookies and headers) for DomainClient instances.
// It provides thread-safe access to session data.
// Create one with NewSessionManager or NewSessionManagerDefault;
// a zero-value SessionManager is also usable; its internal maps initialize lazily on first write.
//
// Cookies are stored keyed by name only;
// a same-name cookie with a different Path or Domain overwrites the earlier one.
// DomainClient scopes each session to a single base origin, so this is not hit in normal use;
// sharing one SessionManager across origins that set same-name cookies is not supported.
type SessionManager struct {
	mu             sync.RWMutex
	cookies        map[string]*http.Cookie
	headers        map[string]string
	cookieSecurity *CookieSecurityConfig
}

// NewSessionManager creates a new SessionManager with the given configuration.
// Pass DefaultSessionConfig() for defaults, or use NewSessionManagerDefault() as a shortcut.
//
// Example:
//
//	cfg := httpc.DefaultSessionConfig()
//	cfg.CookieSecurity = mySecurityConfig
//	sm, err := httpc.NewSessionManager(cfg)
//
// The returned error is always nil; the signature reserves it for future validation failures.
func NewSessionManager(cfg SessionConfig) (*SessionManager, error) {
	return &SessionManager{
		cookies:        make(map[string]*http.Cookie),
		headers:        make(map[string]string),
		cookieSecurity: cfg.CookieSecurity,
	}, nil
}

// NewSessionManagerDefault creates a SessionManager with default settings.
// It is a shortcut for NewSessionManager(DefaultSessionConfig());
// see NewSessionManager for the error contract.
//
// Example:
//
//	sm, err := httpc.NewSessionManagerDefault()
func NewSessionManagerDefault() (*SessionManager, error) {
	return NewSessionManager(DefaultSessionConfig())
}

// ensureMaps lazily initializes the session maps.
// NewSessionManager allocates both at construction;
// a zero-value SessionManager (&SessionManager{}) would otherwise panic on the first write to a nil map.
// Accepting the zero value matches the nil-receiver guards on every method:
// a mis-constructed SessionManager degrades to an empty session instead of a runtime panic.
// Caller must hold s.mu.
func (s *SessionManager) ensureMaps() {
	if s.cookies == nil {
		s.cookies = make(map[string]*http.Cookie)
	}
	if s.headers == nil {
		s.headers = make(map[string]string)
	}
}

// SetCookieSecurity sets the cookie security configuration.
// This affects all subsequent SetCookie calls.
func (s *SessionManager) SetCookieSecurity(config *CookieSecurityConfig) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cookieSecurity = config
}

// SetHeader adds or updates a header in the session.
// The key is stored in canonical (http.CanonicalHeaderKey) form,
// so "cache-control" and "Cache-Control" address the same entry, and the last write wins.
// Returns an error if the header key or value is invalid.
func (s *SessionManager) SetHeader(key, value string) error {
	if s == nil {
		return ErrNilSessionManager
	}
	if err := validation.ValidateHeaderKeyValue(key, value); err != nil {
		// Same sentinel as the option path (WithHeader): errors.Is across
		// both layers must agree for the same validation failure. The
		// rendered text is unchanged ("invalid header: …").
		return fmt.Errorf("%w: %w", ErrInvalidHeader, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()

	s.headers[http.CanonicalHeaderKey(key)] = value
	return nil
}

// SetHeaders adds or updates multiple headers in the session.
// Keys are stored in canonical form (see SetHeader); input keys are visited in sorted order,
// so a header supplied under multiple casings resolves to the later key in sort order,
// not Go's random map iteration order.
// Returns an error if any header key or value is invalid.
func (s *SessionManager) SetHeaders(headers map[string]string) error {
	if s == nil {
		return ErrNilSessionManager
	}
	// Validate and write in sorted key order:
	// the reported offending key is then deterministic regardless of map iteration order,
	// the same determinism contract as WithHeaderMap.
	keys := sortedKeys(headers)
	for _, k := range keys {
		if err := validation.ValidateHeaderKeyValue(k, headers[k]); err != nil {
			// Same sentinel as the option path (WithHeaderMap); the rendered
			// text is unchanged ("invalid header <key>: …").
			return fmt.Errorf("%w %s: %w", ErrInvalidHeader, k, err)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()

	for _, k := range keys {
		s.headers[http.CanonicalHeaderKey(k)] = headers[k]
	}
	return nil
}

// DeleteHeader removes a header from the session.
// The lookup is case-insensitive: it canonicalizes the key (see SetHeader),
// so DeleteHeader("cache-control") removes a header stored as "Cache-Control".
func (s *SessionManager) DeleteHeader(key string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.headers, http.CanonicalHeaderKey(key))
}

// ClearHeaders removes all headers from the session.
func (s *SessionManager) ClearHeaders() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.headers = make(map[string]string)
}

// GetHeaders returns a copy of all session headers,
// with keys in canonical (http.CanonicalHeaderKey) form — see SetHeader.
func (s *SessionManager) GetHeaders() map[string]string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	headers := make(map[string]string, len(s.headers))
	maps.Copy(headers, s.headers)
	return headers
}

// isDeletionCookie reports whether cookie carries RFC 6265 deletion semantics:
// net/http maps a Max-Age=0 Set-Cookie, or one with a past Expires,
// to MaxAge < 0 / a past Expires, meaning "remove the cookie by name".
// Such a cookie must delete the stored entry, never be stored by name,
// otherwise a logged-out session id is replayed on every subsequent request forever.
// Shared by storeCookies (capture path) and SetCookie/SetCookies (public API path).
func isDeletionCookie(cookie *http.Cookie) bool {
	// RFC 6265 §5.2.2: Max-Age takes precedence over Expires.
	// MaxAge < 0 always deletes (also how net/http maps a server's Max-Age=0).
	// A cookie with a POSITIVE MaxAge and a past Expires is NOT a deletion,
	// because the Max-Age wins and the cookie lives until its Max-Age elapses.
	// MaxAge 0 means "unspecified", leaving Expires to decide.
	if cookie.MaxAge != 0 {
		return cookie.MaxAge < 0
	}
	return !cookie.Expires.IsZero() && cookie.Expires.Before(time.Now())
}

// isExpiredCookie reports whether a stored cookie's Expires moment has passed.
// Sessions have no background sweeper:
// expiry is enforced on read (prepareOptions, GetCookies, GetCookie),
// so an expired cookie stops being sent and disappears from the session view at the same instant.
func isExpiredCookie(cookie *http.Cookie) bool {
	return !cookie.Expires.IsZero() && cookie.Expires.Before(time.Now())
}

// applyMaxAgeExpiry normalizes a stored cookie's positive Max-Age into an Expires moment,
// so the read-side isExpiredCookie, which compares Expires only, can enforce it;
// RFC 6265 §5.2.2: Max-Age takes precedence, so it overwrites any Expires the cookie carried.
// Without this normalization, a Max-Age-only cookie never expires.
func applyMaxAgeExpiry(c *http.Cookie) {
	if c.MaxAge > 0 {
		c.Expires = time.Now().Add(time.Duration(c.MaxAge) * time.Second)
		c.MaxAge = 0
	}
}

// cookieMatchesRequest applies the RFC 6265 replay scoping rules to a stored cookie:
// the Secure attribute (never replayed over cleartext) and §5.1.4 path-match.
// An empty cookie Path defaults to the match-everything "/" scope,
// as does one not starting with "/", which §5.2.4 says to ignore.
// DEVIATION from §5.4 default-path derivation, deliberate: RFC 6265 scopes a
// Path-less cookie to the DIRECTORY of the URI that set it, but the session
// store does not record that URI (the public SetCookie API has no URL
// context), so the default-path cannot be derived; the cookie instead matches
// every path. Blast radius is bounded by DomainClient's base-origin gate.
func cookieMatchesRequest(c *http.Cookie, reqPath string, secureScheme bool) bool {
	if c.Secure && !secureScheme {
		return false
	}
	cookiePath := c.Path
	if cookiePath == "" || !strings.HasPrefix(cookiePath, "/") {
		return true
	}
	if cookiePath == reqPath {
		return true
	}
	// Prefix match requires a path-segment boundary:
	// either the cookie path ends with "/" or the next request-path byte is "/",
	// which blocks "/admin" matching "/adminx".
	// Equality was handled above, so the index is in range.
	return strings.HasPrefix(reqPath, cookiePath) &&
		(strings.HasSuffix(cookiePath, "/") || reqPath[len(cookiePath)] == '/')
}

// SetCookie adds or updates a cookie in the session.
// Returns an error if the cookie is nil or invalid;
// if cookie security is configured, the cookie must also pass those requirements.
// A cookie with RFC 6265 deletion semantics, MaxAge < 0 or a past Expires,
// removes the stored cookie instead of being stored, matching the capture path.
func (s *SessionManager) SetCookie(cookie *http.Cookie) error {
	if s == nil {
		return ErrNilSessionManager
	}
	if cookie == nil {
		return fmt.Errorf("%w: cookie cannot be nil", ErrInvalidCookie)
	}
	if isDeletionCookie(cookie) {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.cookies, cookie.Name)
		return nil
	}
	if err := validation.ValidateCookie(cookie); err != nil {
		return fmt.Errorf("invalid cookie: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()

	// Apply cookie security validation if configured (inside lock for thread safety)
	if err := s.validateCookieSecurity(cookie); err != nil {
		return fmt.Errorf("cookie security validation failed: %w", err)
	}

	// Defensive copy, matching storeCookies/captureFromOptions:
	// storing the caller's pointer would let that *http.Cookie be mutated later,
	// racing the session's read paths (which snapshot the value under RLock).
	cp := *cookie
	applyMaxAgeExpiry(&cp)
	s.cookies[cp.Name] = &cp
	return nil
}

// SetCookies adds or updates multiple cookies in the session.
// Returns an error if any cookie is nil or invalid.
// If cookie security is configured, validates against security requirements.
func (s *SessionManager) SetCookies(cookies []*http.Cookie) error {
	if s == nil {
		return ErrNilSessionManager
	}
	// Pre-validate all cookies outside the lock.
	// Deletion-semantic cookies are skipped by BOTH validation passes:
	// logout cookies typically carry no Secure/HttpOnly attributes,
	// and validating them first would let a strict cookie-security config abort the whole batch,
	// leaving the stale session cookie in place,
	// the exact replay condition the deletion check exists to prevent.
	// They only remove state; there is nothing to validate.
	for i, cookie := range cookies {
		if cookie == nil {
			return fmt.Errorf("cookie at index %d is nil", i)
		}
		if isDeletionCookie(cookie) {
			continue
		}
		if err := validation.ValidateCookie(cookie); err != nil {
			return fmt.Errorf("invalid cookie at index %d: %w", i, err)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()

	// Validate all cookies for security before storing any (atomic write)
	for _, cookie := range cookies {
		if isDeletionCookie(cookie) {
			continue
		}
		if err := s.validateCookieSecurity(cookie); err != nil {
			return fmt.Errorf("cookie security validation failed for %s: %w", cookie.Name, err)
		}
	}

	// All passed, store cookies — defensively copied (see SetCookie).
	// Deletion-semantic cookies remove their stored entry instead,
	// matching SetCookie and storeCookies (see isDeletionCookie).
	for _, cookie := range cookies {
		if isDeletionCookie(cookie) {
			delete(s.cookies, cookie.Name)
			continue
		}
		cp := *cookie
		applyMaxAgeExpiry(&cp)
		s.cookies[cp.Name] = &cp
	}
	return nil
}

// DeleteCookie removes a cookie from the session by name.
func (s *SessionManager) DeleteCookie(name string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.cookies, name)
}

// ClearCookies removes all cookies from the session.
func (s *SessionManager) ClearCookies() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.cookies = make(map[string]*http.Cookie)
}

// GetCookies returns a copy of all session cookies.
// Cookies whose Expires moment has passed are omitted;
// the returned view matches what a request would actually send.
func (s *SessionManager) GetCookies() []*http.Cookie {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	n := 0
	for _, cookie := range s.cookies {
		if !isExpiredCookie(cookie) {
			n++
		}
	}
	if n == 0 {
		return nil
	}
	// Allocate all cookie structs in one contiguous backing array,
	// reducing N individual heap allocations to 2 (backing + pointer slice).
	backing := make([]http.Cookie, n)
	cookies := make([]*http.Cookie, 0, n)
	for _, cookie := range s.cookies {
		if isExpiredCookie(cookie) {
			continue
		}
		backing[len(cookies)] = *cookie
		cookies = append(cookies, &backing[len(cookies)])
	}
	return cookies
}

// GetCookie returns a copy of a cookie by name, or nil if not found.
func (s *SessionManager) GetCookie(name string) *http.Cookie {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	if cookie, ok := s.cookies[name]; ok && !isExpiredCookie(cookie) {
		cookieCopy := *cookie
		return &cookieCopy
	}
	return nil
}

// prepareOptions creates RequestOptions from the current session state.
// This is used internally by DomainClient to apply session cookies and headers to outgoing requests.
// fullURL is the request target:
// session cookies are replayed only when their stored Path and Secure attributes match it,
// per RFC 6265 §5.1.4 path-match and the Secure flag,
// so a cookie scoped to /admin is never broadcast site-wide.
func (s *SessionManager) prepareOptions(fullURL string) []RequestOption {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cookieCount := len(s.cookies)
	headerCount := len(s.headers)

	if cookieCount == 0 && headerCount == 0 {
		return nil
	}

	// Replay scoping inputs.
	// Parse failures and empty paths fall back to the permissive defaults,
	// where "/" matches every cookie-path and the scheme is not secure:
	// buildURL has already built and validated the URL,
	// so this only guards against regressions without withholding session state on false alarms.
	reqPath, secureScheme := "/", false
	if u, err := url.Parse(fullURL); err == nil {
		if u.Path != "" {
			reqPath = u.Path
		}
		secureScheme = u.Scheme == "https"
	}

	options := make([]RequestOption, 0, 2)

	if cookieCount > 0 {
		// Batch all cookies into a single option to avoid N closure allocations.
		// Sorted by name so the Cookie header order is deterministic regardless of map iteration order,
		// matching WithCookieMap's determinism contract,
		// which gateways that sign or replay-check headers care about.
		// Expired entries are skipped (isExpiredCookie):
		// without this filter, a cookie whose Expires passed would be sent forever,
		// since sessions only remove entries on explicit deletion.
		names := make([]string, 0, cookieCount)
		for name := range s.cookies {
			names = append(names, name)
		}
		slices.Sort(names)
		cookies := make([]http.Cookie, 0, cookieCount)
		for _, name := range names {
			if c := s.cookies[name]; !isExpiredCookie(c) && cookieMatchesRequest(c, reqPath, secureScheme) {
				cookies = append(cookies, *c)
			}
		}
		if len(cookies) > 0 {
			options = append(options, RequestOptionFunc(func(r RequestMutator) error {
				existing := r.Cookies()
				r.SetCookies(append(existing, cookies...))
				return nil
			}))
		}
	}

	if headerCount > 0 {
		headersCopy := make(map[string]string, headerCount)
		maps.Copy(headersCopy, s.headers)
		options = append(options, WithHeaderMap(headersCopy))
	}

	return options
}

// validateCookieSecurity checks cookie against the session's security config.
// Returns nil if no security config is set or if the cookie passes validation.
// This is the single entry point for all cookie security checks in SessionManager.
func (s *SessionManager) validateCookieSecurity(cookie *http.Cookie) error {
	if s.cookieSecurity == nil {
		return nil
	}
	return validation.ValidateCookieSecurity(cookie, s.cookieSecurity)
}

// UpdateFromResult updates session cookies from a Result.
// If cookie security is configured, insecure cookies are silently skipped.
func (s *SessionManager) UpdateFromResult(result *Result) {
	if s == nil {
		return
	}
	if result == nil || result.Response == nil || len(result.Response.Cookies) == 0 {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()

	s.storeCookies(result.Response.Cookies)
}

// UpdateFromCookies updates session cookies from a slice of http.Cookie.
// If cookie security is configured, insecure cookies are silently skipped.
func (s *SessionManager) UpdateFromCookies(cookies []*http.Cookie) {
	if s == nil {
		return
	}
	if len(cookies) == 0 {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()

	s.storeCookies(cookies)
}

// storeCookies validates and stores copies of cookies in the session map.
// Caller must hold s.mu.
func (s *SessionManager) storeCookies(cookies []*http.Cookie) {
	for _, cookie := range cookies {
		if cookie == nil {
			continue
		}
		// RFC 6265 deletion cookies remove the stored cookie instead of being stored by name,
		// because net/http maps Max-Age=0 to MaxAge < 0,
		// and an Expires in the past deletes as well;
		// otherwise a logged-out session id is replayed on every subsequent request forever.
		if isDeletionCookie(cookie) {
			delete(s.cookies, cookie.Name)
			continue
		}
		if err := validation.ValidateCookie(cookie); err != nil {
			continue
		}
		if err := s.validateCookieSecurity(cookie); err != nil {
			continue
		}
		cp := *cookie
		applyMaxAgeExpiry(&cp)
		s.cookies[cp.Name] = &cp
	}
}

// captureFromOptions extracts cookies and headers from RequestOptions,
// storing them in the session.
//
// The extraction is STATIC, so user options are not executed a second time:
// it type-switches over the named option types,
// namely cookieOption, headerOption, and headerMapOption,
// and never executes the option closure.
// Cookies and headers set by a custom (unrecognized) option are therefore NOT captured,
// so persist session state via DomainClient.SetCookie/SetHeader or SessionManager,
// not via an inline RequestOption.
func (s *SessionManager) captureFromOptions(options []RequestOption) {
	var cookies []http.Cookie
	var headers map[string]string

	for _, opt := range options {
		switch o := any(opt).(type) {
		case *cookieOption:
			cookies = append(cookies, o.cookies...)
		case *headerOption:
			if headers == nil {
				headers = make(map[string]string)
			}
			headers[http.CanonicalHeaderKey(o.key)] = o.value
		case *headerMapOption:
			if headers == nil {
				headers = make(map[string]string, len(o.headers))
			}
			// Sorted order (same rule as SetHeaders):
			// a map carrying the same header under multiple casings resolves to the later key in sort order,
			// independent of Go's randomized map iteration.
			for _, k := range sortedKeys(o.headers) {
				headers[http.CanonicalHeaderKey(k)] = o.headers[k]
			}
		default:
			// Unrecognized option: cannot extract statically, skip.
		}
	}

	if len(cookies) == 0 && len(headers) == 0 {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureMaps()

	// Delegate to storeCookies:
	// the same validate-then-copy gate and the same single security entry point,
	// validateCookieSecurity, as every other write path;
	// an inline copy of that gate would drift as storeCookies gains rules.
	// WithCookies already validates at option-application time,
	// so this only matters for custom options that call SetCookies directly.
	cookiePtrs := make([]*http.Cookie, len(cookies))
	for i := range cookies {
		cookiePtrs[i] = &cookies[i]
	}
	s.storeCookies(cookiePtrs)

	// Keys arrive already canonicalized (see the extraction loop above),
	// so distinct entries cannot collide here and the write order is irrelevant.
	// The later-option-wins result matches what the request actually sent:
	// the engine's SetHeader canonicalizes too,
	// and options apply in order with the last write winning deterministically.
	for key, value := range headers {
		if err := validation.ValidateHeaderKeyValue(key, value); err != nil {
			continue
		}
		// Canonicalize to keep the session-map invariant.
		s.headers[http.CanonicalHeaderKey(key)] = value
	}
}
