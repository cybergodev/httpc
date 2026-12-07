package httpc

import (
	"time"

	"golang.org/x/net/publicsuffix"
)

// SecureConfig returns a configuration optimized for security-critical applications.
//
// Key security features:
//   - AllowPrivateIPs = false: Blocks connections to private/reserved IP addresses (SSRF protection)
//   - BlockBenchmarkRange = true: Also blocks 198.18.0.0/15 (RFC 2544; see SecurityConfig)
//   - FollowRedirects = false: Prevents redirect-based SSRF attacks
//   - Stricter timeouts: Reduces window for slowloris attacks
//   - Smaller response limits: Prevents memory exhaustion
//   - Cookie jar with a Public Suffix List: Prevents cross-site cookie leakage
//     (both cookie-enabled presets wire the PSL table; see the notes below).
//
// Use this preset when making requests to user-provided URLs or in security-sensitive contexts.
//
// Cookies: EnableCookies is true with PublicSuffixList set to golang.org/x/net/publicsuffix.List,
// so a compromised host cannot set cookies for sibling domains (Domain=com supercookies are rejected).
// Both cookie-enabled presets (SecureConfig, PerformanceConfig) link the PSL table;
// DefaultConfig leaves cookies off entirely.
func SecureConfig() Config {
	cfg := DefaultConfig()

	// Timeouts - stricter for security
	cfg.Timeouts.Request = 15 * time.Second
	cfg.Timeouts.Dial = 5 * time.Second
	cfg.Timeouts.TLSHandshake = 5 * time.Second
	cfg.Timeouts.ResponseHeader = 10 * time.Second // Transport-level defense-in-depth against slowloris
	cfg.Timeouts.IdleConn = 30 * time.Second

	// Connection - conservative limits; cookies guarded by the public suffix list,
	// so a compromised host cannot set cookies for sibling domains.
	cfg.Connection.MaxIdleConns = 20
	cfg.Connection.MaxConnsPerHost = 5
	cfg.Connection.EnableCookies = true
	cfg.Connection.PublicSuffixList = publicsuffix.List

	// Security - strict settings
	cfg.Security.AllowPrivateIPs = false               // Strict SSRF protection
	cfg.Security.DisablePerRequestSSRFOverride = true  // Lock the SSRF posture: no per-request override
	cfg.Security.BlockBenchmarkRange = true            // Treat 198.18.0.0/15 as private
	cfg.Security.MaxResponseBodySize = 5 * 1024 * 1024 // 5MB limit
	cfg.Security.ValidateURL = true
	cfg.Security.ValidateHeaders = true

	// Retry - minimal retries
	cfg.Retry.MaxRetries = 1
	cfg.Retry.Delay = 2 * time.Second
	cfg.Retry.EnableJitter = true

	// Security - no redirects for security
	cfg.Security.FollowRedirects = false

	return cfg
}

// PerformanceConfig returns a configuration optimized for high-throughput scenarios:
// larger connection pools, a tighter request deadline, and longer dial/TLS/idle windows,
// with URL and header validation kept enabled.
// To disable those validations in a trusted environment,
// set cfg.Security.ValidateURL = false and cfg.Security.ValidateHeaders = false;
// be aware of the security implications (injection attacks, SSRF).
//
// NOTE: cookies are jar-guarded by the public suffix list (same as SecureConfig):
// a compromised host cannot set cookies for sibling domains (Domain=com supercookies rejected).
func PerformanceConfig() Config {
	cfg := DefaultConfig()

	// Timeouts - tight request deadline for fast fail;
	// slightly longer dial/TLS/idle windows for busy pools.
	cfg.Timeouts.Request = 60 * time.Second
	cfg.Timeouts.Dial = 15 * time.Second
	cfg.Timeouts.TLSHandshake = 15 * time.Second
	cfg.Timeouts.ResponseHeader = 0 // Use Request timeout (60s) as sole control
	cfg.Timeouts.IdleConn = 120 * time.Second

	// Connection - larger pools for throughput; cookies guarded by the public
	// suffix list, so jar reuse across hosts cannot leak sibling-domain cookies.
	cfg.Connection.MaxIdleConns = 100
	cfg.Connection.MaxConnsPerHost = 20
	cfg.Connection.EnableCookies = true
	cfg.Connection.PublicSuffixList = publicsuffix.List

	// Security - maintain essential validation for security
	cfg.Security.MaxResponseBodySize = 50 * 1024 * 1024 // 50MB
	cfg.Security.StrictContentLength = false            // Can be relaxed for performance
	cfg.Security.ValidateURL = true                     // SECURITY: Keep URL validation
	cfg.Security.ValidateHeaders = true                 // SECURITY: Keep header validation (O(1) lookup table)

	// Retry - faster retries
	cfg.Retry.Delay = 500 * time.Millisecond
	cfg.Retry.BackoffFactor = 1.5
	cfg.Retry.EnableJitter = true

	return cfg
}

// TestingConfig returns a configuration for local testing:
// TLS verification, SSRF protection, and URL/header validation are all disabled.
// Never use it in production; use SecureConfig() or DefaultConfig() there instead.
// A warning is logged when this is called outside a test environment.
func TestingConfig() Config {
	// Security warning for non-test environments
	warnTestingConfigInProduction()

	cfg := DefaultConfig()

	// Timeouts - shorter for faster tests
	cfg.Timeouts.Dial = 5 * time.Second
	cfg.Timeouts.TLSHandshake = 5 * time.Second
	cfg.Timeouts.ResponseHeader = 0 // Use Request timeout as sole control
	cfg.Timeouts.IdleConn = 30 * time.Second

	// Connection - minimal for testing; the jar still gets the PSL guard:
	// it costs nothing (the table is linked for the other presets anyway)
	// and keeps test servers' Domain=com cookies out of sibling hosts.
	cfg.Connection.MaxIdleConns = 10
	cfg.Connection.MaxConnsPerHost = 5
	cfg.Connection.EnableHTTP2 = false
	cfg.Connection.EnableCookies = true
	cfg.Connection.PublicSuffixList = publicsuffix.List

	// Security - DISABLED for testing only
	cfg.Security.InsecureSkipVerify = true
	cfg.Security.AllowPrivateIPs = true // Allow localhost/private IPs
	cfg.Security.ValidateURL = false
	cfg.Security.ValidateHeaders = false

	// Retry - minimal for faster tests
	cfg.Retry.MaxRetries = 1
	cfg.Retry.Delay = 100 * time.Millisecond
	cfg.Retry.EnableJitter = false

	// Middleware - test user agent
	cfg.Defaults.UserAgent = "httpc-test/1.0"

	return cfg
}

// MinimalConfig returns a lightweight configuration for simple one-off requests:
// retries disabled, redirects disabled, a small connection pool,
// and a 1 MB response body limit. Security validation stays enabled.
func MinimalConfig() Config {
	cfg := DefaultConfig()

	// Timeouts - reasonable defaults
	cfg.Timeouts.Dial = 5 * time.Second
	cfg.Timeouts.TLSHandshake = 5 * time.Second
	cfg.Timeouts.ResponseHeader = 0 // Use Request timeout as sole control
	cfg.Timeouts.IdleConn = 30 * time.Second

	// Connection - minimal
	cfg.Connection.MaxIdleConns = 10
	cfg.Connection.MaxConnsPerHost = 2

	// Security - standard validation
	cfg.Security.MaxResponseBodySize = 1 * 1024 * 1024 // 1MB
	cfg.Security.ValidateURL = true
	cfg.Security.ValidateHeaders = true

	// Retry - disabled
	cfg.Retry.MaxRetries = 0
	cfg.Retry.Delay = 0
	cfg.Retry.BackoffFactor = 1.0
	cfg.Retry.EnableJitter = false

	// Security - no redirects
	cfg.Security.FollowRedirects = false

	return cfg
}
