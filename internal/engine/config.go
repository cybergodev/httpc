package engine

import (
	"time"

	"github.com/cybergodev/httpc/internal/connection"
	"github.com/cybergodev/httpc/internal/security"
	"github.com/cybergodev/httpc/internal/types"
)

// Config defines the HTTP client configuration.
// Config should be treated as immutable after creation.
//
// Connection holds the transport and connection-pool settings; the engine adds
// request, security, and retry policy on top.
// Sharing one connection.Config value avoids hand-mirrored field copies;
// see buildConnectionConfig and convertToEngineConfig.
type Config struct {
	// Connection carries the transport, TLS, proxy, cookie-jar, and connection-pool configuration.
	// convertToEngineConfig initializes it from connection.DefaultConfig() and overrides the shared fields,
	// so the connection-only fields (MaxTotalConns, ExpectContinueTimeout,
	// DisableKeepAlives, ForceAttemptHTTP2) keep their defaults with no engine-side merge.
	Connection connection.Config

	// Timeout is the overall request timeout, applied at the engine level as the total budget across retries.
	Timeout time.Duration

	// ProxyRotatePerRequest closes idle connections before each request,
	// so the transport re-evaluates the proxy pool.
	// It is engine-only (not a connection.Config field):
	// rotation is an engine/retry concern, not a transport setting.
	ProxyRotatePerRequest bool

	// TLSFingerprint enables full-stack browser transport fingerprinting.
	// The fingerprint adapter replaces the transport, so this is engine-only.
	TLSFingerprint string

	// TLSFingerprintDisableSessionTickets forces a full TLS handshake on every fingerprinted connection
	// (see the public SecurityConfig field).
	TLSFingerprintDisableSessionTickets bool

	// TLSFingerprintDisableOriginRefererRewrite restores byte-for-byte
	// Origin/Referer inheritance on fingerprint redirect hops
	// (see the public SecurityConfig.DisableRedirectOriginRefererRewrite).
	TLSFingerprintDisableOriginRefererRewrite bool

	MaxResponseBodySize     int64
	MaxRequestBodySize      int64
	MaxDecompressedBodySize int64
	ValidateURL             bool
	ValidateHeaders         bool
	StrictContentLength     bool

	// DisablePerRequestSSRFOverride locks the SSRF posture: per-request
	// AllowPrivateIPs overrides are ignored in both directions. Default false
	// honors them (see the public SecurityConfig field).
	DisablePerRequestSSRFOverride bool

	MaxRetries    int
	RetryDelay    time.Duration
	MaxRetryDelay time.Duration
	BackoffFactor float64
	Jitter        bool

	// MaxRetryBodySize caps the retry pre-buffer of io.Reader bodies in bytes.
	// <= 0 selects the default (defaultRetryBodySize).
	MaxRetryBodySize int64

	// RetryNonIdempotent allows retrying non-idempotent methods (POST, PATCH,
	// and custom methods). Default false: a timeout or retryable 5xx may
	// arrive after the server already committed the operation, and replaying
	// the buffered body would duplicate it (duplicate payment, double insert,
	// ...). See the retry guard in executeWithRetry.
	RetryNonIdempotent bool

	// ExtraRetryableStatusCodes are HTTP status codes beyond the built-in set
	// (408/429/500/502/503/504) that should trigger a retry.
	// Seeded from Connection.ProxyRotateOnStatus to rotate proxies on status-based blocks.
	ExtraRetryableStatusCodes []int

	// CustomRetryPolicy allows providing a custom retry policy implementation.
	// If set, it overrides the built-in retry logic.
	CustomRetryPolicy types.RetryPolicy

	UserAgent       string
	Headers         map[string]string
	FollowRedirects bool
	// MaxRedirects is the CheckRedirect cap. A config value of 0 means "not configured"
	// and is normalized to defaultMaxRedirects before the per-request override is applied,
	// so the transport only ever sees 0 via the explicit WithMaxRedirects(0) pointer,
	// where it disables following.
	MaxRedirects int

	// EnableCookies enables automatic cookie handling;
	// the jar itself lives on Connection.CookieJar.
	EnableCookies bool

	// Redirect whitelist configuration
	RedirectWhitelist *security.DomainWhitelist

	// SensitiveHeaders extends the built-in cross-origin redirect strip set
	// (redirectSensitiveHeaders) with caller-declared credential headers,
	// in canonical (http.CanonicalHeaderKey) form. Empty = built-ins only.
	SensitiveHeaders []string

	// Certificate pinning
	CertificatePinner security.CertificatePinner
}

// buildConnectionConfig returns the engine's embedded connection config,
// starting from connection defaults and overriding any field convertToEngineConfig
// already populated. It is the public layer (not the engine) that owns the
// value: convertToEngineConfig seeds Config.Connection from
// connection.DefaultConfig() and copies its public ConnectionConfig fields into
// it, so by the time a Config reaches the engine the connection settings are
// already final and the engine simply carries them through.
//
// connection-only fields (MaxTotalConns, ExpectContinueTimeout, DisableKeepAlives,
// ForceAttemptHTTP2) have no public knob; they keep their connection.DefaultConfig
// values from convertToEngineConfig. The CertificatePinner is assigned to the
// exported Config.Connection.CertPinner field directly (no more SetCertPinner
// side channel).
func buildConnectionConfig(config *Config) *connection.Config {
	// Copy, then write the pinner into the copy: Config is documented as
	// immutable after creation, and writing through &config.Connection would
	// race a concurrent New sharing the same Config value.
	connConfig := new(connection.Config)
	*connConfig = config.Connection
	if config.CertificatePinner != nil {
		connConfig.CertPinner = config.CertificatePinner
	}
	return connConfig
}
