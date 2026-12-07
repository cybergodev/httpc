package httpc

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/connection"
	"github.com/cybergodev/httpc/internal/types"
)

// ============================================================================
// CONFIGURATION TESTS - Config validation, presets, TLS versions
// ============================================================================

// ----------------------------------------------------------------------------
// Config Creation and Defaults
// ----------------------------------------------------------------------------

// TestConfig_Defaults pins the exact value of every DefaultConfig field: a
// silently-shifted default is a behavior change for every caller starting
// from DefaultConfig(), so regressions must fail by name, not merely "be
// positive". (Values mirrored from DefaultConfig in types.go.)
func TestConfig_Defaults(t *testing.T) {
	config := DefaultConfig()

	// Timeouts
	if config.Timeouts.Request != 180*time.Second {
		t.Errorf("Timeouts.Request = %v, want 180s", config.Timeouts.Request)
	}
	if config.Timeouts.Dial != 10*time.Second {
		t.Errorf("Timeouts.Dial = %v, want 10s", config.Timeouts.Dial)
	}
	if config.Timeouts.TLSHandshake != 10*time.Second {
		t.Errorf("Timeouts.TLSHandshake = %v, want 10s", config.Timeouts.TLSHandshake)
	}
	if config.Timeouts.ResponseHeader != 0 {
		t.Errorf("Timeouts.ResponseHeader = %v, want 0 (disabled)", config.Timeouts.ResponseHeader)
	}
	if config.Timeouts.IdleConn != 90*time.Second {
		t.Errorf("Timeouts.IdleConn = %v, want 90s", config.Timeouts.IdleConn)
	}

	// Connection
	if config.Connection.MaxIdleConns != 50 {
		t.Errorf("Connection.MaxIdleConns = %d, want 50", config.Connection.MaxIdleConns)
	}
	if config.Connection.MaxConnsPerHost != 10 {
		t.Errorf("Connection.MaxConnsPerHost = %d, want 10", config.Connection.MaxConnsPerHost)
	}
	if config.Connection.ProxyURL != "" {
		t.Errorf("Connection.ProxyURL = %q, want empty", config.Connection.ProxyURL)
	}
	if config.Connection.EnableSystemProxy {
		t.Error("Connection.EnableSystemProxy = true, want false")
	}
	if !config.Connection.EnableHTTP2 {
		t.Error("Connection.EnableHTTP2 = false, want true")
	}
	if config.Connection.EnableCookies {
		t.Error("Connection.EnableCookies = true, want false")
	}
	if config.Connection.EnableDoH {
		t.Error("Connection.EnableDoH = true, want false")
	}
	if config.Connection.DoHCacheTTL != 5*time.Minute {
		t.Errorf("Connection.DoHCacheTTL = %v, want 5m", config.Connection.DoHCacheTTL)
	}

	// Security
	if config.Security.TLSConfig != nil {
		t.Error("Security.TLSConfig = non-nil, want nil")
	}
	if config.Security.MinTLSVersion != tls.VersionTLS12 {
		t.Errorf("Security.MinTLSVersion = %#x, want TLS 1.2", config.Security.MinTLSVersion)
	}
	if config.Security.MaxTLSVersion != tls.VersionTLS13 {
		t.Errorf("Security.MaxTLSVersion = %#x, want TLS 1.3", config.Security.MaxTLSVersion)
	}
	if config.Security.InsecureSkipVerify {
		t.Error("Security.InsecureSkipVerify = true, want false")
	}
	if config.Security.MaxResponseBodySize != 10*1024*1024 {
		t.Errorf("Security.MaxResponseBodySize = %d, want 10MB", config.Security.MaxResponseBodySize)
	}
	if config.Security.MaxDecompressedBodySize != 100*1024*1024 {
		t.Errorf("Security.MaxDecompressedBodySize = %d, want 100MB", config.Security.MaxDecompressedBodySize)
	}
	if config.Security.AllowPrivateIPs {
		t.Error("Security.AllowPrivateIPs = true, want false")
	}
	if !config.Security.ValidateURL {
		t.Error("Security.ValidateURL = false, want true")
	}
	if !config.Security.ValidateHeaders {
		t.Error("Security.ValidateHeaders = false, want true")
	}
	if !config.Security.StrictContentLength {
		t.Error("Security.StrictContentLength = false, want true")
	}
	if !config.Security.FollowRedirects {
		t.Error("Security.FollowRedirects = false, want true")
	}
	if config.Security.MaxRedirects != 10 {
		t.Errorf("Security.MaxRedirects = %d, want 10", config.Security.MaxRedirects)
	}

	// Retry
	if config.Retry.MaxRetries != 3 {
		t.Errorf("Retry.MaxRetries = %d, want 3", config.Retry.MaxRetries)
	}
	if config.Retry.Delay != 1*time.Second {
		t.Errorf("Retry.Delay = %v, want 1s", config.Retry.Delay)
	}
	if config.Retry.BackoffFactor != 2.0 {
		t.Errorf("Retry.BackoffFactor = %v, want 2.0", config.Retry.BackoffFactor)
	}
	if !config.Retry.EnableJitter {
		t.Error("Retry.EnableJitter = false, want true")
	}
	if config.Retry.MaxRetryDelay != 30*time.Second {
		t.Errorf("Retry.MaxRetryDelay = %v, want 30s", config.Retry.MaxRetryDelay)
	}
	if config.Retry.MaxRetryBodySize != 8*1024*1024 {
		t.Errorf("Retry.MaxRetryBodySize = %d, want 8MB", config.Retry.MaxRetryBodySize)
	}
	if config.Retry.RetryNonIdempotent {
		t.Error("Retry.RetryNonIdempotent = true, want false")
	}
	if config.Retry.CustomPolicy != nil {
		t.Error("Retry.CustomPolicy = non-nil, want nil")
	}

	// Middleware / Defaults
	if config.Middleware.Middlewares != nil {
		t.Error("Middleware.Middlewares = non-nil, want nil")
	}
	if config.Defaults.UserAgent != "httpc/1.0" {
		t.Errorf("Defaults.UserAgent = %q, want %q", config.Defaults.UserAgent, "httpc/1.0")
	}
	if config.Defaults.Headers == nil || len(config.Defaults.Headers) != 0 {
		t.Errorf("Defaults.Headers = %#v, want empty non-nil map", config.Defaults.Headers)
	}
}

// ----------------------------------------------------------------------------
// Config Presets - Creation and Field Verification
// ----------------------------------------------------------------------------

func TestConfig_Presets(t *testing.T) {
	t.Run("SecureConfig", func(t *testing.T) {
		config := SecureConfig()
		client, err := New(config)
		if err != nil {
			t.Fatalf("New(SecureConfig()) failed: %v", err)
		}
		defer func() { _ = client.Close() }()

		// Verify security-focused settings
		if config.Security.MinTLSVersion < tls.VersionTLS12 {
			t.Error("Secure config should enforce TLS 1.2+")
		}
		if config.Security.InsecureSkipVerify {
			t.Error("Secure config should not skip TLS verification")
		}
		if config.Security.AllowPrivateIPs {
			t.Error("Secure config should not allow private IPs")
		}
		if !config.Security.BlockBenchmarkRange {
			t.Error("Secure config should block 198.18.0.0/15 (RFC 2544 benchmarking range)")
		}
		if !config.Connection.EnableCookies {
			t.Error("Secure config should enable the cookie jar (PSL-guarded)")
		}
		if config.Connection.PublicSuffixList == nil {
			t.Error("Secure config should wire the public suffix list")
		}
		if config.Timeouts.Request != 15*time.Second {
			t.Errorf("Expected Timeout=15s, got %v", config.Timeouts.Request)
		}
		if config.Retry.MaxRetries != 1 {
			t.Errorf("Expected MaxRetries=1, got %d", config.Retry.MaxRetries)
		}
		if config.Security.FollowRedirects {
			t.Error("Expected FollowRedirects=false")
		}
	})

	t.Run("PerformanceConfig", func(t *testing.T) {
		config := PerformanceConfig()
		client, err := New(config)
		if err != nil {
			t.Fatalf("New(PerformanceConfig()) failed: %v", err)
		}
		defer func() { _ = client.Close() }()

		// Verify performance-focused settings
		if config.Connection.MaxIdleConns <= 0 {
			t.Error("Performance config should have connection pooling")
		}
		if !config.Connection.EnableHTTP2 {
			t.Error("Performance config should enable HTTP/2")
		}
		if config.Timeouts.Request != 60*time.Second {
			t.Errorf("Expected Timeout=60s, got %v", config.Timeouts.Request)
		}
		if config.Connection.PublicSuffixList == nil {
			t.Error("Performance config should wire the public suffix list (supercookie guard)")
		}
	})

	t.Run("MinimalConfig", func(t *testing.T) {
		config := MinimalConfig()
		client, err := New(config)
		if err != nil {
			t.Fatalf("New(MinimalConfig()) failed: %v", err)
		}
		defer func() { _ = client.Close() }()

		// Verify minimal settings
		if config.Retry.MaxRetries != 0 {
			t.Error("Minimal config should have no retries")
		}
		if config.Security.FollowRedirects {
			t.Error("Minimal config should not follow redirects")
		}
	})

	t.Run("TestingConfig", func(t *testing.T) {
		config := TestingConfig()

		// Verify testing-focused settings
		if config.Timeouts.Request != 180*time.Second {
			t.Errorf("Expected timeout 180s, got %v", config.Timeouts.Request)
		}
		if !config.Security.AllowPrivateIPs {
			t.Error("Expected AllowPrivateIPs to be true")
		}
		if !config.Security.InsecureSkipVerify {
			t.Error("Expected InsecureSkipVerify to be true for testing")
		}
		if config.Retry.MaxRetries != 1 {
			t.Errorf("Expected MaxRetries=1, got %d", config.Retry.MaxRetries)
		}
		if config.Defaults.UserAgent != "httpc-test/1.0" {
			t.Errorf("Expected UserAgent='httpc-test/1.0', got %q", config.Defaults.UserAgent)
		}
		if !config.Connection.EnableCookies {
			t.Error("Expected EnableCookies to be true for testing")
		}
		if config.Connection.PublicSuffixList == nil {
			t.Error("Testing config should wire the public suffix list (supercookie guard)")
		}
	})
}

// ----------------------------------------------------------------------------
// Config Validation - Field-Specific Tests
// ----------------------------------------------------------------------------

func TestConfig_Validation(t *testing.T) {
	t.Run("Timeout", func(t *testing.T) {
		tests := []struct {
			name    string
			timeout time.Duration
			wantErr bool
		}{
			{"Positive", 30 * time.Second, false},
			{"Zero", 0, false},
			{"Negative", -1 * time.Second, true},
			{"TooLarge", 24 * time.Hour, true},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				config := DefaultConfig()
				config.Timeouts.Request = tt.timeout
				_, err := New(config)
				if (err != nil) != tt.wantErr {
					t.Errorf("New() error = %v, wantErr %v", err, tt.wantErr)
				}
			})
		}
	})

	t.Run("MaxRetries", func(t *testing.T) {
		tests := []struct {
			name       string
			maxRetries int
			wantErr    bool
		}{
			{"Zero", 0, false},
			{"Positive", 3, false},
			{"Negative", -1, true},
			{"TooLarge", 100, true},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				config := DefaultConfig()
				config.Retry.MaxRetries = tt.maxRetries
				_, err := New(config)
				if (err != nil) != tt.wantErr {
					t.Errorf("New() error = %v, wantErr %v", err, tt.wantErr)
				}
			})
		}
	})

	t.Run("ConnectionPool", func(t *testing.T) {
		tests := []struct {
			name         string
			maxIdleConns int
			maxConns     int
			wantErr      bool
		}{
			{"Valid", 100, 10, false},
			{"NegativeIdle", -1, 10, true},
			{"NegativePerHost", 100, -1, true},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				config := DefaultConfig()
				config.Connection.MaxIdleConns = tt.maxIdleConns
				config.Connection.MaxConnsPerHost = tt.maxConns
				client, err := New(config)
				if (err != nil) != tt.wantErr {
					t.Errorf("New() error = %v, wantErr %v", err, tt.wantErr)
				}
				if client != nil {
					_ = client.Close()
				}
			})
		}
	})

	t.Run("UserAgent", func(t *testing.T) {
		tests := []struct {
			name      string
			userAgent string
			wantErr   bool
		}{
			{"Valid", "MyApp/1.0", false},
			{"Empty", "", false},
			{"WithCRLF", "MyApp\r\n/1.0", true},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				config := DefaultConfig()
				config.Defaults.UserAgent = tt.userAgent
				client, err := New(config)
				if (err != nil) != tt.wantErr {
					t.Errorf("New() error = %v, wantErr %v", err, tt.wantErr)
				}
				if client != nil {
					_ = client.Close()
				}
			})
		}
	})
}

// ----------------------------------------------------------------------------
// TLS Configuration
// ----------------------------------------------------------------------------

func TestConfig_TLSVersions(t *testing.T) {
	// (The former "MinTLSVersion" and "MaxTLSVersion" subtests were removed:
	// both tables contained only wantErr=false rows setting the versions to
	// their DefaultConfig values — the identical configuration every other
	// test constructs — while the invalid-value rows live in
	// TestValidateConfig_AdditionalBoundaries. The subtests below carry real
	// coverage: the Min>Max rejection and the TLSConfig merge.)

	t.Run("TLSVersionRange", func(t *testing.T) {
		tests := []struct {
			name       string
			minVersion uint16
			maxVersion uint16
			wantErr    bool
		}{
			{"Valid: 1.2-1.3", tls.VersionTLS12, tls.VersionTLS13, false},
			{"Valid: 1.2-1.2", tls.VersionTLS12, tls.VersionTLS12, false},
			{"Invalid: Min>Max", tls.VersionTLS13, tls.VersionTLS12, true},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				config := DefaultConfig()
				config.Security.MinTLSVersion = tt.minVersion
				config.Security.MaxTLSVersion = tt.maxVersion
				client, err := New(config)
				if (err != nil) != tt.wantErr {
					t.Errorf("New() error = %v, wantErr %v", err, tt.wantErr)
				}
				if client != nil {
					_ = client.Close()
				}
			})
		}
	})

	t.Run("WithTLSConfig", func(t *testing.T) {
		config := DefaultConfig()
		config.Security.MinTLSVersion = tls.VersionTLS12
		config.Security.MaxTLSVersion = tls.VersionTLS13
		config.Security.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS13,
		}

		client, err := New(config)
		if err != nil {
			t.Fatalf("Failed to create client: %v", err)
		}
		defer func() { _ = client.Close() }()
	})
}

// ----------------------------------------------------------------------------
// Config Immutability
// ----------------------------------------------------------------------------

func TestConfig_Modification(t *testing.T) {
	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	originalTimeout := config.Timeouts.Request

	client, err := New(config)
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Modify config after client creation
	config.Timeouts.Request = 1 * time.Nanosecond
	config.Retry.MaxRetries = 10

	// Sanity check: config was actually modified
	if config.Timeouts.Request == originalTimeout {
		t.Fatal("sanity check failed: config should have been modified")
	}

	// Verify client is unaffected: make a request that would time out
	// if the client used the modified 1ns timeout.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(10 * time.Millisecond) // Small delay that 1ns timeout can't survive
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	_, err = client.Get(server.URL)
	if err != nil {
		t.Errorf("client should use original timeout, not modified 1ns: %v", err)
	}
}

// ----------------------------------------------------------------------------
// Internal Helper Functions
// ----------------------------------------------------------------------------

// TestConfig_InternalHelpers and TestConfig_AdvancedFields were removed: the former
// asserted isTestEnvironment()==true inside a test binary (tautology; real
// coverage in TestIsTestEnvironment_BoundaryConditions and client_test.go's
// ISV-warning table), the latter assigned a kitchen-sink of fields and only
// asserted New() succeeds — every field's accept/reject behavior is already
// table-tested in TestConfig_Validation and TestValidateConfig_AdditionalBoundaries.

func TestConfig_String(t *testing.T) {
	t.Run("Nil config", func(t *testing.T) {
		var config *Config = nil
		result := config.String()
		if result != "Config{<nil>}" {
			t.Errorf("Expected 'Config{<nil>}', got %q", result)
		}
	})

	t.Run("Default config", func(t *testing.T) {
		config := DefaultConfig()
		result := config.String()

		// Verify key parts are present
		if !strings.Contains(result, "Config{") {
			t.Error("String should start with 'Config{'")
		}
		if !strings.Contains(result, "Request:") {
			t.Error("String should contain 'Request:'")
		}
		if !strings.Contains(result, "ProxyURL:") {
			t.Error("String should contain 'ProxyURL:'")
		}
		if !strings.Contains(result, "TLSConfig:") {
			t.Error("String should contain 'TLSConfig:'")
		}
		if !strings.Contains(result, "<default>") {
			t.Error("String should contain '<default>' for nil TLSConfig")
		}
	})

	t.Run("Config with TLS", func(t *testing.T) {
		config := DefaultConfig()
		config.Security.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}

		result := config.String()
		if !strings.Contains(result, "<configured>") {
			t.Error("String should contain '<configured>' for non-nil TLSConfig")
		}
	})

	t.Run("Config with all fields", func(t *testing.T) {
		config := &Config{
			Timeouts: TimeoutConfig{
				Request:      30 * time.Second,
				Dial:         5 * time.Second,
				TLSHandshake: 5 * time.Second,
			},
			Connection: ConnectionConfig{
				MaxIdleConns:    100,
				MaxConnsPerHost: 20,
				ProxyURL:        "http://proxy:8080",
			},
			Security: SecurityConfig{
				InsecureSkipVerify: true,
				AllowPrivateIPs:    true,
				FollowRedirects:    false,
			},
			Retry: RetryConfig{
				MaxRetries:    3,
				BackoffFactor: 1.5,
			},
			Defaults: RequestDefaults{
				UserAgent: "test-agent",
			},
		}

		result := config.String()

		// Verify all key fields are present
		expectedParts := []string{
			"Request:",
			"Dial:",
			"TLSHandshake:",
			"MaxIdleConns:",
			"MaxConnsPerHost:",
			"ProxyURL:",
			"InsecureSkipVerify:",
			"AllowPrivateIPs:",
			"MaxRetries:",
			"BackoffFactor:",
			"UserAgent:",
			"FollowRedirects:",
		}

		for _, part := range expectedParts {
			if !strings.Contains(result, part) {
				t.Errorf("String should contain %q", part)
			}
		}
	})
}

// ----------------------------------------------------------------------------
// maskProxyURL Tests (via Config.String())
// ----------------------------------------------------------------------------

func TestMaskProxyURL(t *testing.T) {
	tests := []struct {
		name     string
		proxyURL string
		// We test this via Config.String() since maskProxyURL is not exported
		contains    string
		notContains string
	}{
		{
			name:     "Empty URL",
			proxyURL: "",
			contains: "ProxyURL:",
		},
		{
			name:     "URL without credentials",
			proxyURL: "http://proxy.example.com:8080",
			contains: "proxy.example.com",
		},
		{
			name:        "URL with credentials",
			proxyURL:    "http://user:secret@proxy.example.com:8080",
			notContains: "secret",
		},
		{
			name:     "HTTPS proxy URL",
			proxyURL: "https://proxy.example.com:8443",
			contains: "proxy.example.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := DefaultConfig()
			config.Connection.ProxyURL = tt.proxyURL
			result := config.String()

			if tt.contains != "" && !strings.Contains(result, tt.contains) {
				t.Errorf("Expected result to contain %q, got: %s", tt.contains, result)
			}
			if tt.notContains != "" && strings.Contains(result, tt.notContains) {
				t.Errorf("Expected result NOT to contain %q, got: %s", tt.notContains, result)
			}
		})
	}
}

func TestConfig_String_UserAgentTruncation(t *testing.T) {
	config := DefaultConfig()
	config.Defaults.UserAgent = strings.Repeat("x", 60)
	result := config.String()
	if !strings.Contains(result, "x...") {
		t.Error("Long UserAgent should be truncated with '...'")
	}
	config.Defaults.UserAgent = "short-agent"
	result = config.String()
	if !strings.Contains(result, "short-agent") {
		t.Error("Short UserAgent should appear in full")
	}
}

func TestDefaultCookieSecurityConfig(t *testing.T) {
	cfg := DefaultCookieSecurityConfig()
	if cfg == nil {
		t.Fatal("DefaultCookieSecurityConfig returned nil")
	}
	if cfg.RequireSecure {
		t.Error("Default should not require Secure")
	}
	if cfg.RequireHttpOnly {
		t.Error("Default should not require HttpOnly")
	}
}

func TestStrictCookieSecurityConfig(t *testing.T) {
	cfg := StrictCookieSecurityConfig()
	if cfg == nil {
		t.Fatal("StrictCookieSecurityConfig returned nil")
	}
	if !cfg.RequireSecure {
		t.Error("Strict should require Secure")
	}
	if !cfg.RequireHttpOnly {
		t.Error("Strict should require HttpOnly")
	}
	if cfg.RequireSameSite != "Strict" {
		t.Error("Strict should require SameSite=Strict")
	}
}

// ----------------------------------------------------------------------------
// ValidateConfig additional boundary cases
// ----------------------------------------------------------------------------

func TestValidateConfig_AdditionalBoundaries(t *testing.T) {
	// Built before the table so a failure fails here (on the test's own
	// goroutine) instead of inside a table closure, where FailNow would hit
	// the parent t across a subtest boundary.
	pinner, err := NewSPKIHashPinner(testSPKIHashSecondary)
	if err != nil {
		t.Fatalf("NewSPKIHashPinner: %v", err)
	}

	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr bool
	}{
		{"nil config", func(c *Config) {}, true},
		{"negative dial timeout", func(c *Config) { c.Timeouts.Dial = -1 * time.Second }, true},
		{"negative TLS handshake timeout", func(c *Config) { c.Timeouts.TLSHandshake = -1 * time.Second }, true},
		{"negative response header timeout", func(c *Config) { c.Timeouts.ResponseHeader = -1 * time.Second }, true},
		{"negative idle conn timeout", func(c *Config) { c.Timeouts.IdleConn = -1 * time.Second }, true},
		{"negative max idle conns", func(c *Config) { c.Connection.MaxIdleConns = -1 }, true},
		{"negative max conns per host", func(c *Config) { c.Connection.MaxConnsPerHost = -1 }, true},
		{"negative max response body size", func(c *Config) { c.Security.MaxResponseBodySize = -1 }, true},
		{"negative retry delay", func(c *Config) { c.Retry.Delay = -1 * time.Second }, true},
		{"negative retry body size", func(c *Config) { c.Retry.MaxRetryBodySize = -1 }, true},
		{"invalid middleware headers", func(c *Config) { c.Defaults.Headers = map[string]string{"X-Bad": "value\r\nevil"} }, true},
		{"retry delay zero", func(c *Config) { c.Retry.Delay = 0 }, false},
		{"max retries at limit (10)", func(c *Config) { c.Retry.MaxRetries = 10 }, false},
		{"max retries over limit (11)", func(c *Config) { c.Retry.MaxRetries = 11 }, true},
		{"request timeout at limit (30m)", func(c *Config) { c.Timeouts.Request = 30 * time.Minute }, false},
		{"request timeout over limit (30m+1ms)", func(c *Config) { c.Timeouts.Request = 30*time.Minute + time.Millisecond }, true},
		{"backoff factor zero", func(c *Config) { c.Retry.BackoffFactor = 0 }, true},
		{"negative backoff factor", func(c *Config) { c.Retry.BackoffFactor = -1 }, true},
		{"max response body size zero", func(c *Config) { c.Security.MaxResponseBodySize = 0 }, false},
		{"backoff factor at minimum", func(c *Config) { c.Retry.BackoffFactor = 1.0 }, false},
		{"backoff factor at maximum", func(c *Config) { c.Retry.BackoffFactor = 10.0 }, false},
		{"backoff factor over maximum", func(c *Config) { c.Retry.BackoffFactor = 11.0 }, true},
		{"invalid proxy pool entry", func(c *Config) { c.Connection.ProxyPool = []string{"ftp://bad.example.com:8080"} }, true},
		{"negative proxy failure threshold", func(c *Config) { c.Connection.ProxyFailureThreshold = -1 }, true},
		{"negative proxy cooldown", func(c *Config) { c.Connection.ProxyCooldown = -1 * time.Second }, true},
		{"negative max routed clients", func(c *Config) { c.MaxRoutedClients = -1 }, true},
		{"invalid rotate status code low", func(c *Config) { c.Connection.ProxyRotateOnStatus = []int{99} }, true},
		{"invalid rotate status code high", func(c *Config) { c.Connection.ProxyRotateOnStatus = []int{600} }, true},
		{"valid proxy pool", func(c *Config) { c.Connection.ProxyPool = []string{"http://proxy:8080", "socks5://proxy2:1080"} }, false},
		{"valid rotate status code", func(c *Config) { c.Connection.ProxyRotateOnStatus = []int{403, 429} }, false},
		{"zero proxy failure threshold", func(c *Config) { c.Connection.ProxyFailureThreshold = 0 }, false},
		{"zero proxy cooldown", func(c *Config) { c.Connection.ProxyCooldown = 0 }, false},
		{"TLS min version below TLS 1.0", func(c *Config) { c.Security.MinTLSVersion = tls.VersionTLS10 - 1 }, true},
		{"TLS min version above TLS 1.3", func(c *Config) { c.Security.MinTLSVersion = tls.VersionTLS13 + 1 }, true},
		{"TLS max version above TLS 1.3", func(c *Config) { c.Security.MaxTLSVersion = 0xFFFF }, true},
		{"TLS min version zero (unset)", func(c *Config) { c.Security.MinTLSVersion = 0 }, false},
		{"valid TLS fingerprint chrome", func(c *Config) { c.Security.TLSFingerprint = "chrome" }, false},
		{"valid TLS fingerprint preset name", func(c *Config) { c.Security.TLSFingerprint = "chrome-windows" }, false},
		{"valid TLS fingerprint mobile variant", func(c *Config) { c.Security.TLSFingerprint = "chrome-ios" }, false},
		{"valid TLS fingerprint mixed case", func(c *Config) { c.Security.TLSFingerprint = "  FireFox " }, false},
		{"invalid TLS fingerprint", func(c *Config) { c.Security.TLSFingerprint = "opera" }, true},
		{"invalid TLS fingerprint safari (no profile)", func(c *Config) { c.Security.TLSFingerprint = "safari" }, true},
		{"invalid TLS fingerprint unknown version", func(c *Config) { c.Security.TLSFingerprint = "chrome-999" }, true},
		{"invalid TLS fingerprint stale version pin", func(c *Config) { c.Security.TLSFingerprint = "chrome-153" }, true},
		{"TLS fingerprint with custom TLSConfig rejected", func(c *Config) {
			c.Security.TLSFingerprint = "chrome"
			c.Security.TLSConfig = &tls.Config{}
		}, true},
		{"TLS fingerprint with certificate pinner accepted", func(c *Config) {
			c.Security.TLSFingerprint = "chrome"
			c.Security.CertificatePinner = pinner
		}, false},
		{"empty TLS fingerprint (disabled)", func(c *Config) { c.Security.TLSFingerprint = "" }, false},
		{"TLS min version TLS 1.0 rejected (below floor)", func(c *Config) { c.Security.MinTLSVersion = tls.VersionTLS10 }, true},
		{"TLS min version TLS 1.1 rejected (below floor)", func(c *Config) { c.Security.MinTLSVersion = tls.VersionTLS11 }, true},
		{"TLS versions valid explicit range", func(c *Config) {
			c.Security.MinTLSVersion = tls.VersionTLS12
			c.Security.MaxTLSVersion = tls.VersionTLS12
		}, false},
		{"valid redirect whitelist", func(c *Config) {
			c.Security.RedirectWhitelist = []string{"example.com", "*.trusted.org", "2001:db8::1", "münchen.de", "example.com."}
		}, false},
		{"redirect whitelist scheme spelling rejected", func(c *Config) {
			c.Security.RedirectWhitelist = []string{"https://example.com"}
		}, true},
		{"redirect whitelist port spelling rejected", func(c *Config) {
			c.Security.RedirectWhitelist = []string{"example.com:8443"}
		}, true},
		{"redirect whitelist path spelling rejected", func(c *Config) {
			c.Security.RedirectWhitelist = []string{"example.com/admin"}
		}, true},
		{"redirect whitelist backslash rejected", func(c *Config) {
			c.Security.RedirectWhitelist = []string{`example.com\admin`}
		}, true},
		{"redirect whitelist bracketed IPv6 rejected", func(c *Config) {
			c.Security.RedirectWhitelist = []string{"[2001:db8::1]"}
		}, true},
		{"redirect whitelist empty entry rejected", func(c *Config) {
			c.Security.RedirectWhitelist = []string{"  "}
		}, true},
		{"redirect whitelist embedded whitespace rejected", func(c *Config) {
			c.Security.RedirectWhitelist = []string{"example .com"}
		}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.name == "nil config" {
				if err := ValidateConfig(nil); err == nil {
					t.Error("expected error for nil config")
				}
				return
			}
			cfg := DefaultConfig()
			tt.mutate(&cfg)
			if err := ValidateConfig(&cfg); (err != nil) != tt.wantErr {
				t.Errorf("ValidateConfig() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// ----------------------------------------------------------------------------
// (*Config).Validate — method form of validation
// ----------------------------------------------------------------------------

// TestConfigValidate pins the method-vs-function equivalence: (*Config).Validate
// is a pure delegate of ValidateConfig, so the two must return identical errors
// for the same invalid config. (The nil-receiver and DefaultConfig-valid rows
// formerly here are covered by TestValidateConfig_AdditionalBoundaries/"nil
// config" and by every New(DefaultConfig()) construction respectively.)
func TestConfigValidate(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Timeouts.Request = -1 * time.Second
	methodErr := cfg.Validate()
	funcErr := ValidateConfig(&cfg)
	if methodErr == nil || funcErr == nil {
		t.Fatalf("expected errors, got Validate()=%v, ValidateConfig()=%v", methodErr, funcErr)
	}
	if methodErr.Error() != funcErr.Error() {
		t.Errorf("Validate() and ValidateConfig() disagree: %q vs %q", methodErr, funcErr)
	}
}

func TestIsTestEnvironment_BoundaryConditions(t *testing.T) {
	t.Parallel()

	// Exercise the pure detection logic directly. These tests MUST NOT mutate
	// os.Args / environment variables: they are process-global and other
	// parallel tests read them via New() -> isTestEnvironment(), so writing
	// them here would data-race under -race.
	cases := []struct {
		name       string
		executable string
		goTest     string
		gotest     string
		want       bool
	}{
		{name: "GO_TEST env var", executable: "/usr/bin/myapp", goTest: "1", gotest: "", want: true},
		{name: "GOTEST env var", executable: "/usr/bin/myapp", goTest: "", gotest: "1", want: true},
		{name: "non-test binary returns false", executable: "/usr/bin/myapp", goTest: "", gotest: "", want: false},
		{name: "test infix pattern", executable: "/tmp/my.test.custom", goTest: "", gotest: "", want: true},
		{name: "dot-test suffix", executable: "runner.test", goTest: "", gotest: "", want: true},
		{name: "dot-test-exe suffix", executable: "runner.test.exe", goTest: "", gotest: "", want: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isTestEnvironmentFrom(tc.executable, tc.goTest, tc.gotest); got != tc.want {
				t.Errorf("isTestEnvironmentFrom(%q, %q, %q) = %v, want %v",
					tc.executable, tc.goTest, tc.gotest, got, tc.want)
			}
		})
	}
}

func TestWarnTestingConfigInProduction(t *testing.T) {
	origArgs := os.Args[0]
	origGoTest := os.Getenv("GO_TEST")
	origGotest := os.Getenv("GOTEST")
	defer func() {
		os.Args[0] = origArgs
		_ = os.Setenv("GO_TEST", origGoTest)
		_ = os.Setenv("GOTEST", origGotest)
		// Restore warning state
		testingConfigWarnOnce = sync.Once{}
		insecureSkipVerifyWarnOnce = sync.Once{}
		securityWarnOutput = os.Stderr
	}()

	// Simulate non-test environment
	os.Args[0] = "/usr/bin/myapp"
	_ = os.Setenv("GO_TEST", "")
	_ = os.Setenv("GOTEST", "")

	// Reset once so the warning fires in this test
	testingConfigWarnOnce = sync.Once{}

	// Capture warning output via SetSecurityWarnOutput
	var buf bytes.Buffer
	SetSecurityWarnOutput(&buf)

	warnTestingConfigInProduction()

	output := buf.String()

	if !strings.Contains(output, "SECURITY WARNING") {
		t.Error("expected security warning in stderr")
	}
	if !strings.Contains(output, "TLS") {
		t.Error("expected TLS warning")
	}
	if !strings.Contains(output, "SSRF") {
		t.Error("expected SSRF warning")
	}
}

// TestValidateConfig_TLSEffectivePair pins the effective-pair check: a
// hand-built Config with only ONE TLS bound set passes the raw min/max
// comparison but can still yield an inverted pair once defaults are filled
// (0 → min TLS 1.2 / max TLS 1.3) — that must fail at construction, not at
// handshake time.
func TestValidateConfig_TLSEffectivePair(t *testing.T) {
	t.Run("max below defaulted min", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Security.MinTLSVersion = 0
		cfg.Security.MaxTLSVersion = tls.VersionTLS11
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "effective TLS 1.1") {
			t.Errorf("Validate = %v, want effective-pair error naming TLS 1.1", err)
		}
	})
	t.Run("min-only stays coherent (defaulted max is the ceiling)", func(t *testing.T) {
		// Only the max side can invert the pair: the defaulted max (1.3) is
		// the highest version constant, so any explicit min is ≤ it. Setting
		// min=1.3 alone yields the coherent (1.3, 1.3).
		cfg := DefaultConfig()
		cfg.Security.MinTLSVersion = tls.VersionTLS13
		cfg.Security.MaxTLSVersion = 0
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate = %v, want nil for min=TLS1.3 with defaulted max", err)
		}
	})
	t.Run("explicit valid pair still passes", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Security.MinTLSVersion = tls.VersionTLS12
		cfg.Security.MaxTLSVersion = tls.VersionTLS12
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate = %v, want nil for an explicit coherent pair", err)
		}
	})
}

// TestValidateConfig_SSRFResolveCache pins the opt-in cache knobs: ignored
// while disabled (zero values are the defaults), range-checked once enabled,
// and a fully defaulted enablement must construct a working client.
func TestValidateConfig_SSRFResolveCache(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr bool
	}{
		{"disabled with zero values", func(c *Config) {}, false},
		{"disabled ignores out-of-range ttl", func(c *Config) { c.Security.SSRFResolveCacheTTL = time.Hour }, false},
		{"enabled with defaults", func(c *Config) { c.Security.SSRFResolveCacheEnabled = true }, false},
		{"enabled ttl at lower bound", func(c *Config) {
			c.Security.SSRFResolveCacheEnabled = true
			c.Security.SSRFResolveCacheTTL = time.Second
		}, false},
		{"enabled ttl at upper bound", func(c *Config) {
			c.Security.SSRFResolveCacheEnabled = true
			c.Security.SSRFResolveCacheTTL = 10 * time.Minute
		}, false},
		{"enabled ttl below range", func(c *Config) {
			c.Security.SSRFResolveCacheEnabled = true
			c.Security.SSRFResolveCacheTTL = 500 * time.Millisecond
		}, true},
		{"enabled ttl above range", func(c *Config) {
			c.Security.SSRFResolveCacheEnabled = true
			c.Security.SSRFResolveCacheTTL = 11 * time.Minute
		}, true},
		{"enabled entries at lower bound", func(c *Config) { c.Security.SSRFResolveCacheEnabled = true; c.Security.SSRFResolveCacheMaxEntries = 1 }, false},
		{"enabled entries at upper bound", func(c *Config) {
			c.Security.SSRFResolveCacheEnabled = true
			c.Security.SSRFResolveCacheMaxEntries = 65536
		}, false},
		{"enabled entries negative", func(c *Config) { c.Security.SSRFResolveCacheEnabled = true; c.Security.SSRFResolveCacheMaxEntries = -5 }, true},
		{"enabled entries above range", func(c *Config) {
			c.Security.SSRFResolveCacheEnabled = true
			c.Security.SSRFResolveCacheMaxEntries = 65537
		}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tt.mutate(&cfg)
			err := cfg.Validate()
			if tt.wantErr && err == nil {
				t.Error("Validate = nil, want error")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("Validate = %v, want nil", err)
			}
		})
	}

	t.Run("enabled default constructs a client", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Security.SSRFResolveCacheEnabled = true
		cfg.Security.AllowPrivateIPs = true
		client, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })
	})
}

// ============================================================================
// CONFIG CONVERSION — convertToEngineConfig drift guard & derived defaults
// (from the former config_convert_test.go)
// ============================================================================

func TestCalculateMaxRetries(t *testing.T) {
	tests := []struct {
		name            string
		retryMaxRetries int
		proxyPool       []string
		rotateOnStatus  []int
		expectedRetries int
	}{
		{
			name:            "no proxy pool, no rotation",
			retryMaxRetries: 3,
			proxyPool:       nil,
			rotateOnStatus:  nil,
			expectedRetries: 3,
		},
		{
			name:            "proxy pool without rotation — no adjustment",
			retryMaxRetries: 2,
			proxyPool:       []string{"http://p1:8080", "http://p2:8080", "http://p3:8080"},
			rotateOnStatus:  nil,
			expectedRetries: 2,
		},
		{
			name:            "rotation with 2 proxies, MaxRetries=3 — no change needed",
			retryMaxRetries: 3,
			proxyPool:       []string{"http://p1:8080", "http://p2:8080"},
			rotateOnStatus:  []int{403},
			expectedRetries: 3, // 3 >= 2-1=1, no adjustment
		},
		{
			name:            "rotation with 5 proxies, MaxRetries=2 — raised to 4",
			retryMaxRetries: 2,
			proxyPool: []string{
				"http://p1:8080", "http://p2:8080", "http://p3:8080",
				"http://p4:8080", "http://p5:8080",
			},
			rotateOnStatus:  []int{403},
			expectedRetries: 4, // 5-1=4 > 2, raised
		},
		{
			name:            "rotation with 12 proxies — capped at maxRetryAttempts(10)",
			retryMaxRetries: 1,
			proxyPool: []string{
				"http://p1:8080", "http://p2:8080", "http://p3:8080",
				"http://p4:8080", "http://p5:8080", "http://p6:8080",
				"http://p7:8080", "http://p8:8080", "http://p9:8080",
				"http://p10:8080", "http://p11:8080", "http://p12:8080",
			},
			rotateOnStatus:  []int{403},
			expectedRetries: 10, // capped
		},
		{
			name:            "single proxy with rotation — no adjustment",
			retryMaxRetries: 3,
			proxyPool:       []string{"http://p1:8080"},
			rotateOnStatus:  []int{403},
			expectedRetries: 3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Retry.MaxRetries = tt.retryMaxRetries
			cfg.Retry.Delay = 50 * time.Millisecond
			cfg.Connection.ProxyPool = tt.proxyPool
			cfg.Connection.ProxyRotateOnStatus = tt.rotateOnStatus

			got := calculateMaxRetries(&cfg)
			if got != tt.expectedRetries {
				t.Errorf("calculateMaxRetries() = %d, want %d", got, tt.expectedRetries)
			}
		})
	}
}

// ============================================================================
// Boundary condition tests for config_convert helpers
// ============================================================================

func TestParseExemptCIDRs_TableDriven(t *testing.T) {
	tests := []struct {
		name    string
		cidrs   []string
		wantLen int
		wantErr bool
	}{
		{"nil slice", nil, 0, false},
		{"empty slice", []string{}, 0, false},
		{"valid CIDR", []string{"10.0.0.0/8"}, 1, false},
		{"multiple valid", []string{"10.0.0.0/8", "172.16.0.0/12"}, 2, false},
		{"invalid CIDR", []string{"not-a-cidr"}, 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Security.SSRFExemptCIDRs = tt.cidrs

			// ValidateConfig only checks CIDR format; parseSSRFExemptCIDRs
			// does the actual parsing and fills parsedCIDRs.
			err := ValidateConfig(&cfg)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateConfig with CIDRs %v error = %v, wantErr %v", tt.cidrs, err, tt.wantErr)
				return
			}
			if tt.wantErr {
				return
			}

			err = cfg.parseSSRFExemptCIDRs()
			if err != nil {
				t.Errorf("parseSSRFExemptCIDRs unexpected error: %v", err)
				return
			}
			if len(cfg.parsedCIDRs) != tt.wantLen {
				t.Errorf("parsedCIDRs for %v returned %d nets, want %d", tt.cidrs, len(cfg.parsedCIDRs), tt.wantLen)
			}
		})
	}
}

func TestCalculateIdleConnsPerHost_TableDriven(t *testing.T) {
	tests := []struct {
		name            string
		maxConnsPerHost int
		want            int
	}{
		{"unlimited uses cap", 0, 10},
		{"very small capped to max", 1, 1},
		{"small rounds to min", 3, 2},
		{"medium value halved", 8, 4},
		{"large capped", 30, 10},
		{"exact min", 4, 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := calculateIdleConnsPerHost(tt.maxConnsPerHost)
			if got != tt.want {
				t.Errorf("calculateIdleConnsPerHost(%d) = %d, want %d", tt.maxConnsPerHost, got, tt.want)
			}
		})
	}
}

func TestCalculateMaxRetryDelay_TableDriven(t *testing.T) {
	tests := []struct {
		name          string
		maxRetryDelay time.Duration
		wantMin       time.Duration
		wantMax       time.Duration
	}{
		{"default when not set", 0, 30 * time.Second, 30 * time.Second},
		{"user override", 60 * time.Second, 60 * time.Second, 60 * time.Second},
		{"short override", 5 * time.Second, 5 * time.Second, 5 * time.Second},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &Config{Retry: RetryConfig{}}
			cfg.Retry.MaxRetryDelay = tt.maxRetryDelay
			got := calculateMaxRetryDelay(cfg)
			if got < tt.wantMin || got > tt.wantMax {
				t.Errorf("calculateMaxRetryDelay() = %v, want between %v and %v", got, tt.wantMin, tt.wantMax)
			}
		})
	}
}

// TestConvertToEngineConfig_NilConfig was removed: despite its name it never
// passed nil, and its three hollow assertions are the first three lines of
// TestConvertToEngineConfig_DerivedDefaults below.

// driftTestRetryPolicy is a no-op RetryPolicy used only to assert that
// RetryConfig.CustomPolicy propagates through convertToEngineConfig.
type driftTestRetryPolicy struct{}

func (driftTestRetryPolicy) ShouldRetry(types.ResponseReader, error, int) bool { return false }
func (driftTestRetryPolicy) GetDelay(int) time.Duration                        { return 0 }
func (driftTestRetryPolicy) MaxRetries() int                                   { return 9 }

// TestConvertToEngineConfig_PropagatesAllFields is the configuration drift guard.
//
// It sets every public Config field that maps into engine.Config to a distinctive
// sentinel value and asserts the value arrives unchanged. A silently un-mapped
// field is exactly the failure this test exists to catch.
//
// WHEN YOU ADD A NEW PUBLIC Config FIELD THAT MUST REACH THE ENGINE: add an
// assertion here. New fields silently missing from convertToEngineConfig are
// the top configuration risk this suite guards against.
//
// The engine now embeds a connection.Config, so transport/proxy/TLS fields are
// asserted on engCfg.Connection.<Field> (mapped by buildConnectionSubConfig);
// engine-only fields stay on engCfg.<Field>. Derived fields (with no 1:1 source
// field) are asserted against their documented derivation rule:
//   - KeepAlive: hard-coded defaultKeepAlive (30s) — no public knob
//   - MaxIdleConnsPerHost: derived from MaxConnsPerHost via calculateIdleConnsPerHost
//   - MinTLSVersion/MaxTLSVersion: defaulted to TLS 1.2/1.3 when zero
//   - MaxRetryDelay: defaulted to 30s when zero
//   - CookieJar: created when EnableCookies is true
//   - ExemptNets: parsed from SSRFExemptCIDRs via parseSSRFExemptCIDRs
//   - RedirectWhitelist: built from Security.RedirectWhitelist when non-empty
func TestConvertToEngineConfig_PropagatesAllFields(t *testing.T) {
	cfg := DefaultConfig()

	// --- Distinctive sentinel values (chosen to differ from DefaultConfig) ---
	cfg.Timeouts.Request = 111 * time.Second
	cfg.Timeouts.Dial = 112 * time.Second
	cfg.Timeouts.TLSHandshake = 113 * time.Second
	cfg.Timeouts.ResponseHeader = 114 * time.Second
	cfg.Timeouts.IdleConn = 115 * time.Second

	cfg.Connection.MaxIdleConns = 31
	cfg.Connection.MaxConnsPerHost = 21
	cfg.Connection.MaxResponseHeaderBytes = 2222
	cfg.Connection.ProxyURL = "http://sentinel-proxy:8080"
	cfg.Connection.EnableSystemProxy = true
	cfg.Connection.EnableHTTP2 = false
	cfg.Connection.EnableCookies = true
	cfg.Connection.EnableDoH = true
	cfg.Connection.DoHCacheTTL = 77 * time.Second

	sentinelTLS := &tls.Config{MinVersion: tls.VersionTLS13}
	cfg.Security.TLSConfig = sentinelTLS
	cfg.Security.MinTLSVersion = tls.VersionTLS12
	cfg.Security.MaxTLSVersion = tls.VersionTLS13
	cfg.Security.InsecureSkipVerify = true
	cfg.Security.MaxResponseBodySize = 9991
	cfg.Security.MaxRequestBodySize = 9992
	cfg.Security.MaxDecompressedBodySize = 9993
	cfg.Security.ValidateURL = false
	cfg.Security.ValidateHeaders = false
	cfg.Security.AllowPrivateIPs = true
	cfg.Security.StrictContentLength = false
	pinner, err := NewSPKIHashPinner(testSPKIHash)
	if err != nil {
		t.Fatalf("NewSPKIHashPinner: %v", err)
	}
	cfg.Security.CertificatePinner = pinner
	cfg.Security.SSRFExemptCIDRs = []string{"10.0.0.0/8"}
	cfg.Security.RedirectWhitelist = []string{"sentinel.example.com"}

	cfg.Retry.MaxRetries = 7
	cfg.Retry.Delay = 9 * time.Second
	cfg.Retry.MaxRetryDelay = 13 * time.Second
	cfg.Retry.BackoffFactor = 3.5
	cfg.Retry.EnableJitter = false
	cfg.Retry.CustomPolicy = driftTestRetryPolicy{}

	cfg.Defaults.UserAgent = "sentinel-ua/9.9"
	cfg.Defaults.Headers = map[string]string{"X-Sentinel": "v1", "X-Other": "v2"}
	cfg.Security.FollowRedirects = false
	cfg.Security.MaxRedirects = 4

	// SSRFExemptCIDRs must be parsed into parsedCIDRs before conversion.
	if err := cfg.parseSSRFExemptCIDRs(); err != nil {
		t.Fatalf("parseSSRFExemptCIDRs: %v", err)
	}

	engCfg, err := convertToEngineConfig(&cfg)
	if err != nil {
		t.Fatalf("convertToEngineConfig error: %v", err)
	}

	// --- Direct 1:1 mappings (the drift guard proper) ---
	assertions := []struct {
		name string
		got  any
		want any
	}{
		{"Timeouts.Request -> Timeout", engCfg.Timeout, cfg.Timeouts.Request},
		{"Timeouts.Dial -> Connection.DialTimeout", engCfg.Connection.DialTimeout, cfg.Timeouts.Dial},
		{"Timeouts.TLSHandshake -> Connection.TLSHandshakeTimeout", engCfg.Connection.TLSHandshakeTimeout, cfg.Timeouts.TLSHandshake},
		{"Timeouts.ResponseHeader -> Connection.ResponseHeaderTimeout", engCfg.Connection.ResponseHeaderTimeout, cfg.Timeouts.ResponseHeader},
		{"Timeouts.IdleConn -> Connection.IdleConnTimeout", engCfg.Connection.IdleConnTimeout, cfg.Timeouts.IdleConn},

		{"Connection.MaxIdleConns", engCfg.Connection.MaxIdleConns, cfg.Connection.MaxIdleConns},
		{"Connection.MaxConnsPerHost", engCfg.Connection.MaxConnsPerHost, cfg.Connection.MaxConnsPerHost},
		{"Connection.MaxResponseHeaderBytes", engCfg.Connection.MaxResponseHeaderBytes, cfg.Connection.MaxResponseHeaderBytes},
		{"Connection.ProxyURL", engCfg.Connection.ProxyURL, cfg.Connection.ProxyURL},
		{"Connection.EnableSystemProxy", engCfg.Connection.EnableSystemProxy, cfg.Connection.EnableSystemProxy},
		{"Connection.EnableHTTP2", engCfg.Connection.EnableHTTP2, cfg.Connection.EnableHTTP2},
		{"Connection.EnableCookies", engCfg.EnableCookies, cfg.Connection.EnableCookies},
		{"Connection.EnableDoH", engCfg.Connection.EnableDoH, cfg.Connection.EnableDoH},
		{"Connection.DoHCacheTTL", engCfg.Connection.DoHCacheTTL, cfg.Connection.DoHCacheTTL},

		{"Security.InsecureSkipVerify", engCfg.Connection.InsecureSkipVerify, cfg.Security.InsecureSkipVerify},
		{"Security.MaxResponseBodySize", engCfg.MaxResponseBodySize, cfg.Security.MaxResponseBodySize},
		{"Security.MaxRequestBodySize", engCfg.MaxRequestBodySize, cfg.Security.MaxRequestBodySize},
		{"Security.MaxDecompressedBodySize", engCfg.MaxDecompressedBodySize, cfg.Security.MaxDecompressedBodySize},
		{"Security.ValidateURL", engCfg.ValidateURL, cfg.Security.ValidateURL},
		{"Security.ValidateHeaders", engCfg.ValidateHeaders, cfg.Security.ValidateHeaders},
		{"Security.AllowPrivateIPs", engCfg.Connection.AllowPrivateIPs, cfg.Security.AllowPrivateIPs},
		{"Security.StrictContentLength", engCfg.StrictContentLength, cfg.Security.StrictContentLength},
		{"Security.MinTLSVersion (explicit)", engCfg.Connection.MinTLSVersion, cfg.Security.MinTLSVersion},
		{"Security.MaxTLSVersion (explicit)", engCfg.Connection.MaxTLSVersion, cfg.Security.MaxTLSVersion},

		{"Retry.MaxRetries", engCfg.MaxRetries, cfg.Retry.MaxRetries},
		{"Retry.Delay -> RetryDelay", engCfg.RetryDelay, cfg.Retry.Delay},
		{"Retry.MaxRetryDelay (explicit)", engCfg.MaxRetryDelay, cfg.Retry.MaxRetryDelay},
		{"Retry.BackoffFactor", engCfg.BackoffFactor, cfg.Retry.BackoffFactor},
		{"Retry.EnableJitter -> Jitter", engCfg.Jitter, cfg.Retry.EnableJitter},

		{"Middleware.UserAgent", engCfg.UserAgent, cfg.Defaults.UserAgent},
		{"Security.FollowRedirects", engCfg.FollowRedirects, cfg.Security.FollowRedirects},
		{"Security.MaxRedirects", engCfg.MaxRedirects, cfg.Security.MaxRedirects},
	}
	for _, a := range assertions {
		if a.got != a.want {
			t.Errorf("%s: got %v, want %v", a.name, a.got, a.want)
		}
	}

	// --- Pointer / interface / map identity (not comparable via the table above) ---
	if engCfg.Connection.TLSConfig != sentinelTLS {
		t.Errorf("TLSConfig pointer not propagated: got %p, want %p", engCfg.Connection.TLSConfig, sentinelTLS)
	}
	if engCfg.CertificatePinner != pinner {
		t.Error("CertificatePinner not propagated (interface identity mismatch)")
	}
	if engCfg.CustomRetryPolicy != cfg.Retry.CustomPolicy {
		t.Error("CustomRetryPolicy not propagated (interface identity mismatch)")
	}
	if len(engCfg.Headers) != 2 || engCfg.Headers["X-Sentinel"] != "v1" {
		t.Errorf("Middleware.Headers not propagated: got %v", engCfg.Headers)
	}

	// --- Derived fields (documented derivation rules) ---
	if engCfg.Connection.KeepAlive != 30*time.Second {
		t.Errorf("KeepAlive (hard-coded default): got %v, want 30s", engCfg.Connection.KeepAlive)
	}
	if wantIdle := calculateIdleConnsPerHost(cfg.Connection.MaxConnsPerHost); engCfg.Connection.MaxIdleConnsPerHost != wantIdle {
		t.Errorf("MaxIdleConnsPerHost: got %d, want %d (derived from MaxConnsPerHost=%d)",
			engCfg.Connection.MaxIdleConnsPerHost, wantIdle, cfg.Connection.MaxConnsPerHost)
	}
	if engCfg.Connection.CookieJar == nil {
		t.Error("CookieJar should be non-nil when EnableCookies=true")
	}
	if len(engCfg.Connection.ExemptNets) != 1 || engCfg.Connection.ExemptNets[0].String() != "10.0.0.0/8" {
		t.Errorf("ExemptNets not parsed from SSRFExemptCIDRs: got %+v", engCfg.Connection.ExemptNets)
	}
	if engCfg.RedirectWhitelist == nil {
		t.Error("RedirectWhitelist should be built when Security.RedirectWhitelist is non-empty")
	}
}

// TestConvertToEngineConfig_DerivedDefaults covers the zero-value defaulting
// paths for TLS version, retry delay, and cookie jar.
func TestConvertToEngineConfig_DerivedDefaults(t *testing.T) {
	t.Run("TLS versions default to 1.2/1.3", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Security.MinTLSVersion = 0
		cfg.Security.MaxTLSVersion = 0
		engCfg, err := convertToEngineConfig(&cfg)
		if err != nil {
			t.Fatalf("convertToEngineConfig: %v", err)
		}
		if engCfg.Connection.MinTLSVersion != tls.VersionTLS12 || engCfg.Connection.MaxTLSVersion != tls.VersionTLS13 {
			t.Errorf("TLS defaults: got min=%d max=%d, want TLS1.2/TLS1.3", engCfg.Connection.MinTLSVersion, engCfg.Connection.MaxTLSVersion)
		}
	})

	t.Run("MaxRetryDelay defaults to 30s", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Retry.MaxRetryDelay = 0
		engCfg, err := convertToEngineConfig(&cfg)
		if err != nil {
			t.Fatalf("convertToEngineConfig: %v", err)
		}
		if engCfg.MaxRetryDelay != 30*time.Second {
			t.Errorf("MaxRetryDelay default: got %v, want 30s", engCfg.MaxRetryDelay)
		}
	})

	t.Run("CookieJar nil when cookies disabled", func(t *testing.T) {
		cfg := DefaultConfig()
		engCfg, err := convertToEngineConfig(&cfg)
		if err != nil {
			t.Fatalf("convertToEngineConfig: %v", err)
		}
		if engCfg.Connection.CookieJar != nil {
			t.Error("CookieJar should be nil when EnableCookies=false")
		}
	})
}

// ============================================================================
// CONFIG VALIDATION BOUNDARIES — connection/proxy ladder, CIDR cache, and
// String() rendering edges
// ============================================================================

// TestValidateConfig_ConnectionProxyBoundaries table-drives the
// connection/proxy error ladder of ValidateConfig that no other test reaches:
// an invalid static proxy URL, an invalid pool entry (echoed sanitized, since
// the entry may carry userinfo), and the negative/out-of-range proxy knobs.
func TestValidateConfig_ConnectionProxyBoundaries(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(cfg *Config)
		wantErr string // substring of the expected error
	}{
		{
			name:    "invalid static proxy URL",
			mutate:  func(cfg *Config) { cfg.Connection.ProxyURL = "://not-a-proxy" },
			wantErr: "Connection.ProxyURL",
		},
		{
			name:    "invalid pool entry echoed sanitized",
			mutate:  func(cfg *Config) { cfg.Connection.ProxyPool = []string{"http://user:pw@%zz[invalid:8080"} },
			wantErr: "Connection.ProxyPool entry",
		},
		{
			name:    "pool entry with credentials must not leak them",
			mutate:  func(cfg *Config) { cfg.Connection.ProxyPool = []string{"http://user:superscretecret@bad host:8080"} },
			wantErr: "Connection.ProxyPool entry",
		},
		{
			name:    "negative failure threshold",
			mutate:  func(cfg *Config) { cfg.Connection.ProxyFailureThreshold = -1 },
			wantErr: "ProxyFailureThreshold",
		},
		{
			name:    "cooldown above maximum",
			mutate:  func(cfg *Config) { cfg.Connection.ProxyCooldown = maxTimeout + time.Second },
			wantErr: "ProxyCooldown",
		},
		{
			name:    "rotate status below 100",
			mutate:  func(cfg *Config) { cfg.Connection.ProxyRotateOnStatus = []int{99} },
			wantErr: "ProxyRotateOnStatus",
		},
		{
			name:    "rotate status above 599",
			mutate:  func(cfg *Config) { cfg.Connection.ProxyRotateOnStatus = []int{600} },
			wantErr: "ProxyRotateOnStatus",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tt.mutate(&cfg)
			err := ValidateConfig(&cfg)
			if err == nil {
				t.Fatal("expected a validation error, got nil")
			}
			if strings.Contains(err.Error(), "superscretecret") {
				t.Fatalf("error echoes proxy credentials: %v", err)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want it to mention %q", err, tt.wantErr)
			}
			if !errors.Is(err, ErrInvalidConnection) {
				t.Errorf("error = %v, want it to wrap ErrInvalidConnection", err)
			}
		})
	}
}

// TestParseSSRFExemptCIDRs_DirectError pins the unexported parser's own error
// return (ValidateConfig reports invalid CIDRs first, so the parser's branch
// is otherwise unreachable through the public surface).
func TestParseSSRFExemptCIDRs_DirectError(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Security.SSRFExemptCIDRs = []string{"10.0.0.0/8", "not-a-cidr"}
	err := cfg.parseSSRFExemptCIDRs()
	if err == nil {
		t.Fatal("expected an error for the invalid CIDR")
	}
	if !strings.Contains(err.Error(), "invalid CIDR") {
		t.Errorf("error = %v, want an invalid-CIDR message", err)
	}
	if !errors.Is(err, ErrInvalidSecurity) {
		t.Errorf("error = %v, want it to wrap ErrInvalidSecurity", err)
	}
}

// TestNew_WithSSRFExemptCIDRs pins the end-to-end wiring the direct parser
// test cannot see: valid exempt CIDRs survive validatedCopy's copyConfig and
// the client constructs (the copy arm is dead if this starts failing — the
// engine would silently lose the exemptions).
func TestNew_WithSSRFExemptCIDRs(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Security.SSRFExemptCIDRs = []string{"10.0.0.0/8", "192.168.0.0/16"}
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New with valid SSRFExemptCIDRs: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// TestConfig_String_EdgeRendering pins the String() edges: a nil receiver
// renders as a placeholder instead of panicking, and TLSFingerprint renders
// as <disabled> when unset and verbatim when configured.
func TestConfig_String_EdgeRendering(t *testing.T) {
	var nilCfg *Config
	if got := nilCfg.String(); got != "Config{<nil>}" {
		t.Errorf("nil Config.String() = %q, want the nil placeholder", got)
	}

	cfg := DefaultConfig()
	if s := cfg.String(); !strings.Contains(s, "TLSFingerprint: <disabled>") {
		t.Errorf("unset TLSFingerprint rendering: %q", s)
	}
	cfg.Security.TLSFingerprint = "chrome"
	if s := cfg.String(); !strings.Contains(s, "TLSFingerprint: chrome") {
		t.Errorf("configured TLSFingerprint rendering: %q", s)
	}
}

// TestConvertToEngineConfig_DoHFailClosed pins the three-layer plumbing of
// ConnectionConfig.DoHFailClosed: public config → engine config → the
// connection pool arms the resolver's fail-closed flag.
func TestConvertToEngineConfig_DoHFailClosed(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Connection.EnableDoH = true
	cfg.Connection.DoHFailClosed = true

	engineConfig, err := convertToEngineConfig(&cfg)
	if err != nil {
		t.Fatalf("convertToEngineConfig: %v", err)
	}
	if !engineConfig.Connection.EnableDoH || !engineConfig.Connection.DoHFailClosed {
		t.Errorf("engine connection EnableDoH/DoHFailClosed = %v/%v, want true/true",
			engineConfig.Connection.EnableDoH, engineConfig.Connection.DoHFailClosed)
	}

	pm, err := connection.NewPoolManager(&engineConfig.Connection)
	if err != nil {
		t.Fatalf("NewPoolManager: %v", err)
	}
	defer func() { _ = pm.Close() }()
	if pm.DOHResolver() == nil || !pm.DOHResolver().FailClosed() {
		t.Error("converted connection config must arm the resolver's fail-closed flag")
	}
}

// TestValidate_DoHFailClosed pins that the boolean takes both positions
// through validation and defaults to false in DefaultConfig.
func TestValidate_DoHFailClosed(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Connection.DoHFailClosed {
		t.Error("DefaultConfig().Connection.DoHFailClosed = true, want false")
	}
	cfg.Connection.DoHFailClosed = true
	if err := ValidateConfig(&cfg); err != nil {
		t.Errorf("ValidateConfig with DoHFailClosed=true = %v, want nil", err)
	}
}

// TestSSRFResolveCacheProxyWarning pins the cache+proxy stacking warning:
// it fires exactly once when the verdict cache is enabled while a proxy is
// configured (explicit URL or system detection), and never fires without
// the proxy or without the cache.
func TestSSRFResolveCacheProxyWarning(t *testing.T) {
	// Non-test posture is irrelevant here: the warning has no test gate.
	_ = os.Setenv("GO_TEST", "")
	_ = os.Setenv("GOTEST", "")

	var buf bytes.Buffer
	SetSecurityWarnOutput(&buf)
	t.Cleanup(func() { SetSecurityWarnOutput(nil) })

	// Cache + explicit proxy: fires once.
	ssrfResolveCacheProxyWarnOnce = sync.Once{}
	cfg := DefaultConfig()
	cfg.Security.SSRFResolveCacheEnabled = true
	cfg.Connection.ProxyURL = "http://127.0.0.1:8080"
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_ = client.Close()
	if out := buf.String(); !strings.Contains(out, "SSRFResolveCacheEnabled is set while a proxy is configured") {
		t.Errorf("cache+proxy warning missing, got: %q", out)
	}

	// Second construction: once-per-process, no repeat.
	buf.Reset()
	cfg2 := DefaultConfig()
	cfg2.Security.SSRFResolveCacheEnabled = true
	cfg2.Connection.ProxyURL = "http://127.0.0.1:8080"
	client2, err := New(cfg2)
	if err != nil {
		t.Fatalf("New(2): %v", err)
	}
	_ = client2.Close()
	if out := buf.String(); out != "" {
		t.Errorf("warning must fire once per process, got repeat: %q", out)
	}

	// Cache without a proxy: no warning.
	buf.Reset()
	ssrfResolveCacheProxyWarnOnce = sync.Once{}
	if ssrfCacheProxyStacked(&Config{Security: SecurityConfig{SSRFResolveCacheEnabled: true}}) {
		t.Error("cache alone must not stack the residual")
	}
	// Proxy without the cache: no warning either.
	if ssrfCacheProxyStacked(&Config{Connection: ConnectionConfig{ProxyURL: "http://127.0.0.1:8080"}}) {
		t.Error("proxy alone must not stack the residual")
	}
	// System proxy counts.
	if !ssrfCacheProxyStacked(&Config{Security: SecurityConfig{SSRFResolveCacheEnabled: true}, Connection: ConnectionConfig{EnableSystemProxy: true}}) {
		t.Error("system proxy must stack the residual")
	}
	if out := buf.String(); out != "" {
		t.Errorf("pure predicate checks must not warn, got: %q", out)
	}
}
