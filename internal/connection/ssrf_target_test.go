package connection

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/validation"
)

// TestValidateProxiedTarget is the table-driven branch matrix for the
// proxied-target SSRF guard (ssrfGuardProxyFunc's enforcement core): IP
// literals validate without DNS, exemptions override blocked literals,
// hostnames that resolve only to blocked addresses are rejected, and
// unresolvable hostnames fail closed. All cases are offline-safe — no case
// needs a resolvable public name (that branch requires real DNS and is
// exercised by the e2e suite).
func TestValidateProxiedTarget(t *testing.T) {
	loopbackExempt := []*net.IPNet{mustParseCIDR(t, "127.0.0.0/8")}

	tests := []struct {
		name       string
		host       string
		exemptNets []*net.IPNet
		lookup     func(context.Context, string) ([]net.IPAddr, error) // nil = system resolver
		wantErr    bool
		wantSubstr string // empty: assert no error
	}{
		{
			name:    "empty host fails",
			host:    "",
			wantErr: true,
		},
		{
			name:    "private IP literal blocked",
			host:    "127.0.0.1",
			wantErr: true,
		},
		{
			name:    "link-local IP literal blocked",
			host:    "169.254.169.254",
			wantErr: true,
		},
		{
			name:       "private IPv6 literal blocked",
			host:       "[::1]",
			wantErr:    true,
			wantSubstr: "",
		},
		{
			name:       "public IP literal allowed",
			host:       "8.8.8.8",
			wantErr:    false,
			wantSubstr: "",
		},
		{
			name:       "private IP literal allowed by exemption",
			host:       "127.0.0.1",
			exemptNets: loopbackExempt,
			wantErr:    false,
		},
		{
			name:       "hostname resolving only to blocked addresses rejected",
			host:       "localhost",
			wantErr:    true,
			wantSubstr: "resolves only to blocked addresses",
		},
		{
			// The failing lookup is injected: a fake-ip DNS (VPN/TUN stacks
			// resolve reserved names to synthetic IPs) would otherwise make
			// the reserved .invalid name "resolvable" and flip the case.
			name:       "unresolvable hostname fails closed",
			host:       "nonexistent-7f3a-fix001.invalid",
			lookup:     func(context.Context, string) ([]net.IPAddr, error) { return nil, fmt.Errorf("no such host") },
			wantErr:    true,
			wantSubstr: "DNS resolution failed",
		},
		{
			// IDN labels are punycode-converted before resolving, matching
			// net/http's dial-time conversion — resolvers reject the raw
			// Unicode label outright.
			name: "IDN hostname resolved via punycode form",
			host: "münchen.example",
			lookup: func(_ context.Context, host string) ([]net.IPAddr, error) {
				if host != "xn--mnchen-3ya.example" {
					return nil, fmt.Errorf("unexpected lookup host %q", host)
				}
				return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := &url.URL{Scheme: "http", Host: tt.host, Path: "/"}
			err := validateProxiedTarget(context.Background(), target, tt.exemptNets, time.Second, tt.lookup, nil)

			if tt.wantErr {
				if err == nil {
					t.Fatalf("validateProxiedTarget(%q) = nil error, want failure", tt.host)
				}
				if tt.wantSubstr != "" && !strings.Contains(err.Error(), tt.wantSubstr) {
					t.Errorf("error %q does not contain %q", err, tt.wantSubstr)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateProxiedTarget(%q) = %v, want nil", tt.host, err)
			}
		})
	}
}

// mustParseCIDR parses a CIDR or fails the test — local helper for exemption
// fixtures (the package's other tests inline this via net.ParseCIDR + checks).
func mustParseCIDR(t *testing.T, cidr string) *net.IPNet {
	t.Helper()
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("test setup: parse CIDR %q: %v", cidr, err)
	}
	return network
}

// TestSSRFGuardProxyFunc pinches the wrapper itself: when the wrapped selector
// returns no proxy (direct connection) or errors, the guard passes the result
// through untouched — the DNS work must only happen when a proxy will actually
// carry the request.
func TestSSRFGuardProxyFunc(t *testing.T) {
	called := 0
	selector := func(req *http.Request) (*url.URL, error) {
		called++
		if called == 2 {
			return nil, fmt.Errorf("selector boom")
		}
		return nil, nil
	}
	guard := (&PoolManager{}).ssrfGuardProxyFunc(selector)

	req, _ := http.NewRequest(http.MethodGet, "http://nonexistent-fix001.invalid/", nil)

	if u, err := guard(req); u != nil || err != nil {
		t.Errorf("direct-connection passthrough = (%v, %v), want (nil, nil)", u, err)
	}
	if u, err := guard(req); u != nil || err == nil {
		t.Errorf("selector error passthrough = (%v, %v), want (nil, error)", u, err)
	}

	// nil selector wraps to nil — no guard to install.
	if (&PoolManager{}).ssrfGuardProxyFunc(nil) != nil {
		t.Error("ssrfGuardProxyFunc(nil) should return nil")
	}
}

// TestValidateProxiedTarget_UsesProvidedResolver pins the resolver-consistency
// fix: the guard must run on the SAME resolver the dial path uses. With DoH
// enabled, the dial path resolves through DoH while the guard previously
// always used the system resolver — the two could disagree on what a host
// resolves to. A stub lookup standing in for the DoH resolver now governs
// the verdict (an .invalid host is unresolvable by the system resolver and
// must fail closed without the stub).
func TestValidateProxiedTarget_UsesProvidedResolver(t *testing.T) {
	ctx := context.Background()
	target := &url.URL{Scheme: "https", Host: "unresolvable.invalid", Path: "/x"}

	// The failure leg injects its lookup: a fake-ip DNS would otherwise
	// "resolve" the reserved name and mask the fail-closed branch.
	failing := func(context.Context, string) ([]net.IPAddr, error) {
		return nil, fmt.Errorf("no such host")
	}
	if err := validateProxiedTarget(ctx, target, nil, 500*time.Millisecond, failing, nil); err == nil {
		t.Fatal("unresolvable host must fail closed")
	}
	stub := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	if err := validateProxiedTarget(ctx, target, nil, 500*time.Millisecond, stub, nil); err != nil {
		t.Fatalf("provided (DoH-shaped) lookup should govern the verdict: %v", err)
	}
}

// TestValidateProxiedTarget_ResolveCache pins the opt-in cache wiring: with a
// cache attached, repeated checks for the same host hit the cache (one
// lookup), errors stay uncached (retry resolves again), and a nil cache keeps
// the resolve-per-check behavior.
func TestValidateProxiedTarget_ResolveCache(t *testing.T) {
	ctx := context.Background()
	target := &url.URL{Scheme: "https", Host: "cache-probe.example.com", Path: "/x"}

	calls := 0
	lookup := func(context.Context, string) ([]net.IPAddr, error) {
		calls++
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	cache := validation.NewResolveCache(time.Minute, 16)

	for range 3 {
		if err := validateProxiedTarget(ctx, target, nil, time.Second, lookup, cache); err != nil {
			t.Fatalf("cached check failed: %v", err)
		}
	}
	if calls != 1 {
		t.Errorf("lookups = %d, want 1 (hits must be cached)", calls)
	}

	// DNS errors are not cached: a fresh host that fails must not poison the
	// cache — the next check for it resolves again.
	errTarget := &url.URL{Scheme: "https", Host: "flaky-cache-probe.example.com", Path: "/x"}
	errLookup := func(context.Context, string) ([]net.IPAddr, error) {
		return nil, fmt.Errorf("resolver down")
	}
	if err := validateProxiedTarget(ctx, errTarget, nil, time.Second, errLookup, cache); err == nil {
		t.Fatal("DNS failure must surface")
	}
	calls = 0
	if err := validateProxiedTarget(ctx, errTarget, nil, time.Second, lookup, cache); err != nil {
		t.Fatalf("post-error check failed: %v", err)
	}
	if calls != 1 {
		t.Errorf("lookups after error = %d, want 1 (errors must not be cached)", calls)
	}

	// Nil cache: every check resolves (the default, uncached behavior).
	calls = 0
	for range 2 {
		if err := validateProxiedTarget(ctx, target, nil, time.Second, lookup, nil); err != nil {
			t.Fatalf("uncached check failed: %v", err)
		}
	}
	if calls != 2 {
		t.Errorf("lookups without cache = %d, want 2", calls)
	}
}

// TestPoolManager_SSRFResolveCacheAccessor pins the opt-in wiring: the cache
// is constructed only when SSRFResolveCacheEnabled is set, and the nil
// receiver is safe (the fingerprint adapter probes it at construction).
func TestPoolManager_SSRFResolveCacheAccessor(t *testing.T) {
	var nilPM *PoolManager
	if nilPM.SSRFResolveCache() != nil {
		t.Error("nil receiver must return nil cache")
	}

	pm, err := NewPoolManager(&Config{SSRFResolveCacheEnabled: true})
	if err != nil {
		t.Fatalf("NewPoolManager: %v", err)
	}
	defer func() { _ = pm.Close() }()
	if pm.SSRFResolveCache() == nil {
		t.Error("enabled config must construct the cache")
	}

	pm2, err := NewPoolManager(&Config{})
	if err != nil {
		t.Fatalf("NewPoolManager: %v", err)
	}
	defer func() { _ = pm2.Close() }()
	if pm2.SSRFResolveCache() != nil {
		t.Error("disabled config must leave the cache nil")
	}
}
