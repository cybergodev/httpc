// ============================================================================
// PROXY POOL TESTS — end-to-end rotation, meta attribution, CONNECT tunnels,
// SOCKS5 entries, strategy selection, HTTP/2 modes, and benchmarks.
//
// Consolidates the former proxy_pool_integration_test.go,
// proxy_pool_http2_test.go, proxy_pool_h2_rotation_test.go, and
// proxy_pool_http2_bench_test.go (one CONNECT-proxy scaffold family).
// ============================================================================

package httpc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// forwardProxy creates an HTTP forward proxy that forwards requests to their
// target and tags each with an identifying header so tests can detect which
// proxy was actually used.
func forwardProxy(id string) *httptest.Server {
	// Dedicated transport for forwarding — no proxy, no compression surprises.
	fwd := &http.Transport{}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// For HTTP proxy requests, r.URL is the full target URL.
		outReq := &http.Request{
			Method: r.Method,
			URL:    r.URL,
			Header: r.Header.Clone(),
		}
		outReq.Header.Set("X-Proxy-ID", id)

		resp, err := fwd.RoundTrip(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()

		for k, vs := range resp.Header {
			w.Header()[k] = vs
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body) // best-effort test proxying
	}))
}

// TestProxyPool_EndToEndRotation verifies that round-robin actually routes
// sequential requests through different proxies — proving the full pipeline
// (httpc engine → transport.Proxy → pool.Select → proxy dial) rotates IPs.
// TestProxyPool_Rotation consolidates the former EndToEndRotation and
// RotatePerRequest_NoRetries tests (identical echo-target + 3-forwardProxy
// scaffold; only the ProxyRotatePerRequest flag and request count varied).
func TestProxyPool_Rotation(t *testing.T) {
	tests := []struct {
		name             string
		rotatePerRequest bool
		maxRetries       int
		requests         int
	}{
		// Round-robin spreads sequential requests across the pool.
		{"round robin across sequential requests", false, 1, 6},
		// ProxyRotatePerRequest guarantees per-request rotation even on the
		// MaxRetries=0 fast path, which previously had no rotation wiring.
		{"per-request rotation on the no-retry fast path", true, 0, 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(r.Header.Get("X-Proxy-ID"))) // best-effort test response
			}))
			defer target.Close()

			ids := []string{"proxy-A", "proxy-B", "proxy-C"}
			proxyURLs := make([]string, len(ids))
			for i, id := range ids {
				p := forwardProxy(id)
				defer p.Close()
				proxyURLs[i] = p.URL
			}

			cfg := DefaultConfig()
			cfg.Connection.ProxyPool = proxyURLs
			cfg.Connection.ProxyRotatePerRequest = tt.rotatePerRequest
			cfg.Retry.MaxRetries = tt.maxRetries
			cfg.Security.AllowPrivateIPs = true // test servers are on localhost
			cfg.Timeouts.Request = 5 * time.Second

			client, err := New(cfg)
			if err != nil {
				t.Fatalf("New() failed: %v", err)
			}
			defer func() { _ = client.Close() }()

			seen := make(map[string]int)
			for i := 0; i < tt.requests; i++ {
				result, err := client.Get(target.URL)
				if err != nil {
					t.Fatalf("Request %d failed: %v", i, err)
				}
				body := strings.TrimSpace(result.Body())
				seen[body]++
				t.Logf("Request %d: proxy=%s, status=%d", i, body, result.StatusCode())
			}

			if len(seen) != 3 {
				t.Errorf("expected 3 distinct proxies visited, got %d: %v", len(seen), seen)
			}
		})
	}
}

// TestProxyPool_RotatePerRequest_SkipsBadProxy was removed: the dead-proxy
// skip scenario is asserted with a stronger contract (dead proxy + Meta
// verification) by TestProxyPool_MetaProxyURL_AfterRetry below.

// TestProxyPool_RotateOn403 verifies that a 403 response triggers a retry
// through a different proxy (status-based rotation via ProxyRotateOnStatus),
// both for a direct target and for a redirect-then-403 target. The redirect
// variant (formerly TestProxyPool_RotateOn403_RedirectSafe) pins that
// redirect-following within a single attempt does NOT consume the rotation
// budget: without deterministic SelectIndex, http.Client's extra Proxy() call
// per redirect would advance the round-robin counter and could land the retry
// on the same proxy.
func TestProxyPool_RotateOn403(t *testing.T) {
	tests := []struct {
		name        string
		redirecting bool
	}{
		{"direct 403 target", false},
		{"redirect-then-403 target stays rotation-safe", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var attempted []string

			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				proxyID := r.Header.Get("X-Proxy-ID")
				mu.Lock()
				attempted = append(attempted, proxyID)
				mu.Unlock()

				// Redirecting variant: first hop redirects (extra Proxy()
				// call within the same attempt), final hop returns 403.
				if tt.redirecting && r.URL.Path != "/challenge" {
					http.Redirect(w, r, "/challenge", http.StatusFound)
					return
				}
				w.WriteHeader(http.StatusForbidden)
			}))
			defer target.Close()

			ids := []string{"proxy-A", "proxy-B", "proxy-C"}
			proxyURLs := make([]string, len(ids))
			for i, id := range ids {
				p := forwardProxy(id)
				defer p.Close()
				proxyURLs[i] = p.URL
			}

			cfg := DefaultConfig()
			cfg.Connection.ProxyPool = proxyURLs
			cfg.Connection.ProxyRotateOnStatus = []int{403}
			cfg.Security.AllowPrivateIPs = true
			cfg.Retry.MaxRetries = 2
			cfg.Retry.Delay = 50 * time.Millisecond
			cfg.Timeouts.Request = 10 * time.Second

			client, err := New(cfg)
			if err != nil {
				t.Fatalf("New() failed: %v", err)
			}
			defer func() { _ = client.Close() }()

			result, err := client.Get(target.URL)
			if err != nil {
				t.Fatalf("Request failed: %v", err)
			}
			if result.StatusCode() != http.StatusForbidden {
				t.Errorf("expected final status 403, got %d", result.StatusCode())
			}

			// Should have attempted at least 2 different proxies
			// (1 original + 1 retry), despite any extra Proxy() calls.
			mu.Lock()
			defer mu.Unlock()
			distinct := make(map[string]bool)
			for _, id := range attempted {
				distinct[id] = true
			}
			if len(distinct) < 2 {
				t.Errorf("expected rotation across >=2 proxies on 403, but only used %d distinct: %v (all attempts: %v)",
					len(distinct), distinct, attempted)
			}
			t.Logf("403 rotation: %d attempts across %d distinct proxies: %v",
				len(attempted), len(distinct), attempted)
		})
	}
}

// newCONNECTProxies spins up n CONNECT-tunnel proxies that each relay to
// targetAddr and count their tunnels. Shared by the HTTPS rotation tests and
// the benchmarks (the former *testing.T / *testing.B twins collapsed onto the
// common testing.TB interface).
func newCONNECTProxies(tb testing.TB, n int, targetAddr string) (proxyURLs []string, counts func() []int64) {
	tb.Helper()
	raw := make([]int64, n)
	servers := make([]*httptest.Server, n)
	proxyURLs = make([]string, n)

	for i := range proxyURLs {
		idx := i
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				http.Error(w, "only CONNECT supported", http.StatusBadRequest)
				return
			}
			atomic.AddInt64(&raw[idx], 1)

			dst, err := net.Dial("tcp", targetAddr)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = dst.Close()
				http.Error(w, "hijack not supported", http.StatusInternalServerError)
				return
			}
			clientConn, bufrw, err := hj.Hijack()
			if err != nil {
				_ = dst.Close()
				return
			}
			defer func() { _ = clientConn.Close() }()
			defer func() { _ = dst.Close() }()

			_, _ = bufrw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n") // best-effort handshake
			_ = bufrw.Flush()                                                       // best-effort handshake completion

			go func() {
				_, _ = io.Copy(dst, bufrw) // tunnel relay
				_ = dst.Close()
			}()
			_, _ = io.Copy(clientConn, dst) // tunnel relay
		}))
		servers[i] = proxy
		tb.Cleanup(proxy.Close)
		proxyURLs[i] = proxy.URL
	}

	return proxyURLs, func() []int64 {
		out := make([]int64, len(raw))
		for i := range raw {
			out[i] = atomic.LoadInt64(&raw[i])
		}
		return out
	}
}

// TestProxyPool_HTTPSRotation consolidates the former EndToEndRotation_HTTPS
// and RotatePerRequest_HTTPS tests (identical CONNECT-tunnel scaffold; the
// only differences were the ProxyRotatePerRequest flag and the exactness of
// the distinct-proxy count). Each row proves the full pipeline — engine →
// transport.Proxy → pool.Select → CONNECT tunnel — through real TLS tunnels.
func TestProxyPool_HTTPSRotation(t *testing.T) {
	tests := []struct {
		name              string
		rotatePerRequest  bool
		requests          int
		wantUsedProxies   int    // distinct proxies that opened >=1 tunnel
		wantCountOperator string // "==" or ">="
	}{
		// Baseline: without per-request rotation the pool still spreads
		// sequential requests across all proxies.
		{"sequential requests spread across proxies", false, 6, 3, ">="},
		// ProxyRotatePerRequest: exactly one fresh tunnel per request, no
		// connection reuse through the previous request's tunnel.
		{"per-request rotation uses each proxy exactly once", true, 3, 3, "=="},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(r.RemoteAddr)) // best-effort test response
			}))
			defer target.Close()
			targetAddr := strings.TrimPrefix(target.URL, "https://")

			proxyURLs, tunnelCounts := newCONNECTProxies(t, 3, targetAddr)

			cfg := DefaultConfig()
			cfg.Connection.ProxyPool = proxyURLs
			cfg.Connection.ProxyRotatePerRequest = tt.rotatePerRequest
			cfg.Security.AllowPrivateIPs = true
			cfg.Security.InsecureSkipVerify = true // test TLS cert is self-signed
			cfg.Timeouts.Request = 5 * time.Second

			client, err := New(cfg)
			if err != nil {
				t.Fatalf("New() failed: %v", err)
			}
			defer func() { _ = client.Close() }()

			for i := 0; i < tt.requests; i++ {
				result, err := client.Get(target.URL)
				if err != nil {
					t.Fatalf("Request %d failed: %v", i, err)
				}
				t.Logf("Request %d: RemoteAddr=%s, status=%d", i,
					strings.TrimSpace(result.Body()), result.StatusCode())
			}

			counts := tunnelCounts()
			used := 0
			for _, c := range counts {
				if c > 0 {
					used++
				}
			}
			switch tt.wantCountOperator {
			case "==":
				if used != tt.wantUsedProxies {
					t.Errorf("distinct CONNECT proxies used = %d, want exactly %d (tunnel counts: %v)",
						used, tt.wantUsedProxies, counts)
				}
			default:
				if used < tt.wantUsedProxies {
					t.Errorf("distinct CONNECT proxies used = %d, want at least %d (tunnel counts: %v)",
						used, tt.wantUsedProxies, counts)
				}
			}
		})
	}
}

// TestProxyPool_RotateOn403_OneProxySucceeds simulates the real-world
// status-based blocking scenario: proxy-A always gets 403 (blocked), proxy-B
// returns 200 (passes). The client should rotate from A to B on 403 and
// return 200.
func TestProxyPool_RotateOn403_OneProxySucceeds(t *testing.T) {
	var mu sync.Mutex
	var attempted []string

	// Target returns 403 if request came from proxy-A, 200 if from proxy-B.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyID := r.Header.Get("X-Proxy-ID")
		mu.Lock()
		attempted = append(attempted, proxyID)
		mu.Unlock()

		if proxyID == "proxy-A" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("blocked")) // best-effort test response
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK from " + proxyID)) // best-effort test response
	}))
	defer target.Close()

	// Two forward proxies: A (returns 403) and B (returns 200).
	proxyA := forwardProxy("proxy-A")
	defer proxyA.Close()
	proxyB := forwardProxy("proxy-B")
	defer proxyB.Close()

	cfg := DefaultConfig()
	cfg.Connection.ProxyPool = []string{proxyA.URL, proxyB.URL}
	cfg.Connection.ProxyRotateOnStatus = []int{403}
	cfg.Security.AllowPrivateIPs = true
	cfg.Retry.MaxRetries = 3
	cfg.Retry.Delay = 50 * time.Millisecond
	cfg.Timeouts.Request = 10 * time.Second

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	result, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("Request failed: %v", err)
	}

	t.Logf("Final status: %d, body: %s, attempts: %d",
		result.StatusCode(), strings.TrimSpace(result.Body()), result.Meta.Attempts)
	t.Logf("Attempted proxies: %v", attempted)

	if result.StatusCode() != http.StatusOK {
		t.Errorf("expected final status 200 (from proxy-B), got %d", result.StatusCode())
	}
	if len(attempted) < 2 {
		t.Errorf("expected at least 2 attempts (A then B), got %d: %v", len(attempted), attempted)
	}
}

// TestProxyPool_MetaProxyURL verifies Result.Meta.ProxyURL reports the pool
// entry that actually served each request. The target echoes the forwarding
// proxy's ID, so the metadata is cross-checked against ground truth rather
// than against itself.
func TestProxyPool_MetaProxyURL(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("X-Proxy-ID"))) // best-effort test response
	}))
	defer target.Close()

	ids := []string{"proxy-A", "proxy-B", "proxy-C"}
	proxyURLs := make([]string, len(ids))
	idByURL := make(map[string]string, len(ids))
	for i, id := range ids {
		p := forwardProxy(id)
		defer p.Close()
		proxyURLs[i] = p.URL
		idByURL[p.URL] = id
	}

	cfg := DefaultConfig()
	cfg.Connection.ProxyPool = proxyURLs
	cfg.Connection.ProxyRotatePerRequest = true
	cfg.Retry.MaxRetries = 0 // exercise the no-retry fast path
	cfg.Security.AllowPrivateIPs = true
	cfg.Timeouts.Request = 5 * time.Second

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	seen := make(map[string]int)
	for i := 0; i < 3; i++ {
		result, err := client.Get(target.URL)
		if err != nil {
			t.Fatalf("Request %d failed: %v", i, err)
		}
		if result.Meta.ProxyURL == "" {
			t.Fatalf("Request %d: Meta.ProxyURL is empty, want the serving proxy", i)
		}
		id, ok := idByURL[result.Meta.ProxyURL]
		if !ok {
			t.Fatalf("Request %d: Meta.ProxyURL %q is not a configured pool entry", i, result.Meta.ProxyURL)
		}
		if echoed := strings.TrimSpace(result.Body()); echoed != id {
			t.Errorf("Request %d: Meta.ProxyURL says %s but the request was forwarded by %s",
				i, id, echoed)
		}
		seen[result.Meta.ProxyURL]++
	}
	if len(seen) != 3 {
		t.Errorf("expected Meta.ProxyURL to report 3 distinct proxies, got %d: %v", len(seen), seen)
	}
}

// TestProxyPool_MetaProxyURL_SingleProxy verifies Meta.ProxyURL for a single
// static Connection.ProxyURL (the highest-priority proxy mode).
func TestProxyPool_MetaProxyURL_SingleProxy(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("X-Proxy-ID"))) // best-effort test response
	}))
	defer target.Close()

	staticProxy := forwardProxy("static-proxy")
	defer staticProxy.Close()

	cfg := DefaultConfig()
	cfg.Connection.ProxyURL = staticProxy.URL
	cfg.Security.AllowPrivateIPs = true
	cfg.Timeouts.Request = 5 * time.Second

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	result, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("Request failed: %v", err)
	}
	if result.Meta.ProxyURL != staticProxy.URL {
		t.Errorf("Meta.ProxyURL = %q, want %q", result.Meta.ProxyURL, staticProxy.URL)
	}
}

// TestMetaProxyURL_DirectConnection verifies Meta.ProxyURL stays empty when
// no proxy is configured.
func TestMetaProxyURL_DirectConnection(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok")) // best-effort test response
	}))
	defer target.Close()

	cfg := DefaultConfig()
	cfg.Security.AllowPrivateIPs = true // test server is on localhost
	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	result, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("Request failed: %v", err)
	}
	if result.Meta.ProxyURL != "" {
		t.Errorf("Meta.ProxyURL = %q, want empty for direct connection", result.Meta.ProxyURL)
	}
}

// TestProxyPool_MetaProxyURL_AfterRetry verifies Meta.ProxyURL reports the
// proxy that served the FINAL attempt when earlier attempts failed on a dead
// proxy and rotated away — the scenario dev_test/main_6.go debugs.
func TestProxyPool_MetaProxyURL_AfterRetry(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("X-Proxy-ID"))) // best-effort test response
	}))
	defer target.Close()

	deadProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "should not be reached", http.StatusInternalServerError)
	}))
	deadProxy.Close() // closed immediately so connections are refused

	healthyProxy := forwardProxy("proxy-A")
	defer healthyProxy.Close()

	cfg := DefaultConfig()
	// Dead proxy first: the initial attempt (base index 0) hits it, the
	// retry (base index 1) must rotate to the healthy proxy.
	cfg.Connection.ProxyPool = []string{deadProxy.URL, healthyProxy.URL}
	cfg.Connection.ProxyRotatePerRequest = true
	cfg.Retry.MaxRetries = 1
	cfg.Retry.Delay = 10 * time.Millisecond
	cfg.Security.AllowPrivateIPs = true
	cfg.Timeouts.Request = 10 * time.Second

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	result, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("Request failed (should have rotated past dead proxy): %v", err)
	}
	if result.Meta.Attempts < 2 {
		t.Fatalf("expected a retry past the dead proxy, attempts = %d", result.Meta.Attempts)
	}
	if result.Meta.ProxyURL != healthyProxy.URL {
		t.Errorf("Meta.ProxyURL = %q, want %q (the final attempt's proxy)",
			result.Meta.ProxyURL, healthyProxy.URL)
	}
	if echoed := strings.TrimSpace(result.Body()); echoed != "proxy-A" {
		t.Errorf("forwarded by %q, want proxy-A", echoed)
	}
}

// ----------------------------------------------------------------------------
// SOCKS5 pool entries & selection strategies
// ----------------------------------------------------------------------------

// socks5Listener starts a minimal RFC 1928 SOCKS5 server on loopback:
// no-auth greeting + CONNECT, then a blind pipe to the dialed target. It is
// just enough protocol for net/http's built-in SOCKS5 dialer (the transport
// used for socks5:// proxy URLs), so a pool entry can be dialed fully offline.
func socks5Listener(t *testing.T) net.Listener {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks5 listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			go serveSOCKS5(conn)
		}
	}()
	return ln
}

// serveSOCKS5 handles one no-auth CONNECT request on c and pipes both ways.
func serveSOCKS5(c net.Conn) {
	defer func() { _ = c.Close() }()

	readFull := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(c, b); err != nil {
			return nil
		}
		return b
	}

	// Client greeting: VER NMETHODS METHODS...
	hdr := readFull(2)
	if hdr == nil || hdr[0] != 0x05 {
		return
	}
	if readFull(int(hdr[1])) == nil {
		return
	}
	// Select no-auth.
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER CMD(=CONNECT) RSV ATYP ADDR PORT
	req := readFull(4)
	if req == nil || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01: // IPv4
		b := readFull(4)
		if b == nil {
			return
		}
		host = net.IP(b).String()
	case 0x04: // IPv6
		b := readFull(16)
		if b == nil {
			return
		}
		host = net.IP(b).String()
	case 0x03: // domain
		l := readFull(1)
		if l == nil {
			return
		}
		b := readFull(int(l[0]))
		if b == nil {
			return
		}
		host = string(b)
	default:
		return
	}
	pb := readFull(2)
	if pb == nil {
		return
	}
	port := binary.BigEndian.Uint16(pb)

	target, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		// Reply: general failure.
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer func() { _ = target.Close() }()

	// Reply: succeeded, zero bound address/port.
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(target, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, target); done <- struct{}{} }()
	<-done
}

// TestProxyPool_SOCKS5EntryDialed proves a socks5:// pool entry is actually
// dialed end-to-end (pool.Select -> transport SOCKS5 handshake -> target)
// using only loopback listeners.
func TestProxyPool_SOCKS5EntryDialed(t *testing.T) {
	var proxied atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Store(true)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("socks-ok"))
	}))
	defer target.Close()

	ln := socks5Listener(t)

	cfg := DefaultConfig()
	cfg.Connection.ProxyPool = []string{"socks5://" + ln.Addr().String()}
	cfg.Security.AllowPrivateIPs = true // both listeners are on loopback
	cfg.Timeouts.Request = 10 * time.Second

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New(cfg with socks5 pool) failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	result, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("request through SOCKS5 pool entry failed: %v", err)
	}
	if strings.TrimSpace(result.Body()) != "socks-ok" {
		t.Errorf("body = %q, want %q", result.Body(), "socks-ok")
	}
	if !proxied.Load() {
		t.Error("target was never reached; SOCKS5 tunnel did not forward")
	}
	if want := "socks5://" + ln.Addr().String(); result.Meta.ProxyURL != want {
		t.Errorf("Meta.ProxyURL = %q, want the socks pool entry %q", result.Meta.ProxyURL, want)
	}
}

// TestProxyPool_StrategySelection verifies both pool strategies through the
// public Config: round-robin alternates deterministically across sequential
// requests, and random always lands inside the pool (order is intentionally
// not asserted). Selection is observed via Result.Meta.ProxyURL.
func TestProxyPool_StrategySelection(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	tests := []struct {
		name     string
		strategy ProxyStrategy
		verify   func(t *testing.T, picked []string, pool map[string]bool)
	}{
		{
			name:     "round robin alternates in order",
			strategy: ProxyStrategyRoundRobin,
			verify: func(t *testing.T, picked []string, pool map[string]bool) {
				if len(picked) != 4 {
					t.Fatalf("collected %d selections, want 4", len(picked))
				}
				// Sequential requests must cycle A,B,A,B across a 2-proxy pool.
				for i, got := range picked {
					want := picked[0]
					if i%2 == 1 {
						want = other(picked[0], pool)
					}
					if got != want {
						t.Errorf("request %d used %q, want %q (round-robin order)", i, got, want)
					}
				}
			},
		},
		{
			name:     "random stays inside the pool",
			strategy: ProxyStrategyRandom,
			verify: func(t *testing.T, picked []string, pool map[string]bool) {
				for i, got := range picked {
					if !pool[got] {
						t.Errorf("request %d selected %q, which is not in the pool", i, got)
					}
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proxyA := forwardProxy("strategy-A")
			defer proxyA.Close()
			proxyB := forwardProxy("strategy-B")
			defer proxyB.Close()

			pool := map[string]bool{proxyA.URL: true, proxyB.URL: true}

			cfg := DefaultConfig()
			cfg.Connection.ProxyPool = []string{proxyA.URL, proxyB.URL}
			cfg.Connection.ProxyPoolStrategy = tt.strategy
			// Close idle conns per request so each Get re-selects a proxy
			// (connection reuse would keep request 2 on request 1's tunnel).
			cfg.Connection.ProxyRotatePerRequest = true
			cfg.Security.AllowPrivateIPs = true
			cfg.Timeouts.Request = 10 * time.Second

			client, err := New(cfg)
			if err != nil {
				t.Fatalf("New failed: %v", err)
			}
			defer func() { _ = client.Close() }()

			var picked []string
			for i := 0; i < 4; i++ {
				result, err := client.Get(target.URL)
				if err != nil {
					t.Fatalf("request %d failed: %v", i, err)
				}
				if result.Meta == nil || result.Meta.ProxyURL == "" {
					t.Fatalf("request %d: Meta.ProxyURL not populated", i)
				}
				picked = append(picked, result.Meta.ProxyURL)
			}
			tt.verify(t, picked, pool)
		})
	}
}

// other returns the pool entry that is not want.
func other(want string, pool map[string]bool) string {
	for entry := range pool {
		if entry != want {
			return entry
		}
	}
	return want
}

// deadLoopbackProxy reserves a loopback port and releases it, yielding a proxy
// URL that is guaranteed to fail dialing with "connection refused" — the
// standard scaffold for proxy-dial-failure attribution tests.
func deadLoopbackProxy(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 127.0.0.1:0 failed: %v", err)
	}
	url := "http://" + l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatalf("close listener failed: %v", err)
	}
	return url
}

// TestProxyPool_ClientErrorProxyURL verifies that network-level errors carry
// the proxy selected for the failed attempt (ClientError.ProxyURL), mirroring
// the success path's Result.Meta.ProxyURL attribution. The pool points at a
// dead proxy: the transport's Proxy callback runs before dialing, so even the
// dial failure must be attributed to the proxy that was about to be used.
// Covers the no-retry fast path, the retry-exhausted slow path, and the
// single-proxy (Connection.ProxyURL) mode.
func TestProxyPool_ClientErrorProxyURL(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer target.Close()

	newClient := func(mutate func(*Config)) Client {
		cfg := DefaultConfig()
		cfg.Security.AllowPrivateIPs = true
		cfg.Timeouts.Request = 5 * time.Second
		mutate(&cfg)
		client, err := New(cfg)
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })
		return client
	}

	assertAttributed := func(t *testing.T, err error, allowed map[string]bool) {
		t.Helper()
		if err == nil {
			t.Fatal("request through a dead proxy should fail")
		}
		var clientErr *ClientError
		if !errors.As(err, &clientErr) {
			t.Fatalf("error should be *ClientError, got %T: %v", err, err)
		}
		if clientErr.ProxyURL == "" {
			t.Fatalf("ClientError.ProxyURL is empty, want the dead proxy that was selected: %v", err)
		}
		if !allowed[clientErr.ProxyURL] {
			t.Errorf("ClientError.ProxyURL %q is not a configured proxy, want one of %v", clientErr.ProxyURL, allowed)
		}
	}

	t.Run("fast path, proxy pool", func(t *testing.T) {
		dead := deadLoopbackProxy(t)
		client := newClient(func(cfg *Config) {
			cfg.Connection.ProxyPool = []string{dead}
			cfg.Retry.MaxRetries = 0
		})
		_, err := client.Get(target.URL)
		assertAttributed(t, err, map[string]bool{dead: true})
	})

	t.Run("fast path, single proxy", func(t *testing.T) {
		dead := deadLoopbackProxy(t)
		client := newClient(func(cfg *Config) {
			cfg.Connection.ProxyURL = dead
			cfg.Retry.MaxRetries = 0
		})
		_, err := client.Get(target.URL)
		assertAttributed(t, err, map[string]bool{dead: true})
	})

	t.Run("retry exhausted, proxy pool", func(t *testing.T) {
		dead1, dead2 := deadLoopbackProxy(t), deadLoopbackProxy(t)
		client := newClient(func(cfg *Config) {
			cfg.Connection.ProxyPool = []string{dead1, dead2}
			cfg.Retry.MaxRetries = 2
		})
		_, err := client.Get(target.URL)
		assertAttributed(t, err, map[string]bool{dead1: true, dead2: true})
		var clientErr *ClientError
		if errors.As(err, &clientErr) && clientErr.Attempts != 3 {
			t.Errorf("Attempts = %d, want 3 (initial + 2 retries)", clientErr.Attempts)
		}
	})
}

// newH2TLSTarget starts an h2-capable TLS test backend. The regular
// httptest.NewTLSServer negotiates HTTP/1.1 only (NextProtos ["http/1.1"]),
// which hides all HTTP/2 behavior.
func newH2TLSTarget(t *testing.T) *httptest.Server {
	t.Helper()
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok")) // best-effort test response
	}))
	target.EnableHTTP2 = true
	target.StartTLS()
	t.Cleanup(target.Close)
	return target
}

// TestProxyPool_HTTP2PerProxyTransport verifies the opt-in
// EnableProxyPoolHTTP2 mode: each proxy gets its own transport with its own
// HTTP/2 pool, so (a) HTTP/2 is actually negotiated through the tunnels,
// (b) proxy rotation still distributes requests across the pool — the h2
// pool can no longer pin traffic to the first proxy because it never spans
// proxies — and (c) Meta.ProxyURL still reports the serving proxy.
func TestProxyPool_HTTP2PerProxyTransport(t *testing.T) {
	target := newH2TLSTarget(t)
	targetAddr := strings.TrimPrefix(target.URL, "https://")

	const numProxies = 3
	proxyURLs, tunnelCounts := newCONNECTProxies(t, numProxies, targetAddr)

	cfg := DefaultConfig()
	cfg.Connection.ProxyPool = proxyURLs
	cfg.Connection.EnableProxyPoolHTTP2 = true
	cfg.Security.AllowPrivateIPs = true    // test proxies are on loopback
	cfg.Security.InsecureSkipVerify = true // test TLS cert is self-signed
	cfg.Timeouts.Request = 10 * time.Second

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Phase 1: one request must negotiate HTTP/2 through the selected proxy
	// and report that proxy in Meta.
	result, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("phase-1 request failed: %v", err)
	}
	if proto := result.Proto(); proto != "HTTP/2.0" {
		t.Fatalf("phase-1 proto = %q, want HTTP/2.0 (per-proxy transport should keep h2 enabled)", proto)
	}
	if result.Meta.ProxyURL == "" {
		t.Fatal("phase-1 Meta.ProxyURL is empty; dispatcher must record the selected proxy")
	}
	_ = result.Body()

	baseline := tunnelCounts()

	// Phase 2: concurrent burst must still rotate — at least two proxies that
	// had no tunnel must be dialed. (The phase-1 proxy's requests ride its
	// existing h2 tunnel, which is correct: the selected proxy is that one.)
	const burst = 6
	var wg sync.WaitGroup
	errs := make(chan error, burst)
	for i := 0; i < burst; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := client.Get(target.URL)
			if err != nil {
				errs <- err
				return
			}
			if res.StatusCode() != http.StatusOK {
				errs <- fmt.Errorf("status %d, want 200", res.StatusCode())
				return
			}
			_ = res.Body()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent request failed: %v", err)
	}

	after := tunnelCounts()
	proxiesDialed := 0
	for i, c := range after {
		delta := c - baseline[i]
		if delta > 0 {
			proxiesDialed++
		}
		t.Logf("proxy %d: %d new tunnel(s) during burst", i, delta)
	}
	if proxiesDialed < 2 {
		t.Errorf("burst rotated through %d newly-dialed proxy(ies), want >=2 — dispatcher selection is not distributing", proxiesDialed)
	}
}

// TestProxyPool_HTTP2PerProxyRetryRotation covers the dev_test/main_5.go
// scenario under the dispatcher: a request whose first attempt lands on a
// dead proxy must retry through the SELECTED next proxy (SelectIndex(base+1))
// — deterministically, because each proxy's connections are isolated.
func TestProxyPool_HTTP2PerProxyRetryRotation(t *testing.T) {
	target := newH2TLSTarget(t)
	targetAddr := strings.TrimPrefix(target.URL, "https://")

	// Pool layout pins the retry landing spot: warmup takes base 0 (live P0),
	// the 4-request burst takes bases {1,2,3,0}; the base-1 request hits the
	// dead proxy and retries with SelectIndex(1+1=2) → P2, always.
	liveProxies, tunnelCounts := newCONNECTProxies(t, 3, targetAddr)
	dead := "http://127.0.0.1:1" // nothing listens; dial refused instantly
	proxyURLs := []string{liveProxies[0], dead, liveProxies[1], liveProxies[2]}

	cfg := DefaultConfig()
	cfg.Connection.ProxyPool = proxyURLs
	cfg.Connection.EnableProxyPoolHTTP2 = true
	cfg.Connection.ProxyRotatePerRequest = true
	cfg.Security.AllowPrivateIPs = true
	cfg.Security.InsecureSkipVerify = true
	cfg.Timeouts.Request = 10 * time.Second
	cfg.Retry.MaxRetries = 0 // rotation raises the budget to 3
	cfg.Retry.Delay = 50 * time.Millisecond

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	// Warmup: consumes base index 0 (P0).
	if result, err := client.Get(target.URL); err != nil {
		t.Fatalf("warmup failed: %v", err)
	} else {
		_ = result.Body()
	}

	const burst = 4
	type outcome struct {
		attempts int
		proxyURL string
		err      error
	}
	results := make([]outcome, burst)
	var wg sync.WaitGroup
	for i := 0; i < burst; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, err := client.Get(target.URL)
			if err != nil {
				results[idx] = outcome{err: err}
				return
			}
			results[idx] = outcome{attempts: res.Meta.Attempts, proxyURL: res.Meta.ProxyURL}
			_ = res.Body()
		}(i)
	}
	wg.Wait()

	retried := 0
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("request %d failed: %v", i, r.err)
		}
		if r.attempts < 1 {
			t.Fatalf("request %d attempts = %d, want >=1", i, r.attempts)
		}
		if r.attempts > 1 {
			retried++
			if r.proxyURL != liveProxies[1] {
				t.Errorf("retried request (%d attempts) served by %q, want the rotated proxy %q", r.attempts, r.proxyURL, liveProxies[1])
			}
		} else if r.proxyURL == dead {
			t.Errorf("request %d reports the dead proxy as its server", i)
		}
	}
	if retried != 1 {
		t.Errorf("expected exactly 1 request to retry past the dead proxy, got %d", retried)
	}
	_ = tunnelCounts() // counters available for debugging failures
}

// TestProxyPool_HTTP2PerProxyOptIn pins the default: without
// EnableProxyPoolHTTP2 the shared transport stays on forced HTTP/1 (the
// step-1 fix), so the h2 mode is genuinely opt-in.
func TestProxyPool_HTTP2PerProxyOptIn(t *testing.T) {
	target := newH2TLSTarget(t)
	targetAddr := strings.TrimPrefix(target.URL, "https://")

	proxyURLs, _ := newCONNECTProxies(t, 2, targetAddr)

	cfg := DefaultConfig()
	cfg.Connection.ProxyPool = proxyURLs // EnableProxyPoolHTTP2 left false
	cfg.Security.AllowPrivateIPs = true
	cfg.Security.InsecureSkipVerify = true
	cfg.Timeouts.Request = 10 * time.Second

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	result, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	if proto := result.Proto(); proto != "HTTP/1.1" {
		t.Fatalf("proto = %q, want HTTP/1.1 without EnableProxyPoolHTTP2", proto)
	}
	_ = result.Body()
}

// TestEnableProxyPoolHTTP2Validation pins the fail-fast rule: requesting the
// per-proxy HTTP/2 mode while HTTP/2 is disabled is rejected by ValidateConfig
// instead of being silently ignored.
func TestEnableProxyPoolHTTP2Validation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Connection.ProxyPool = []string{"http://p1.example.com:8080", "http://p2.example.com:8080"}
	cfg.Connection.EnableProxyPoolHTTP2 = true
	cfg.Connection.EnableHTTP2 = false

	if _, err := New(cfg); err == nil {
		t.Fatal("New() succeeded with EnableProxyPoolHTTP2 and EnableHTTP2=false, want validation error")
	} else if !strings.Contains(err.Error(), "EnableProxyPoolHTTP2 requires") {
		t.Fatalf("New() error = %v, want an EnableProxyPoolHTTP2 requires EnableHTTP2 message", err)
	}
}

// TestProxyPool_ConcurrentRequestsNotPinnedByHTTP2Pool pins the regression
// where a proxy pool over HTTPS was silently defeated by net/http's HTTP/2
// connection pool: that pool is keyed by (scheme, target authority) only —
// the proxy carrying a CONNECT tunnel is not part of the key — so once one
// tunnel upgraded to h2, every later request to the same target was served
// from the pool without consulting Transport.Proxy, pinning all traffic to
// whichever proxy connected first (0 further tunnels, no load balancing).
// NewPoolManager now forces HTTP/1 while a pool of more than one proxy is
// active, which this test guards.
//
// The discriminator is phase-based and deterministic:
//
//	phase 1 — one request opens exactly one tunnel; with HTTP/2 enabled that
//	          tunnel upgrades to h2 and registers in the shared h2 pool.
//	phase 2 — a concurrent burst. With the bug, every request hits the h2
//	          pool entry from phase 1 and rides that one tunnel: zero new
//	          tunnels. With HTTP/1, every miss dials through the pool-selected
//	          proxy: several new tunnels across distinct proxies.
//
// ProxyRotatePerRequest is deliberately FALSE here: per-request rotation
// calls CloseIdleConnections at the start of every request, which also
// drains the h2 pool and masks the pinning. The rotate=false path has no
// such drain, so the h2 pool entry from phase 1 survives into phase 2. (The
// real-world report that exposed this — dev_test/main_5.go — hit the same
// root cause through retry attempts during whose backoff sleep other
// requests re-seeded the h2 pool.)
//
// The backend must speak h2 (httptest.Server.EnableHTTP2): the regular
// NewTLSServer negotiates HTTP/1.1 only, which is why the pre-existing
// TestProxyPool_HTTPSRotation never caught this.
func TestProxyPool_ConcurrentRequestsNotPinnedByHTTP2Pool(t *testing.T) {
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok")) // best-effort test response
	}))
	target.EnableHTTP2 = true // the bug requires an h2-capable target
	target.StartTLS()
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "https://")

	const numProxies = 3
	proxyURLs, tunnelCounts := newCONNECTProxies(t, numProxies, targetAddr)

	cfg := DefaultConfig()
	cfg.Connection.ProxyPool = proxyURLs
	// No ProxyRotatePerRequest: see the comment above for why its
	// CloseIdleConnections-per-request would mask the pinning.
	cfg.Security.AllowPrivateIPs = true    // test proxies are on loopback
	cfg.Security.InsecureSkipVerify = true // test TLS cert is self-signed
	cfg.Timeouts.Request = 10 * time.Second

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	// --- Phase 1: open exactly one tunnel (and, pre-fix, one h2 pool entry) -

	result, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("phase-1 request failed: %v", err)
	}
	if result.StatusCode() != http.StatusOK {
		t.Fatalf("phase-1 status = %d, want 200", result.StatusCode())
	}
	t.Logf("phase-1 served over %s", result.Proto())
	_ = result.Body()

	baseline := tunnelCounts()
	var phase1Tunnels int64
	for _, c := range baseline {
		phase1Tunnels += c
	}
	if phase1Tunnels != 1 {
		t.Fatalf("phase 1 opened %d tunnels, want exactly 1", phase1Tunnels)
	}

	// --- Phase 2: concurrent burst -------------------------------------------

	const burst = 6
	var wg sync.WaitGroup
	errs := make(chan error, burst)
	for i := 0; i < burst; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := client.Get(target.URL)
			if err != nil {
				errs <- err
				return
			}
			if res.StatusCode() != http.StatusOK {
				errs <- fmt.Errorf("status %d, want 200", res.StatusCode())
				return
			}
			t.Logf("phase-2 served over %s", res.Proto())
			_ = res.Body()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent request failed: %v", err)
	}

	// --- Assert: the burst was not pinned to the phase-1 tunnel --------------

	after := tunnelCounts()
	newTunnels := 0
	proxiesDialed := 0
	for i, c := range after {
		delta := c - baseline[i]
		newTunnels += int(delta)
		if delta > 0 {
			proxiesDialed++
		}
		t.Logf("proxy %d: %d new tunnel(s) during burst", i, delta)
	}
	// With HTTP/1 the burst opens 2 tunnels per pool proxy that was not the
	// phase-1 proxy (round-robin bases {1,2,0,1,2,0}: the phase-1 proxy is
	// served by keep-alive reuse, the other two dial twice each). Assert the
	// conservative lower bound — at least one new tunnel through at least two
	// distinct proxies — which the pinned (h2) build cannot reach: it opens
	// zero new tunnels because every request rides the phase-1 tunnel.
	if newTunnels < 2 || proxiesDialed < 2 {
		t.Errorf("concurrent burst was pinned to the phase-1 tunnel: %d new tunnel(s) across %d proxy(ies), want >=2 across >=2 (HTTP/2 pool bypassed proxy selection)", newTunnels, proxiesDialed)
	}
}

// benchModes are the two pool transport modes: the default shared HTTP/1
// transport (forced h1 for multi-proxy pools) and the opt-in per-proxy
// dispatcher with isolated HTTP/2 pools (EnableProxyPoolHTTP2).
var benchModes = []struct {
	name   string
	h2pool bool
}{
	{"h1-shared", false},
	{"h2-per-proxy", true},
}

// runBurst issues n concurrent GETs through client and appends each request's
// latency to latencies.
func runBurst(client Client, url string, n int, latencies *[]time.Duration) error {
	var wg sync.WaitGroup
	errs := make(chan error, n)
	mu := sync.Mutex{} // guards *latencies appends
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			res, err := client.Get(url)
			dur := time.Since(start)
			mu.Lock()
			*latencies = append(*latencies, dur)
			mu.Unlock()
			if err != nil {
				errs <- err
				return
			}
			_ = res.Body()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		return err
	}
	return nil
}

// BenchmarkProxyPoolTransportModes compares the two pool transport modes at
// several concurrency levels against a local h2-capable TLS backend through 4
// CONNECT proxies. Loopback cannot reproduce the WAN RTT each avoided
// handshake would save; tunnels/request is the structural metric (handshakes
// that would each cost ~1 RTT through a real proxy), and p50/p99 show the
// local cost profile.
func BenchmarkProxyPoolTransportModes(b *testing.B) {
	for _, mode := range benchModes {
		for _, conc := range []int{1, 10, 50} {
			b.Run(fmt.Sprintf("%s/conc-%d", mode.name, conc), func(b *testing.B) {
				target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = w.Write([]byte("ok")) // best-effort bench response
				}))
				target.EnableHTTP2 = true
				target.StartTLS()
				defer target.Close()
				targetAddr := strings.TrimPrefix(target.URL, "https://")

				proxyURLs, tunnelCounts := newCONNECTProxies(b, 4, targetAddr)

				cfg := DefaultConfig()
				cfg.Connection.ProxyPool = proxyURLs
				cfg.Connection.EnableProxyPoolHTTP2 = mode.h2pool
				cfg.Security.AllowPrivateIPs = true
				cfg.Security.InsecureSkipVerify = true
				cfg.Timeouts.Request = 30 * time.Second
				cfg.Retry.MaxRetries = 0

				client, err := New(cfg)
				if err != nil {
					b.Fatalf("New() failed: %v", err)
				}
				defer func() { _ = client.Close() }()

				// Warm the pools so the benchmark measures steady state, not
				// first-connection setup.
				if err := runBurst(client, target.URL, conc, &[]time.Duration{}); err != nil {
					b.Fatalf("warmup failed: %v", err)
				}
				baseline := tunnelCounts()

				var latencies []time.Duration
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := runBurst(client, target.URL, conc, &latencies); err != nil {
						b.Fatalf("burst failed: %v", err)
					}
				}
				b.StopTimer()

				reportLatenciesAndTunnels(b, latencies, tunnelCounts(), baseline)
			})
		}
	}
}

// BenchmarkProxyPoolTransportIdleChurn models spiky traffic through proxies
// with short idle timeouts: every burst re-handshakes because the previous
// burst's connections have gone idle and been dropped. The shared h1
// transport re-opens one connection per concurrent miss; the per-proxy h2
// dispatcher re-opens at most one per proxy. This is where the WAN win lives
// (each avoided handshake ≈ one proxy + TLS RTT), compressed to CPU cost on
// loopback.
func BenchmarkProxyPoolTransportIdleChurn(b *testing.B) {
	const conc = 50
	for _, mode := range benchModes {
		b.Run(mode.name, func(b *testing.B) {
			target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("ok")) // best-effort bench response
			}))
			target.EnableHTTP2 = true
			target.StartTLS()
			defer target.Close()
			targetAddr := strings.TrimPrefix(target.URL, "https://")

			proxyURLs, tunnelCounts := newCONNECTProxies(b, 4, targetAddr)

			cfg := DefaultConfig()
			cfg.Connection.ProxyPool = proxyURLs
			cfg.Connection.EnableProxyPoolHTTP2 = mode.h2pool
			cfg.Timeouts.IdleConn = 20 * time.Millisecond // drop conns between bursts
			cfg.Security.AllowPrivateIPs = true
			cfg.Security.InsecureSkipVerify = true
			cfg.Timeouts.Request = 30 * time.Second
			cfg.Retry.MaxRetries = 0

			client, err := New(cfg)
			if err != nil {
				b.Fatalf("New() failed: %v", err)
			}
			defer func() { _ = client.Close() }()

			baseline := tunnelCounts()
			var latencies []time.Duration
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := runBurst(client, target.URL, conc, &latencies); err != nil {
					b.Fatalf("burst failed: %v", err)
				}
				b.StopTimer()
				time.Sleep(60 * time.Millisecond) // let idle conns expire
				b.StartTimer()
			}
			b.StopTimer()

			reportLatenciesAndTunnels(b, latencies, tunnelCounts(), baseline)
		})
	}
}

// reportLatenciesAndTunnels derives the benchmark's custom metrics from the
// collected per-request latencies and per-proxy tunnel counters.
func reportLatenciesAndTunnels(b *testing.B, latencies []time.Duration, after, baseline []int64) {
	if len(latencies) == 0 {
		b.Fatal("no latency samples collected")
	}
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })

	pick := func(p float64) time.Duration {
		idx := int(float64(len(latencies)-1) * p)
		return latencies[idx]
	}
	b.ReportMetric(float64(pick(0.50))/float64(time.Millisecond), "p50-ms/req")
	b.ReportMetric(float64(pick(0.99))/float64(time.Millisecond), "p99-ms/req")

	var tunnels int64
	for i, c := range after {
		tunnels += c - baseline[i]
	}
	b.ReportMetric(float64(tunnels)/float64(len(latencies)), "tunnels/req")
}
