// Package httpc_test provides concurrent safety tests for the httpc library.
// These tests verify thread-safety under high concurrency scenarios.
package httpc_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cybergodev/httpc"
	"github.com/cybergodev/httpc/internal/connection"
	"github.com/cybergodev/httpc/internal/validation"
)

// TestConcurrentClientRequests was removed: it duplicated the contract of
// TestClient_Concurrency/ConcurrentRequests (client_test.go) — same shared
// client fanned out over goroutines with per-request error accounting — with
// only the request count differing (500 vs 100). The kept variant also asserts
// the exact server-side request count via an atomic counter.

// TestConcurrentDomainClientSession tests concurrent session operations.
func TestConcurrentDomainClientSession(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Echo back received cookies and headers
		cookies := r.Cookies()
		for _, c := range cookies {
			http.SetCookie(w, c)
		}
		w.Header().Set("X-Received", r.Header.Get("X-Session-Header"))
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	dc, err := httpc.NewDomainDefault(server.URL)
	if err != nil {
		t.Fatalf("Failed to create domain client: %v", err)
	}
	defer func() { _ = dc.Close() }()

	const numGoroutines = 50
	const opsPerGoroutine = 20

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	// Concurrent header operations
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < opsPerGoroutine; j++ {
				// Set header
				headerKey := fmt.Sprintf("X-Session-Header-%d", id)
				headerValue := fmt.Sprintf("value-%d-%d", id, j)
				if err := dc.SetHeader(headerKey, headerValue); err != nil {
					t.Errorf("Failed to set header: %v", err)
					return
				}

				// Set cookie
				cookie := &http.Cookie{
					Name:  fmt.Sprintf("session-cookie-%d", id),
					Value: fmt.Sprintf("value-%d-%d", id, j),
				}
				if err := dc.SetCookie(cookie); err != nil {
					t.Errorf("Failed to set cookie: %v", err)
					return
				}

				// Read headers
				headers := dc.GetHeaders()
				if headers == nil {
					t.Errorf("GetHeaders returned nil")
					return
				}

				// Read cookies
				cookies := dc.GetCookies()
				_ = cookies // Just verify no panic

				// Delete header
				dc.DeleteHeader(headerKey)

				// Delete cookie
				dc.DeleteCookie(fmt.Sprintf("session-cookie-%d", id))
			}
		}(i)
	}

	wg.Wait()
}

// TestConcurrentSessionManager tests SessionManager under concurrent access.
func TestConcurrentSessionManager(t *testing.T) {
	sm, err := httpc.NewSessionManagerDefault()
	if err != nil {
		t.Fatalf("NewSessionManager error: %v", err)
	}

	const numGoroutines = 100
	const opsPerGoroutine = 50

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	// Concurrent operations on SessionManager
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < opsPerGoroutine; j++ {
				// Set header
				if err := sm.SetHeader(fmt.Sprintf("X-Header-%d", id), fmt.Sprintf("value-%d", j)); err != nil {
					t.Errorf("SetHeader failed: %v", err)
					return
				}

				// Set cookie
				cookie := &http.Cookie{
					Name:  fmt.Sprintf("cookie-%d", id),
					Value: fmt.Sprintf("value-%d-%d", id, j),
				}
				if err := sm.SetCookie(cookie); err != nil {
					t.Errorf("SetCookie failed: %v", err)
					return
				}

				// Read operations
				_ = sm.GetHeaders()
				_ = sm.GetCookies()
				_ = sm.GetCookie(fmt.Sprintf("cookie-%d", id))

				// Delete operations
				sm.DeleteHeader(fmt.Sprintf("X-Header-%d", id))
				sm.DeleteCookie(fmt.Sprintf("cookie-%d", id))
			}
		}(i)
	}

	wg.Wait()

	// Verify final state is consistent
	headers := sm.GetHeaders()
	cookies := sm.GetCookies()

	t.Logf("Final state: %d headers, %d cookies", len(headers), len(cookies))
}

// TestConcurrentSessionManagerWithCookieSecurity tests concurrent SetCookie/SetCookieSecurity operations.
// This test verifies the fix for the TOCTOU race condition where cookieSecurity was accessed outside the lock.
func TestConcurrentSessionManagerWithCookieSecurity(t *testing.T) {
	// Create session manager without security first
	sm, err := httpc.NewSessionManagerDefault()
	if err != nil {
		t.Fatalf("NewSessionManager error: %v", err)
	}

	const numGoroutines = 50
	const opsPerGoroutine = 20

	var wg sync.WaitGroup
	var successCount int64
	var securityChangeCount int64

	wg.Add(numGoroutines + 1) // +1 for the security config changer

	// One goroutine that continuously changes cookie security config
	go func() {
		defer wg.Done()
		for i := 0; i < opsPerGoroutine; i++ {
			// Alternate between nil and non-nil security config
			if i%2 == 0 {
				sm.SetCookieSecurity(nil)
			} else {
				sm.SetCookieSecurity(&validation.CookieSecurityConfig{
					RequireSecure:   false, // Use false to allow non-secure cookies in test
					RequireHttpOnly: false,
				})
			}
			atomic.AddInt64(&securityChangeCount, 1)
			time.Sleep(time.Microsecond * 10) // Small delay to allow interleaving
		}
	}()

	// Multiple goroutines that set cookies concurrently
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < opsPerGoroutine; j++ {
				cookie := &http.Cookie{
					Name:  fmt.Sprintf("cookie-%d-%d", id, j),
					Value: fmt.Sprintf("value-%d-%d", id, j),
				}
				if err := sm.SetCookie(cookie); err == nil {
					atomic.AddInt64(&successCount, 1)
				}
				// Also test SetCookies
				cookies := []*http.Cookie{
					{Name: fmt.Sprintf("batch-%d-%d", id, j), Value: "batch-value"},
				}
				_ = sm.SetCookies(cookies)
			}
		}(i)
	}

	wg.Wait()

	t.Logf("Cookie security test: %d successful SetCookie, %d security changes",
		atomic.LoadInt64(&successCount), atomic.LoadInt64(&securityChangeCount))
}

// TestConcurrentConnectionPool tests concurrent connection pool operations.
func TestConcurrentConnectionPool(t *testing.T) {
	cfg := connection.DefaultConfig()
	cfg.MaxIdleConns = 100
	cfg.MaxIdleConnsPerHost = 20

	pm, err := connection.NewPoolManager(cfg)
	if err != nil {
		t.Fatalf("Failed to create pool manager: %v", err)
	}
	defer func() { _ = pm.Close() }()

	const numGoroutines = 50
	const opsPerGoroutine = 20

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < opsPerGoroutine; j++ {
				// Concurrent metrics access (atomic)
				_ = pm.GetMetrics()

				// Concurrent transport access (read-only after creation)
				transport := pm.GetTransport()
				if transport == nil {
					t.Error("GetTransport returned nil")
					return
				}
			}
		}(i)
	}

	wg.Wait()

	metrics := pm.GetMetrics()
	t.Logf("Final pool metrics: Active=%d, Total=%d, Rejected=%d, HitRate=%.2f",
		metrics.ActiveConnections, metrics.TotalConnections,
		metrics.RejectedConnections, metrics.ConnectionHitRate)
}

// TestConcurrentDefaultClient tests concurrent access to the default client.
func TestConcurrentDefaultClient(t *testing.T) {
	var requestCount int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&requestCount, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK")) // best-effort test response
	}))
	defer server.Close()

	// The package-level default client is built from DefaultConfig, whose SSRF
	// protection blocks the loopback httptest server. Install a permissive
	// client (also exercising SetDefaultClient) so the package-level verbs
	// actually reach the server — previously every request silently failed
	// validation and the error count was only logged.
	cfg := httpc.DefaultConfig()
	cfg.Security.AllowPrivateIPs = true
	permissive, err := httpc.New(cfg)
	if err != nil {
		t.Fatalf("Failed to create permissive client: %v", err)
	}
	if err := httpc.SetDefaultClient(permissive); err != nil {
		t.Fatalf("SetDefaultClient: %v", err)
	}
	defer func() {
		_ = permissive.Close()
		_ = httpc.CloseDefaultClient() // best-effort: reset singleton for later tests
	}()

	const numGoroutines = 10
	const requestsPerGoroutine = 5

	var wg sync.WaitGroup
	var errors int64

	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < requestsPerGoroutine; j++ {
				// Package-level functions use default client
				_, err := httpc.Get(server.URL)
				if err != nil {
					atomic.AddInt64(&errors, 1)
				}
			}
		}()
	}

	wg.Wait()

	if got := atomic.LoadInt64(&errors); got != 0 {
		t.Errorf("%d concurrent package-level requests failed (SSRF misconfiguration?)", got)
	}
	if got := atomic.LoadInt64(&requestCount); got != numGoroutines*requestsPerGoroutine {
		t.Errorf("server saw %d requests, want %d", got, numGoroutines*requestsPerGoroutine)
	}
}

// TestConcurrentContextCancellation tests proper handling of concurrent context cancellations.
func TestConcurrentContextCancellation(t *testing.T) {
	var requestCount int64
	// Slow server that takes time to respond
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&requestCount, 1)
		time.Sleep(2 * time.Second)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	// DefaultConfig blocks loopback (SSRF); tests must allow the private
	// httptest server or every request silently fails validation.
	cfg := httpc.DefaultConfig()
	cfg.Security.AllowPrivateIPs = true
	client, err := httpc.New(cfg)
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	const numGoroutines = 10

	var wg sync.WaitGroup
	var cancelledCount int64
	var successCount int64
	var errorCount int64

	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			// Create context with short timeout
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()

			result, err := client.Request(ctx, "GET", server.URL)
			if err != nil {
				if ctx.Err() == context.DeadlineExceeded {
					atomic.AddInt64(&cancelledCount, 1)
				} else {
					atomic.AddInt64(&errorCount, 1)
				}
			} else {
				_ = result
				atomic.AddInt64(&successCount, 1)
			}
		}()
	}

	wg.Wait()

	// The server sleeps 2s against a 100ms client deadline, so every request
	// must surface the deadline — a silent all-success run would mean the
	// cancellation plumbing is dead.
	if got := atomic.LoadInt64(&cancelledCount); got < 1 {
		t.Errorf("cancelled requests = %d, want at least 1 (deadline must cancel against a 2s server)", got)
	}
	if got := atomic.LoadInt64(&errorCount); got != 0 {
		t.Errorf("non-deadline errors = %d, want 0", got)
	}
	if got := atomic.LoadInt64(&cancelledCount) + atomic.LoadInt64(&successCount); got != numGoroutines {
		t.Errorf("cancelled+success = %d, want %d (every goroutine must land in a known bucket)", got, numGoroutines)
	}
}

// TestRaceConditionMetricsUpdate tests for race conditions in metrics updates.
func TestRaceConditionMetricsUpdate(t *testing.T) {
	var requestCount int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&requestCount, 1)
		// Random latency to test rolling average calculation
		time.Sleep(time.Duration(1+hashString(r.URL.Path)%5) * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	// DefaultConfig blocks loopback (SSRF); tests must allow the private
	// httptest server or every request silently fails validation.
	cfg := httpc.DefaultConfig()
	cfg.Security.AllowPrivateIPs = true
	client, err := httpc.New(cfg)
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	const numGoroutines = 20
	const requestsPerGoroutine = 10

	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	var reqErrors int64
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			for j := 0; j < requestsPerGoroutine; j++ {
				// Make requests with varying URLs to exercise metrics code
				url := fmt.Sprintf("%s/path/%d/%d", server.URL, id, j)
				if _, err := client.Get(url); err != nil {
					atomic.AddInt64(&reqErrors, 1)
				}
			}
		}(i)
	}

	wg.Wait()

	if got := atomic.LoadInt64(&reqErrors); got != 0 {
		t.Errorf("%d metric-update requests failed", got)
	}
	if got := atomic.LoadInt64(&requestCount); got != numGoroutines*requestsPerGoroutine {
		t.Errorf("server saw %d requests, want %d", got, numGoroutines*requestsPerGoroutine)
	}
}

// TestConcurrentClientClose tests closing client while requests are in flight.
func TestConcurrentClientClose(t *testing.T) {
	var requestCount int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&requestCount, 1)
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	const numAttempts = 10
	var closeErrors int64
	var requestErrors int64

	var wg sync.WaitGroup
	wg.Add(numAttempts)

	for i := 0; i < numAttempts; i++ {
		go func(id int) {
			defer wg.Done()

			// DefaultConfig blocks loopback (SSRF) — without AllowPrivateIPs
			// every request dies at validation and the close never races an
			// in-flight request.
			cfg := httpc.DefaultConfig()
			cfg.Security.AllowPrivateIPs = true
			cfg.Timeouts.Request = 5 * time.Second
			client, err := httpc.New(cfg)
			if err != nil {
				atomic.AddInt64(&closeErrors, 1)
				return
			}

			// Start a request in a separate goroutine
			var reqWg sync.WaitGroup
			reqWg.Add(1)
			go func() {
				defer reqWg.Done()
				_, err := client.Get(server.URL)
				if err != nil {
					atomic.AddInt64(&requestErrors, 1)
				}
			}()

			// Close while request might be in flight
			time.Sleep(time.Duration(id%30) * time.Millisecond)
			if err := client.Close(); err != nil {
				atomic.AddInt64(&closeErrors, 1)
			}

			reqWg.Wait()
		}(i)
	}

	wg.Wait()

	// Close must always succeed, in-flight or not; request errors are legal
	// when the close lands mid-request, so only Close's own failures fail
	// the test.
	if got := atomic.LoadInt64(&closeErrors); got != 0 {
		t.Errorf("%d Close calls failed (Close must be safe during in-flight requests)", got)
	}
	if got := atomic.LoadInt64(&requestCount); got < 1 {
		t.Errorf("server saw %d requests, want at least 1", got)
	}
}

// TestConcurrentResultPool tests concurrent Result pooling operations.
func TestConcurrentResultPool(t *testing.T) {
	var requestCount int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&requestCount, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("response")) // best-effort test response
	}))
	defer server.Close()

	// DefaultConfig blocks loopback (SSRF); tests must allow the private
	// httptest server or every request silently fails validation.
	cfg := httpc.DefaultConfig()
	cfg.Security.AllowPrivateIPs = true
	client, err := httpc.New(cfg)
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	const numGoroutines = 20
	const opsPerGoroutine = 10

	var wg sync.WaitGroup
	var errors int64
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < opsPerGoroutine; j++ {
				// Get result
				result, err := client.Get(server.URL)
				if err != nil {
					atomic.AddInt64(&errors, 1)
					continue
				}

				// Access result data (concurrent read from pool)
				_ = result.StatusCode()
				_ = result.Body()
				// Access headers via Response struct field
				if result.Response != nil {
					_ = result.Response.Headers
				}

				// Release to pool
				// GC handles pool cleanup in external test packages
			}
		}()
	}

	wg.Wait()

	if got := atomic.LoadInt64(&errors); got != 0 {
		t.Errorf("%d result-pool requests failed", got)
	}
	if got := atomic.LoadInt64(&requestCount); got != numGoroutines*opsPerGoroutine {
		t.Errorf("server saw %d requests, want %d", got, numGoroutines*opsPerGoroutine)
	}
}

// TestConcurrentCookieJar tests concurrent cookie jar operations.
func TestConcurrentCookieJar(t *testing.T) {
	var requestCount int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&requestCount, 1)
		// Set cookies and echo back
		http.SetCookie(w, &http.Cookie{
			Name:  "server-cookie",
			Value: "server-value",
		})
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	// DefaultConfig blocks loopback (SSRF); cookies only round-trip if the
	// requests actually reach the server.
	cfg := httpc.DefaultConfig()
	cfg.Security.AllowPrivateIPs = true
	cfg.Connection.EnableCookies = true

	client, err := httpc.New(cfg)
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	const numGoroutines = 10
	const requestsPerGoroutine = 5

	var wg sync.WaitGroup
	var errors int64
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < requestsPerGoroutine; j++ {
				if _, err := client.Get(server.URL); err != nil {
					atomic.AddInt64(&errors, 1)
				}
			}
		}()
	}

	wg.Wait()

	if got := atomic.LoadInt64(&errors); got != 0 {
		t.Errorf("%d cookie-jar requests failed", got)
	}
	if got := atomic.LoadInt64(&requestCount); got != numGoroutines*requestsPerGoroutine {
		t.Errorf("server saw %d requests, want %d", got, numGoroutines*requestsPerGoroutine)
	}
}

// TestConcurrentRedirectHandling tests concurrent redirect handling.
func TestConcurrentRedirectHandling(t *testing.T) {
	var requestCount int64
	var redirectCount int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&requestCount, 1)
		if r.URL.Path == "/redirect" {
			atomic.AddInt64(&redirectCount, 1)
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK")) // best-effort test response
	}))
	defer server.Close()

	// DefaultConfig blocks loopback (SSRF); tests must allow the private
	// httptest server or every request silently fails validation.
	cfg := httpc.DefaultConfig()
	cfg.Security.AllowPrivateIPs = true
	client, err := httpc.New(cfg)
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	const numGoroutines = 10
	const requestsPerGoroutine = 5

	var reqErrors int64
	var badFollows int64
	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < requestsPerGoroutine; j++ {
				result, err := client.Get(server.URL + "/redirect")
				if err != nil {
					atomic.AddInt64(&reqErrors, 1)
					continue
				}
				// 302 must be followed: the body comes from /final, not the redirect hop.
				if result.StatusCode() != http.StatusOK || result.Body() != "OK" {
					atomic.AddInt64(&badFollows, 1)
				}
			}
		}()
	}

	wg.Wait()

	if got := atomic.LoadInt64(&reqErrors); got != 0 {
		t.Errorf("%d redirect requests failed", got)
	}
	if got := atomic.LoadInt64(&badFollows); got != 0 {
		t.Errorf("%d requests did not follow the 302 to the final body", got)
	}
	if got := atomic.LoadInt64(&redirectCount); got != numGoroutines*requestsPerGoroutine {
		t.Errorf("server saw %d redirect hits, want %d", got, numGoroutines*requestsPerGoroutine)
	}
}

// Helper function for deterministic pseudo-random
func hashString(s string) int {
	h := 0
	for _, c := range s {
		h = h*31 + int(c)
	}
	if h < 0 {
		h = -h
	}
	return h
}

// TestConcurrentMiddlewareExecution tests concurrent middleware execution.
func TestConcurrentMiddlewareExecution(t *testing.T) {
	var callCount int64

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cfg := httpc.DefaultConfig()
	cfg.Security.AllowPrivateIPs = true
	logCfg := httpc.DefaultLoggingConfig()
	logCfg.LogFunc = func(format string, args ...any) {
		atomic.AddInt64(&callCount, 1)
	}
	cfg.Middleware.Middlewares = []httpc.MiddlewareFunc{
		httpc.LoggingMiddleware(logCfg),
		httpc.RecoveryMiddleware(),
		httpc.HeaderMiddleware(&httpc.HeaderConfig{
			Headers: map[string]string{
				"X-Custom-Header": "test-value",
			},
		}),
	}

	client, err := httpc.New(cfg)
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	const numRequests = 50
	var wg sync.WaitGroup
	wg.Add(numRequests)

	for i := 0; i < numRequests; i++ {
		go func() {
			defer wg.Done()
			_, err := client.Get(server.URL)
			if err != nil {
				t.Errorf("Request failed: %v", err)
			}
		}()
	}

	wg.Wait()

	if callCount != numRequests {
		t.Errorf("Expected %d middleware calls, got %d", numRequests, callCount)
	}
}

// TestConcurrentMixedOperations tests concurrent mixed HTTP operations.
func TestConcurrentMixedOperations(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`)) // best-effort test response
	}))
	defer server.Close()

	cfg := httpc.DefaultConfig()
	cfg.Security.AllowPrivateIPs = true
	client, err := httpc.New(cfg)
	if err != nil {
		t.Fatalf("Failed to create client: %v", err)
	}
	defer func() { _ = client.Close() }()

	const duration = 200 * time.Millisecond
	var stop int32
	var wg sync.WaitGroup
	var requests int64
	var failures int64

	// GET requests
	wg.Add(1)
	go func() {
		defer wg.Done()
		for atomic.LoadInt32(&stop) == 0 {
			if _, err := client.Get(server.URL); err != nil { // load generator
				atomic.AddInt64(&failures, 1)
			}
			atomic.AddInt64(&requests, 1)
		}
	}()

	// POST requests
	wg.Add(1)
	go func() {
		defer wg.Done()
		for atomic.LoadInt32(&stop) == 0 {
			if _, err := client.Post(server.URL, httpc.WithJSON(map[string]string{"key": "value"})); err != nil { // load generator
				atomic.AddInt64(&failures, 1)
			}
			atomic.AddInt64(&requests, 1)
		}
	}()

	// Context requests
	wg.Add(1)
	go func() {
		defer wg.Done()
		for atomic.LoadInt32(&stop) == 0 {
			ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
			if _, err := client.Request(ctx, "GET", server.URL); err != nil { // load generator
				atomic.AddInt64(&failures, 1)
			}
			cancel()
			atomic.AddInt64(&requests, 1)
		}
	}()

	time.Sleep(duration)
	atomic.StoreInt32(&stop, 1)
	wg.Wait()

	// Mixed concurrent traffic must have produced load without any failures.
	if got := atomic.LoadInt64(&requests); got == 0 {
		t.Error("mixed operations produced no requests")
	}
	if got := atomic.LoadInt64(&failures); got != 0 {
		t.Errorf("%d mixed-operation requests failed", got)
	}
}
