package httpc_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cybergodev/httpc"
)

// TestDomainClient_SessionCookieOrderDeterministic pins the session cookie
// ordering: prepareOptions sorts cookies by name so the Cookie header is
// byte-identical across requests — map iteration order previously made it
// random, hostile to gateways that sign or replay-check header order (and to
// golden-file tests).
func TestDomainClient_SessionCookieOrderDeterministic(t *testing.T) {
	var mu sync.Mutex
	var observed []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		observed = append(observed, r.Header.Get("Cookie"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := newTestDomain(t, server.URL)

	// Insert in non-alphabetical order.
	for _, c := range []http.Cookie{
		{Name: "zeta", Value: "z"},
		{Name: "alpha", Value: "a"},
		{Name: "mid", Value: "m"},
	} {
		if err := client.SetCookie(&c); err != nil {
			t.Fatalf("SetCookie: %v", err)
		}
	}

	for i := 0; i < 8; i++ {
		if _, err := client.Get("/"); err != nil {
			t.Fatalf("Get: %v", err)
		}
	}

	const want = "alpha=a; mid=m; zeta=z"
	for i, got := range observed {
		if got != want {
			t.Fatalf("request %d Cookie header = %q, want %q", i, got, want)
		}
	}
}

func TestNewDomainDefault(t *testing.T) {
	// NewDomainDefault is a shortcut for NewDomain(baseURL, DefaultConfig()).
	dc, err := httpc.NewDomainDefault("https://api.example.com")
	if err != nil {
		t.Fatalf("NewDomainDefault error: %v", err)
	}
	if dc == nil {
		t.Fatal("Expected non-nil DomainClienter")
	}
	defer func() { _ = dc.Close() }()

	if dc.URL() != "https://api.example.com" {
		t.Errorf("expected base URL %q, got %q", "https://api.example.com", dc.URL())
	}
	if dc.Domain() != "api.example.com" {
		t.Errorf("expected domain %q, got %q", "api.example.com", dc.Domain())
	}

	// Formerly TestDomainClient_Accessors (single non-nil assertion; URL()/
	// Domain() are asserted above).
	t.Run("Session accessor", func(t *testing.T) {
		if dc.Session() == nil {
			t.Error("Session() should not be nil")
		}
	})
}

func TestNewDomain(t *testing.T) {
	tests := []struct {
		name    string
		baseURL string
		wantErr bool
	}{
		{
			name:    "valid HTTPS URL",
			baseURL: "https://api.example.com",
			wantErr: false,
		},
		{
			name:    "valid HTTP URL",
			baseURL: "http://localhost:8080",
			wantErr: false,
		},
		{
			name:    "invalid URL - no scheme",
			baseURL: "api.example.com",
			wantErr: true,
		},
		{
			name:    "invalid URL - empty",
			baseURL: "",
			wantErr: true,
		},
		{
			name:    "invalid URL - malformed",
			baseURL: "ht!tp://invalid",
			wantErr: true,
		},
		{
			name:    "trailing slash",
			baseURL: "https://api.example.com/",
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, err := httpc.NewDomain(tt.baseURL, httpc.DefaultConfig())
			if (err != nil) != tt.wantErr {
				t.Errorf("NewDomain() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if client != nil {
				defer func() { _ = client.Close() }()
			}
		})
	}
}

func TestDomainClient_AutomaticCookieManagement(t *testing.T) {
	t.Run("relative paths", func(t *testing.T) {
		// Create test server that sets and expects cookies
		requestCount := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requestCount++

			if requestCount == 1 {
				// First request: set cookies
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc123"})
				http.SetCookie(w, &http.Cookie{Name: "token", Value: "xyz789"})
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("first")) // best-effort test response
			} else {
				// Second request: verify cookies are sent
				sessionCookie, err := r.Cookie("session")
				if err != nil || sessionCookie.Value != "abc123" {
					t.Errorf("session cookie not found or incorrect")
				}
				tokenCookie, err := r.Cookie("token")
				if err != nil || tokenCookie.Value != "xyz789" {
					t.Errorf("token cookie not found or incorrect")
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("second")) // best-effort test response
			}
		}))
		defer server.Close()

		client := newTestDomain(t, server.URL)

		// First request
		resp1, err := client.Get("/")
		if err != nil {
			t.Fatalf("First request error = %v", err)
		}
		if resp1.Body() != "first" {
			t.Errorf("First response body = %v, want 'first'", resp1.Body())
		}

		// Second request - cookies should be automatically sent
		resp2, err := client.Get("/test")
		if err != nil {
			t.Fatalf("Second request error = %v", err)
		}
		if resp2.Body() != "second" {
			t.Errorf("Second response body = %v, want 'second'", resp2.Body())
		}
	})

	// Formerly TestDomainClient_SameDomainCookiePersistence (folded here as a
	// row-merge: the same automatic-jar contract reached via a full URL on the
	// same domain instead of a relative path).
	t.Run("full URL same domain", func(t *testing.T) {
		// Test that cookies persist when using full URLs with same domain
		requestCount := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requestCount++

			if requestCount == 1 {
				// First request: set cookie
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "test123"})
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("first")) // best-effort test response
			} else {
				// Second request: verify cookie is sent
				cookie, err := r.Cookie("session")
				if err != nil || cookie.Value != "test123" {
					t.Errorf("Cookie not found or incorrect in request %d", requestCount)
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("second")) // best-effort test response
			}
		}))
		defer server.Close()

		client := newTestDomain(t, server.URL)

		// First request with relative path
		resp1, err := client.Get("/login")
		if err != nil {
			t.Fatalf("First request error = %v", err)
		}
		if resp1.Body() != "first" {
			t.Errorf("First response = %v, want 'first'", resp1.Body())
		}

		// Second request with full URL (same domain)
		resp2, err := client.Get(server.URL + "/api/data")
		if err != nil {
			t.Fatalf("Second request error = %v", err)
		}
		if resp2.Body() != "second" {
			t.Errorf("Second response = %v, want 'second'", resp2.Body())
		}
	})
}

func TestDomainClient_AutomaticHeaderManagement(t *testing.T) {
	// Create test server that checks headers
	requestCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount++

		if requestCount == 1 {
			// First request: check initial header
			if r.Header.Get("X-Custom") != "initial" {
				t.Errorf("First request missing X-Custom header")
			}
		} else {
			// Second request: check persisted header
			if r.Header.Get("X-Custom") != "initial" {
				t.Errorf("Second request missing persisted X-Custom header")
			}
			if r.Header.Get("X-New") != "added" {
				t.Errorf("Second request missing X-New header")
			}
		}

		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := newTestDomain(t, server.URL)

	// First request with initial header
	_, err := client.Get("/", httpc.WithHeader("X-Custom", "initial"))
	if err != nil {
		t.Fatalf("First request error = %v", err)
	}

	// Set persistent header
	err = client.SetHeader("X-Custom", "initial")
	if err != nil {
		t.Fatalf("SetHeader error = %v", err)
	}

	// Second request - header should be automatically sent
	_, err = client.Get("/test", httpc.WithHeader("X-New", "added"))
	if err != nil {
		t.Fatalf("Second request error = %v", err)
	}
}

func TestDomainClient_CookieOverride(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("test")
		if err != nil {
			t.Errorf("Cookie not found")
			return
		}
		_, _ = w.Write([]byte(cookie.Value)) // best-effort test response
	}))
	defer server.Close()

	client := newTestDomain(t, server.URL)

	// Set persistent cookie
	err := client.SetCookie(&http.Cookie{Name: "test", Value: "persistent"})
	if err != nil {
		t.Fatalf("SetCookie error = %v", err)
	}

	// Request with override cookie
	resp, err := client.Get("/", httpc.WithCookies([]http.Cookie{{Name: "test", Value: "override"}}))
	if err != nil {
		t.Fatalf("Request error = %v", err)
	}

	if resp.Body() != "override" {
		t.Errorf("Expected override cookie value, got %v", resp.Body())
	}
}

func TestDomainClient_HeaderOverride(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("X-Test"))) // best-effort test response
	}))
	defer server.Close()

	client := newTestDomain(t, server.URL)

	// Set persistent header
	err := client.SetHeader("X-Test", "persistent")
	if err != nil {
		t.Fatalf("SetHeader error = %v", err)
	}

	// Request with override header
	resp, err := client.Get("/", httpc.WithHeader("X-Test", "override"))
	if err != nil {
		t.Fatalf("Request error = %v", err)
	}

	if resp.Body() != "override" {
		t.Errorf("Expected override header value, got %v", resp.Body())
	}
}

// newTestDomain returns a DomainClienter bound to baseURL via TestingConfig
// (which already allows private IPs, so loopback httptest servers are
// reachable), failing t on construction error and registering Close via
// t.Cleanup. It collapses the repeated TestingConfig + NewDomain + defer
// Close boilerplate shared by the tests below.
func newTestDomain(t *testing.T, baseURL string) httpc.DomainClienter {
	t.Helper()
	client, err := httpc.NewDomain(baseURL, httpc.TestingConfig())
	if err != nil {
		t.Fatalf("NewDomain() error: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// The session-accessor CRUD tests (SetHeaders / DeleteHeader / ClearHeaders /
// SetCookies / GetCookie / DeleteCookie / ClearCookies) were removed:
// DomainClient embeds *SessionManager and these methods are 1-line delegates;
// the identical CRUD behavior is tested directly in session_test.go, and the
// compile-time `var _ DomainClienter` assertion (domain_client.go) guarantees
// the method set stays wired. The InvalidHeaderValidation /
// InvalidCookieValidation variants (formerly below) were removed for the same
// reason — validation is SessionManager's, tested in session_test.go.

func TestDomainClient_PathHandling(t *testing.T) {
	tests := []struct {
		name     string
		baseURL  string
		path     string
		wantPath string
	}{
		{
			name:     "root path",
			baseURL:  "https://api.example.com",
			path:     "/",
			wantPath: "/",
		},
		{
			name:     "path with leading slash",
			baseURL:  "https://api.example.com",
			path:     "/users",
			wantPath: "/users",
		},
		{
			name:     "path without leading slash",
			baseURL:  "https://api.example.com",
			path:     "users",
			wantPath: "/users",
		},
		{
			name:     "empty path",
			baseURL:  "https://api.example.com",
			path:     "",
			wantPath: "/",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != tt.wantPath {
					t.Errorf("Path = %v, want %v", r.URL.Path, tt.wantPath)
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()

			client := newTestDomain(t, server.URL)

			_, err := client.Get(tt.path)
			if err != nil {
				t.Fatalf("Get() error = %v", err)
			}
		})
	}
}

func TestDomainClient_FullURLHandling(t *testing.T) {
	// Create two test servers to simulate same domain and different domain
	sameDomainServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("same-domain")) // best-effort test response
	}))
	defer sameDomainServer.Close()

	differentDomainServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("different-domain")) // best-effort test response
	}))
	defer differentDomainServer.Close()

	client := newTestDomain(t, sameDomainServer.URL)

	tests := []struct {
		name     string
		path     string
		wantBody string
	}{
		{
			name:     "relative path without slash",
			path:     "aa.html",
			wantBody: "same-domain",
		},
		{
			name:     "relative path with slash",
			path:     "/aa.html",
			wantBody: "same-domain",
		},
		{
			name:     "full URL same domain",
			path:     sameDomainServer.URL + "/aa.html",
			wantBody: "same-domain",
		},
		{
			name:     "full URL different domain",
			path:     differentDomainServer.URL + "/test",
			wantBody: "different-domain",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, err := client.Get(tt.path)
			if err != nil {
				t.Fatalf("Get() error = %v", err)
			}
			if resp.Body() != tt.wantBody {
				t.Errorf("Body = %v, want %v", resp.Body(), tt.wantBody)
			}
		})
	}
}

// (TestDomainClient_SameDomainCookiePersistence was folded into
// TestDomainClient_AutomaticCookieManagement/"full URL same domain" above.)

func TestDomainClient_HTTPMethods(t *testing.T) {
	methods := []struct {
		name   string
		method string
		do     func(httpc.DomainClienter, string) (*httpc.Result, error)
	}{
		{"Put", "PUT", func(dc httpc.DomainClienter, path string) (*httpc.Result, error) { return dc.Put(path) }},
		{"Patch", "PATCH", func(dc httpc.DomainClienter, path string) (*httpc.Result, error) { return dc.Patch(path) }},
		{"Delete", "DELETE", func(dc httpc.DomainClienter, path string) (*httpc.Result, error) { return dc.Delete(path) }},
		{"Head", "HEAD", func(dc httpc.DomainClienter, path string) (*httpc.Result, error) { return dc.Head(path) }},
		{"Options", "OPTIONS", func(dc httpc.DomainClienter, path string) (*httpc.Result, error) { return dc.Options(path) }},
	}

	for _, tt := range methods {
		t.Run(tt.name, func(t *testing.T) {
			received := ""
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				received = r.Method
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()

			client := newTestDomain(t, server.URL)

			resp, err := tt.do(client, "/resource")
			if err != nil {
				t.Fatalf("%s error = %v", tt.name, err)
			}
			if resp == nil {
				t.Fatalf("%s returned nil", tt.name)
			}
			if received != tt.method {
				t.Errorf("Server received method %q, want %q", received, tt.method)
			}
		})
	}
}

func TestDomainClient_ConcurrentAccess(t *testing.T) {
	var optInvocations atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := newTestDomain(t, server.URL)

	// Set initial state
	err := client.SetHeader("X-Test", "value")
	if err != nil {
		t.Fatalf("SetHeader error = %v", err)
	}
	err = client.SetCookie(&http.Cookie{Name: "test", Value: "value"})
	if err != nil {
		t.Fatalf("SetCookie error = %v", err)
	}

	// A custom option must run exactly once per request even through the
	// DomainClient session-capture path (no more double execution).
	countOnce := httpc.RequestOptionFunc(func(req httpc.RequestMutator) error {
		optInvocations.Add(1)
		return nil
	})

	// Concurrent reads and writes. The goroutine bodies are a data-race probe
	// under -race, but their failures must still be reported in normal runs
	// (formerly discarded silently).
	var ops int64
	var failed int64
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if _, err := client.Get("/", countOnce); err != nil {
				atomic.AddInt64(&failed, 1)
			}
			if err := client.SetHeader("X-Concurrent", "test"); err != nil {
				atomic.AddInt64(&failed, 1)
			}
			client.GetHeaders()
			if err := client.SetCookie(&http.Cookie{Name: "concurrent", Value: "test"}); err != nil {
				atomic.AddInt64(&failed, 1)
			}
			client.GetCookies()
			atomic.AddInt64(&ops, 5)
		}(i)
	}
	wg.Wait()

	if got := atomic.LoadInt64(&failed); got != 0 {
		t.Errorf("%d concurrent operations failed", got)
	}
	if got := atomic.LoadInt64(&ops); got != 50 {
		t.Errorf("completed %d operations, want 50", got)
	}

	// Each of the 10 requests carries the custom option exactly once — the
	// session-capture pass must not re-execute user options.
	if got := optInvocations.Load(); got != 10 {
		t.Errorf("custom option ran %d times across 10 requests, want 10", got)
	}
}

// (InvalidHeaderValidation / InvalidCookieValidation removed with the other
// session-accessor passthrough tests — see the note below.)

// TestDomainClient_AutoPersist consolidates the former AutoPersist family
// (RequestOptions / WithFullURL / MultipleCookies / HeaderMap / Override —
// five tests with identical scaffold, differing only in the options payload
// and URL form): artifacts passed via request options are captured into the
// session and re-sent on subsequent requests, and newer options override
// previously persisted values.
func TestDomainClient_AutoPersist(t *testing.T) {
	tests := []struct {
		name     string
		requests []struct {
			path string // relative path, or a full URL for the full-URL rows
			opts []httpc.RequestOption
		}
		// wantSnapshots[i] is the cookie/header snapshot the server must
		// observe on requests[i].
		wantSnapshots []map[string]string // merged cookie ("cookie:name") + header ("header:name") values
	}{
		{
			name: "single cookie and header persist",
			requests: []struct {
				path string
				opts []httpc.RequestOption
			}{
				{"/first", []httpc.RequestOption{
					httpc.WithCookies([]http.Cookie{{Name: "c", Value: "v1"}}),
					httpc.WithHeader("X-H", "h1"),
				}},
				{"/second", nil},
			},
			wantSnapshots: []map[string]string{
				{"cookie:c": "v1", "header:X-H": "h1"},
				{"cookie:c": "v1", "header:X-H": "h1"},
			},
		},
		{
			name: "persists across full-URL and relative requests",
			requests: []struct {
				path string
				opts []httpc.RequestOption
			}{
				{"/first", []httpc.RequestOption{
					httpc.WithCookies([]http.Cookie{{Name: "c", Value: "v"}}),
					httpc.WithHeader("X-H", "h"),
				}},
				{"FULLURL:/second", nil}, // replaced with the server URL in the loop
				{"/third", nil},
			},
			wantSnapshots: []map[string]string{
				{"cookie:c": "v", "header:X-H": "h"},
				{"cookie:c": "v", "header:X-H": "h"},
				{"cookie:c": "v", "header:X-H": "h"},
			},
		},
		{
			name: "multiple cookies persist",
			requests: []struct {
				path string
				opts []httpc.RequestOption
			}{
				{"/first", []httpc.RequestOption{
					httpc.WithCookies([]http.Cookie{
						{Name: "c1", Value: "v1"},
						{Name: "c2", Value: "v2"},
						{Name: "c3", Value: "v3"},
					}),
				}},
				{"/second", nil},
			},
			wantSnapshots: []map[string]string{
				{"cookie:c1": "v1", "cookie:c2": "v2", "cookie:c3": "v3"},
				{"cookie:c1": "v1", "cookie:c2": "v2", "cookie:c3": "v3"},
			},
		},
		{
			name: "header map persists",
			requests: []struct {
				path string
				opts []httpc.RequestOption
			}{
				{"/first", []httpc.RequestOption{
					httpc.WithHeaderMap(map[string]string{
						"X-H1": "v1", "X-H2": "v2", "X-H3": "v3",
					}),
				}},
				{"/second", nil},
			},
			wantSnapshots: []map[string]string{
				{"header:X-H1": "v1", "header:X-H2": "v2", "header:X-H3": "v3"},
				{"header:X-H1": "v1", "header:X-H2": "v2", "header:X-H3": "v3"},
			},
		},
		{
			name: "new options override persisted values",
			requests: []struct {
				path string
				opts []httpc.RequestOption
			}{
				{"/first", []httpc.RequestOption{
					httpc.WithCookies([]http.Cookie{{Name: "c", Value: "v1"}}),
					httpc.WithHeader("X-H", "h1"),
				}},
				{"/second", []httpc.RequestOption{
					httpc.WithCookies([]http.Cookie{{Name: "c", Value: "v2"}}),
					httpc.WithHeader("X-H", "h2"),
				}},
				{"/third", nil},
			},
			wantSnapshots: []map[string]string{
				{"cookie:c": "v1", "header:X-H": "h1"},
				{"cookie:c": "v2", "header:X-H": "h2"},
				{"cookie:c": "v2", "header:X-H": "h2"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The handler records a cookie/header snapshot per request.
			var mu sync.Mutex
			var snapshots []map[string]string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				snap := make(map[string]string, 4)
				for _, c := range r.Cookies() {
					snap["cookie:"+c.Name] = c.Value
				}
				for name, vals := range r.Header {
					if len(vals) > 0 {
						snap["header:"+name] = vals[0]
					}
				}
				mu.Lock()
				snapshots = append(snapshots, snap)
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
			}))
			defer server.Close()

			client := newTestDomain(t, server.URL)

			for i, req := range tt.requests {
				path := req.path
				if after, ok := strings.CutPrefix(path, "FULLURL:"); ok {
					path = server.URL + after
				}
				if _, err := client.Get(path, req.opts...); err != nil {
					t.Fatalf("request %d (%s) error = %v", i+1, path, err)
				}
			}

			mu.Lock()
			defer mu.Unlock()
			if len(snapshots) != len(tt.wantSnapshots) {
				t.Fatalf("server saw %d requests, want %d", len(snapshots), len(tt.wantSnapshots))
			}
			for i, want := range tt.wantSnapshots {
				got := snapshots[i]
				for key, wantVal := range want {
					if gotVal, ok := got[key]; !ok || gotVal != wantVal {
						t.Errorf("request %d: %s = %q, want %q", i+1, key, gotVal, wantVal)
					}
				}
			}
		})
	}
}

func TestDomainClient_RealWorldScenario(t *testing.T) {
	// Simulate a real-world scenario with login and subsequent API calls
	loginCalled := false
	apiCalled := false

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/login") {
			loginCalled = true
			// Set session cookie
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "secret123"})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"token":"abc123"}`)) // best-effort test response
		} else if strings.HasSuffix(r.URL.Path, "/api/data") {
			apiCalled = true
			// Verify session cookie is present
			cookie, err := r.Cookie("session")
			if err != nil || cookie.Value != "secret123" {
				t.Error("Session cookie not found in API request")
			}
			// Verify auth header is present
			if r.Header.Get("Authorization") != "Bearer abc123" {
				t.Error("Authorization header not found in API request")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":"success"}`)) // best-effort test response
		}
	}))
	defer server.Close()

	client := newTestDomain(t, server.URL)

	// Step 1: Login
	loginResp, err := client.Post("/login", httpc.WithJSON(map[string]string{
		"username": "test",
		"password": "pass",
	}))
	if err != nil {
		t.Fatalf("Login error = %v", err)
	}

	// Step 2: Extract token and set as persistent header
	var loginData map[string]string
	if err := loginResp.Unmarshal(&loginData); err != nil {
		t.Fatalf("JSON parse error = %v", err)
	}
	err = client.SetHeader("Authorization", "Bearer "+loginData["token"])
	if err != nil {
		t.Fatalf("SetHeader error = %v", err)
	}

	// Step 3: Make API call (cookies and headers should be automatically sent)
	apiResp, err := client.Get("/api/data")
	if err != nil {
		t.Fatalf("API call error = %v", err)
	}

	if !strings.Contains(apiResp.Body(), "success") {
		t.Errorf("Expected success response, got %v", apiResp.Body())
	}

	if !loginCalled || !apiCalled {
		t.Error("Expected both login and API endpoints to be called")
	}
}

// ============================================================================
// DOWNLOAD TESTS - File downloads with domain-specific automatic state management
// Basic download, resume, overwrite, and progress are tested in download_test.go.
// These tests focus on DomainClient-specific auto-header/cookie behavior.
// ============================================================================

// TestDomainClient_Download pins the DomainClient Download surface (merged
// from the former _WithAutoHeaders, _WithAutoCookies, _FullURL, and
// _WithPathOptions — identical content/tmpFile scaffolds): session headers
// and cookies ride along, a full URL overrides the base, and relative paths
// join the base.
func TestDomainClient_Download(t *testing.T) {
	const content = "domain-download-content"

	// Each fixture builds its own server(s) and returns the client plus the
	// path to download (a relative path or a full URL, per the row's contract).
	type setup func(t *testing.T, hit *bool) (httpc.DomainClienter, string)

	tests := []struct {
		name  string
		setup setup
	}{
		{
			name: "auto headers ride along",
			setup: func(t *testing.T, hit *bool) (httpc.DomainClienter, string) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					*hit = true
					if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
						t.Errorf("Authorization = %q, want the session header", got)
					}
					if got := r.Header.Get("X-Custom"); got != "test-value" {
						t.Errorf("X-Custom = %q, want the session header", got)
					}
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(content))
				}))
				t.Cleanup(srv.Close)

				client := newTestDomain(t, srv.URL)
				for _, h := range [][2]string{{"Authorization", "Bearer test-token"}, {"X-Custom", "test-value"}} {
					if err := client.SetHeader(h[0], h[1]); err != nil {
						t.Fatalf("SetHeader(%s) error = %v", h[0], err)
					}
				}
				return client, "/file.txt"
			},
		},
		{
			name: "auto cookies ride along",
			setup: func(t *testing.T, hit *bool) (httpc.DomainClienter, string) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					*hit = true
					cookie, err := r.Cookie("session")
					if err != nil {
						t.Errorf("Expected session cookie, got error = %v", err)
					} else if cookie.Value != "test-session-value" {
						t.Errorf("cookie value = %q, want test-session-value", cookie.Value)
					}
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(content))
				}))
				t.Cleanup(srv.Close)

				client := newTestDomain(t, srv.URL)
				if err := client.SetCookie(&http.Cookie{Name: "session", Value: "test-session-value"}); err != nil {
					t.Fatalf("SetCookie error = %v", err)
				}
				return client, "/file.txt"
			},
		},
		{
			name: "full URL overrides the base",
			setup: func(t *testing.T, hit *bool) (httpc.DomainClienter, string) {
				base := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					t.Error("base server must not be called for a full URL")
					w.WriteHeader(http.StatusInternalServerError)
				}))
				t.Cleanup(base.Close)

				target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					*hit = true
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(content))
				}))
				t.Cleanup(target.Close)

				return newTestDomain(t, base.URL), target.URL + "/file.txt"
			},
		},
		{
			name: "relative path joins the base",
			setup: func(t *testing.T, hit *bool) (httpc.DomainClienter, string) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					*hit = true
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(content))
				}))
				t.Cleanup(srv.Close)
				return newTestDomain(t, srv.URL), "/files/doc.pdf"
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hit := false
			client, path := tt.setup(t, &hit)

			tmpFile := filepath.Join(t.TempDir(), "download_"+strings.ReplaceAll(tt.name, " ", "_")+".txt")

			result, err := client.Download(context.Background(), path, &httpc.DownloadConfig{FilePath: tmpFile})
			if err != nil {
				t.Fatalf("Download error = %v", err)
			}
			if result.StatusCode != http.StatusOK {
				t.Errorf("status = %d, want 200", result.StatusCode)
			}
			if !hit {
				t.Error("target server was never called")
			}

			data, err := os.ReadFile(tmpFile)
			if err != nil {
				t.Fatalf("read downloaded file: %v", err)
			}
			if string(data) != content {
				t.Errorf("file content mismatch: got %q", data)
			}
		})
	}
}

// ----------------------------------------------------------------------------
// Accessor Tests
// ----------------------------------------------------------------------------

// (TestDomainClient_Accessors — a single non-nil Session() assertion — was
// folded into TestNewDomainDefault/"Session accessor" above.)

// ----------------------------------------------------------------------------
// buildURL edge cases
// ----------------------------------------------------------------------------

func TestDomainClient_BuildURL(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cfg := httpc.DefaultConfig()
	cfg.Security.AllowPrivateIPs = true
	dc, err := httpc.NewDomain(server.URL, cfg)
	if err != nil {
		t.Fatalf("NewDomain failed: %v", err)
	}
	defer func() { _ = dc.Close() }()

	t.Run("empty path returns base URL", func(t *testing.T) {
		dc2, _ := httpc.NewDomain(server.URL+"/api", cfg)
		defer func() { _ = dc2.Close() }()
		// Empty path should return base URL with /api
		resp, err := dc2.Get("")
		if err != nil {
			t.Fatalf("empty path request failed: %v", err)
		}
		if resp.StatusCode() != 200 {
			t.Errorf("Expected 200, got %d", resp.StatusCode())
		}
	})

	t.Run("path with query string", func(t *testing.T) {
		sawQuery := false
		qs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawQuery = r.URL.Query().Get("q") == "test"
			w.WriteHeader(http.StatusOK)
		}))
		defer qs.Close()

		dc2, _ := httpc.NewDomain(qs.URL, cfg)
		defer func() { _ = dc2.Close() }()

		resp, err := dc2.Get("/search?q=test")
		if err != nil {
			t.Fatalf("query path request failed: %v", err)
		}
		if !sawQuery {
			t.Error("query string not preserved")
		}
		_ = resp
	})

	t.Run("path traversal to sibling blocked", func(t *testing.T) {
		dc2, err := httpc.NewDomain(server.URL+"/api", cfg)
		if err != nil {
			t.Fatalf("NewDomain failed: %v", err)
		}
		defer func() { _ = dc2.Close() }()

		// "../apix" via stdpath.Join("/api", "../apix") = "/apix"
		// Old check: HasPrefix("/apix", "/api") = true -> ALLOWED (bug!)
		// New check: "/apix" != "/api" && !HasPrefix("/apix", "/api/") -> blocked
		_, err = dc2.Get("../apix")
		if err == nil {
			t.Error("expected error for path traversal to sibling '/apix', got nil")
		}
	})

	t.Run("valid subpath allowed", func(t *testing.T) {
		dc2, err := httpc.NewDomain(server.URL+"/api", cfg)
		if err != nil {
			t.Fatalf("NewDomain failed: %v", err)
		}
		defer func() { _ = dc2.Close() }()

		resp, err := dc2.Get("/v1/users")
		if err != nil {
			t.Fatalf("valid subpath should succeed: %v", err)
		}
		_ = resp
	})

	// The following subtests cover buildURL branches left cold by the cases
	// above: request-path trailing-slash restoration, base+path query merging,
	// fragment handling, and the invalid-path parse error.

	t.Run("request trailing slash preserved", func(t *testing.T) {
		var gotPath string
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			w.WriteHeader(http.StatusOK)
		}))
		defer ts.Close()

		dc2, _ := httpc.NewDomain(ts.URL+"/api", cfg)
		defer func() { _ = dc2.Close() }()

		if _, err := dc2.Get("sub/"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotPath != "/api/sub/" {
			t.Errorf("expected trailing slash restored to %q, got path %q", "/api/sub/", gotPath)
		}
	})

	t.Run("base and path query params merged", func(t *testing.T) {
		var gotQuery string
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotQuery = r.URL.RawQuery
			w.WriteHeader(http.StatusOK)
		}))
		defer ts.Close()

		// Base URL carries its own query; the request adds more. Root base path
		// keeps the buildURL escape-check dormant so the merge branch is reached.
		dc2, _ := httpc.NewDomain(ts.URL+"/?a=1", cfg)
		defer func() { _ = dc2.Close() }()

		if _, err := dc2.Get("/p?b=2"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotQuery != "a=1&b=2" {
			t.Errorf("expected merged query %q, got %q", "a=1&b=2", gotQuery)
		}
	})

	t.Run("fragment handled without error", func(t *testing.T) {
		// Fragments are stripped by the HTTP client before sending, so they are
		// not observable server-side; this case exists to execute buildURL's
		// fragment branch and confirm no error.
		dc2, _ := httpc.NewDomain(server.URL+"/api", cfg)
		defer func() { _ = dc2.Close() }()

		if _, err := dc2.Get("/v1/users#section"); err != nil {
			t.Errorf("fragment path should not error: %v", err)
		}
	})

	t.Run("invalid path rejected", func(t *testing.T) {
		dc2, _ := httpc.NewDomain(server.URL+"/api", cfg)
		defer func() { _ = dc2.Close() }()

		_, err := dc2.Get("%zz") // invalid percent-encoding -> url.Parse error
		if err == nil || !strings.Contains(err.Error(), "invalid path") {
			t.Errorf("expected 'invalid path' error, got %v", err)
		}
	})

	// NOTE: buildURL's "preserve base trailing slash when request path is empty"
	// branch (domain_client.go:293) is intentionally not covered: the path-traversal
	// escape check at :285 runs first and rejects any non-root base ending in "/"
	// before :293 can execute, making the branch unreachable in practice.
}
func TestDomainClient_NilReceiver(t *testing.T) {
	var dc *httpc.DomainClient

	t.Run("URL returns empty", func(t *testing.T) {
		if dc.URL() != "" {
			t.Errorf("nil URL() = %q, want empty", dc.URL())
		}
	})

	t.Run("Domain returns empty", func(t *testing.T) {
		if dc.Domain() != "" {
			t.Errorf("nil Domain() = %q, want empty", dc.Domain())
		}
	})

	t.Run("Session returns nil", func(t *testing.T) {
		if dc.Session() != nil {
			t.Error("nil Session() should be nil")
		}
	})

	t.Run("Close returns nil", func(t *testing.T) {
		if err := dc.Close(); err != nil {
			t.Errorf("nil Close() = %v, want nil", err)
		}
	})

	t.Run("Request returns error", func(t *testing.T) {
		_, err := dc.Request(context.Background(), "GET", "/test")
		if err == nil {
			t.Error("nil Request() should return error")
		}
	})

	t.Run("Download returns error", func(t *testing.T) {
		_, err := dc.Download(context.Background(), "/test", &httpc.DownloadConfig{FilePath: "test"})
		if err == nil {
			t.Error("nil Download() should return error")
		}
	})
}

// TestDomainClient_UninitializedFields verifies that a DomainClient with nil
// internal fields (but non-nil pointer) is rejected by checkInit.
func TestDomainClient_UninitializedFields(t *testing.T) {
	// Construct a DomainClient with nil client and SessionManager.
	// Only possible via zero-value struct literal since SessionManager is exported.
	dc := &httpc.DomainClient{}

	_, err := dc.Request(context.Background(), "GET", "/test")
	if err == nil {
		t.Error("expected error for uninitialized DomainClient Request")
	}
}

// TestDomainClient_CrossOriginSessionIsolation verifies session state scoped
// to the base host is neither sent to nor captured from a request targeting
// a different host via an absolute URL.
func TestDomainClient_CrossOriginSessionIsolation(t *testing.T) {
	var baseCookies []*http.Cookie
	base := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		baseCookies = r.Cookies() // sequential requests: no lock needed
		w.Header().Set("Set-Cookie", "session=basecookie; Path=/")
		_, _ = w.Write([]byte("base"))
	}))
	defer base.Close()

	var foreignAuth string
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		foreignAuth = r.Header.Get("Authorization")
		w.Header().Set("Set-Cookie", "foreign=leaked; Path=/")
		_, _ = w.Write([]byte("foreign"))
	}))
	defer foreign.Close()

	cfg := httpc.DefaultConfig()
	cfg.Security.AllowPrivateIPs = true // httptest servers listen on 127.0.0.1
	dc, err := httpc.NewDomain(base.URL, cfg)
	if err != nil {
		t.Fatalf("NewDomain() error: %v", err)
	}
	defer func() { _ = dc.Close() }()

	// Establish session state on the base host.
	if err := dc.SetHeader("Authorization", "Bearer secret-token"); err != nil {
		t.Fatalf("SetHeader() error: %v", err)
	}
	if _, err := dc.Get("/"); err != nil {
		t.Fatalf("base Get() error: %v", err)
	}

	// Cross-origin request: absolute URL to a different hostname (localhost
	// resolves to the same loopback, but is a distinct origin for both the
	// session gate and cookie matching).
	foreignURL := strings.Replace(foreign.URL, "127.0.0.1", "localhost", 1)
	if _, err := dc.Get(foreignURL + "/x"); err != nil {
		t.Fatalf("foreign Get() error: %v", err)
	}
	if foreignAuth != "" {
		t.Errorf("Authorization header leaked to foreign host: %q", foreignAuth)
	}

	// Foreign Set-Cookie must not have been captured into the session (the
	// session is the DomainClient's single cookie store, and the origin gate
	// kept this capture out of it entirely).
	if _, err := dc.Get("/"); err != nil {
		t.Fatalf("base Get() #2 error: %v", err)
	}
	for _, c := range baseCookies {
		if c.Name == "foreign" {
			t.Errorf("foreign cookie captured into base session: %+v", c)
		}
	}
	found := false
	for _, c := range baseCookies {
		if c.Name == "session" {
			found = true
		}
	}
	if !found {
		t.Errorf("base session cookie missing on second request: %+v", baseCookies)
	}

	// Same hostname, different port is still a different origin for session
	// headers. (Cookies are exempt: the shared engine jar is port-agnostic by
	// cookie-spec design, so this request runs after the cookie assertions.)
	foreignAuth = ""
	if _, err := dc.Get(foreign.URL + "/x"); err != nil {
		t.Fatalf("foreign Get() (same host, different port) error: %v", err)
	}
	if foreignAuth != "" {
		t.Errorf("Authorization header leaked to same-host/different-port origin: %q", foreignAuth)
	}
}

// TestDomainClient_RedirectCookieCaptureGate pins the final-URL capture gate:
// the origin gate in Request/Download checks the INITIAL URL, but a
// base-origin request can be redirected to a third-party origin. The final
// hop's Set-Cookie must not be captured into the session, from where it would
// be replayed to the base origin on the next request (a session-fixation
// vector). Request headers need no equivalent gate: net/http strips
// Authorization/Cookie on cross-origin redirects.
func TestDomainClient_RedirectCookieCaptureGate(t *testing.T) {
	var baseSawEvilCookie bool
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "evil=foreigncookie; Path=/")
		_, _ = w.Write([]byte("foreign"))
	}))
	defer foreign.Close()

	base := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect-out":
			http.Redirect(w, r, foreign.URL+"/set", http.StatusFound)
		case "/redirect-in":
			// Same-origin redirect: /redirect-in → /set-on-base.
			http.Redirect(w, r, "/set-on-base", http.StatusFound)
		case "/set-on-base":
			w.Header().Set("Set-Cookie", "basecookie=captured; Path=/")
			_, _ = w.Write([]byte("set"))
		default:
			for _, c := range r.Cookies() {
				if c.Name == "evil" {
					baseSawEvilCookie = true
				}
			}
			_, _ = w.Write([]byte("probe"))
		}
	}))
	defer base.Close()

	cfg := httpc.DefaultConfig()
	cfg.Security.AllowPrivateIPs = true // httptest servers listen on 127.0.0.1
	dc, err := httpc.NewDomain(base.URL, cfg)
	if err != nil {
		t.Fatalf("NewDomain() error: %v", err)
	}
	defer func() { _ = dc.Close() }()

	// Follows base → foreign redirect; the foreign Set-Cookie must NOT enter
	// the session even though the request started on the base origin.
	if _, err := dc.Get("/redirect-out"); err != nil {
		t.Fatalf("Get(redirect-out) error: %v", err)
	}
	if got := dc.GetCookie("evil"); got != nil {
		t.Errorf("cross-origin redirect Set-Cookie captured into session: %+v", got)
	}
	if _, err := dc.Get("/probe"); err != nil {
		t.Fatalf("Get(probe) error: %v", err)
	}
	if baseSawEvilCookie {
		t.Error("cross-origin redirect Set-Cookie was replayed to the base origin")
	}

	// Control: a same-origin redirect's Set-Cookie is still captured.
	if _, err := dc.Get("/redirect-in"); err != nil {
		t.Fatalf("Get(redirect-in) error: %v", err)
	}
	if got := dc.GetCookie("basecookie"); got == nil || got.Value != "captured" {
		t.Errorf("same-origin redirect Set-Cookie not captured: %+v", got)
	}
}
