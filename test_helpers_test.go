package httpc

import (
	"context"
	"crypto/tls"
	"net/http"
	"time"
)

// testConfig returns a configuration suitable for testing with localhost servers.
// SECURITY: This configuration allows private IPs and skips TLS verification.
// DO NOT use in production.
func testConfig() Config {
	return Config{
		Timeouts: TimeoutConfig{
			Request:        60 * time.Second,
			Dial:           10 * time.Second,
			TLSHandshake:   10 * time.Second,
			ResponseHeader: 30 * time.Second,
			IdleConn:       90 * time.Second,
		},
		Connection: ConnectionConfig{
			MaxIdleConns:    200,
			MaxConnsPerHost: 200,
			EnableHTTP2:     false,
			EnableCookies:   true,
		},
		Security: SecurityConfig{
			InsecureSkipVerify:  true,
			MaxResponseBodySize: 10 * 1024 * 1024,
			AllowPrivateIPs:     true,
			FollowRedirects:     true,
			MaxRedirects:        10,
			TLSConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		},
		Retry: RetryConfig{
			MaxRetries:    0,
			Delay:         100 * time.Millisecond,
			BackoffFactor: 2.0,
		},
		Middleware: MiddlewareConfig{},
		Defaults: RequestDefaults{
			UserAgent: "httpc-test/1.0",
			Headers:   make(map[string]string),
		},
	}
}

func newTestClient() (Client, error) {
	return New(testConfig())
}

// newBenchmarkClient builds the client used by the benchmarks. It is kept
// separate from newTestClient because the semantics differ where it matters:
// benchmarks measure the DEFAULT configuration's behavior (ValidateURL and
// ValidateHeaders on, InsecureSkipVerify off, HTTP/2 on, 180s request
// timeout) with only two mutations — loopback access for httptest servers
// and retries disabled so a benchmark iteration never silently repeats a
// request. testConfig() disables validation and alters timeouts, which would
// measure a different code path than production defaults.
func newBenchmarkClient() (Client, error) {
	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	config.Retry.MaxRetries = 0
	return New(config)
}

// mockRequest implements RequestMutator for testing
type mockRequest struct {
	method          string
	url             string
	headers         map[string]string
	queryParams     map[string]any
	body            any
	timeout         time.Duration
	maxRetries      int
	ctx             context.Context
	cookies         []http.Cookie
	followRedirects *bool
	maxRedirects    *int
}

func (m *mockRequest) Method() string                 { return m.method }
func (m *mockRequest) URL() string                    { return m.url }
func (m *mockRequest) Headers() map[string]string     { return m.headers }
func (m *mockRequest) QueryParams() map[string]any    { return m.queryParams }
func (m *mockRequest) Body() any                      { return m.body }
func (m *mockRequest) Timeout() time.Duration         { return m.timeout }
func (m *mockRequest) MaxRetries() int                { return m.maxRetries }
func (m *mockRequest) Context() context.Context       { return m.ctx }
func (m *mockRequest) Cookies() []http.Cookie         { return m.cookies }
func (m *mockRequest) FollowRedirects() *bool         { return m.followRedirects }
func (m *mockRequest) MaxRedirects() *int             { return m.maxRedirects }
func (m *mockRequest) SetMethod(v string)             { m.method = v }
func (m *mockRequest) SetURL(v string)                { m.url = v }
func (m *mockRequest) SetHeaders(v map[string]string) { m.headers = v }
func (m *mockRequest) SetHeader(k, v string) {
	if m.headers == nil {
		m.headers = make(map[string]string)
	}
	m.headers[k] = v
}
func (m *mockRequest) SetQueryParams(v map[string]any) { m.queryParams = v }
func (m *mockRequest) SetBody(v any)                   { m.body = v }
func (m *mockRequest) SetTimeout(v time.Duration)      { m.timeout = v }
func (m *mockRequest) SetMaxRetries(v int)             { m.maxRetries = v }
func (m *mockRequest) SetContext(v context.Context)    { m.ctx = v }
func (m *mockRequest) SetCookies(v []http.Cookie)      { m.cookies = v }
func (m *mockRequest) SetFollowRedirects(v *bool)      { m.followRedirects = v }
func (m *mockRequest) SetMaxRedirects(v *int)          { m.maxRedirects = v }
func (m *mockRequest) StreamBody() bool                { return false }
func (m *mockRequest) SetStreamBody(v bool)            {}

// mockResponse implements ResponseMutator for testing
type mockResponse struct {
	statusCode     int
	status         string
	proto          string
	headers        http.Header
	body           string
	rawBody        []byte
	contentLength  int64
	duration       time.Duration
	attempts       int
	cookies        []*http.Cookie
	redirectChain  []string
	redirectCount  int
	requestHeaders http.Header
	requestURL     string
	requestMethod  string
}

func (m *mockResponse) StatusCode() int             { return m.statusCode }
func (m *mockResponse) Status() string              { return m.status }
func (m *mockResponse) Proto() string               { return m.proto }
func (m *mockResponse) Headers() http.Header        { return m.headers }
func (m *mockResponse) Body() string                { return m.body }
func (m *mockResponse) RawBody() []byte             { return m.rawBody }
func (m *mockResponse) ContentLength() int64        { return m.contentLength }
func (m *mockResponse) Duration() time.Duration     { return m.duration }
func (m *mockResponse) Attempts() int               { return m.attempts }
func (m *mockResponse) Cookies() []*http.Cookie     { return m.cookies }
func (m *mockResponse) RedirectChain() []string     { return m.redirectChain }
func (m *mockResponse) RedirectCount() int          { return m.redirectCount }
func (m *mockResponse) RequestHeaders() http.Header { return m.requestHeaders }
func (m *mockResponse) RequestURL() string          { return m.requestURL }
func (m *mockResponse) RequestMethod() string       { return m.requestMethod }
func (m *mockResponse) SetStatusCode(v int)         { m.statusCode = v }
func (m *mockResponse) SetStatus(v string)          { m.status = v }
func (m *mockResponse) SetProto(v string)           { m.proto = v }
func (m *mockResponse) SetHeaders(v http.Header)    { m.headers = v }
func (m *mockResponse) SetHeader(k string, v ...string) {
	if m.headers == nil {
		m.headers = make(http.Header)
	}
	m.headers[k] = v
}
func (m *mockResponse) SetBody(v string)                { m.body = v }
func (m *mockResponse) SetRawBody(v []byte)             { m.rawBody = v }
func (m *mockResponse) SetContentLength(v int64)        { m.contentLength = v }
func (m *mockResponse) SetDuration(v time.Duration)     { m.duration = v }
func (m *mockResponse) SetAttempts(v int)               { m.attempts = v }
func (m *mockResponse) SetCookies(v []*http.Cookie)     { m.cookies = v }
func (m *mockResponse) SetRedirectChain(v []string)     { m.redirectChain = v }
func (m *mockResponse) SetRedirectCount(v int)          { m.redirectCount = v }
func (m *mockResponse) SetRequestHeaders(v http.Header) { m.requestHeaders = v }
func (m *mockResponse) SetRequestURL(v string)          { m.requestURL = v }
func (m *mockResponse) SetRequestMethod(v string)       { m.requestMethod = v }
