package engine

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cybergodev/httpc/internal/connection"
	"github.com/cybergodev/httpc/internal/types"
)

// ============================================================================
// CloseWithDrain / in-flight accounting (client.go)
// ============================================================================

// gatedTransport is a transportManager whose RoundTrip blocks until release —
// tests control exactly when an in-flight request finishes.
type gatedTransport struct {
	mu          sync.Mutex
	calls       int
	entered     chan struct{}
	release     chan struct{}
	enteredOnce sync.Once
	releaseOnce sync.Once
}

func newGatedTransport() *gatedTransport {
	return &gatedTransport{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (g *gatedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	g.mu.Lock()
	g.calls++
	g.mu.Unlock()
	g.enteredOnce.Do(func() { close(g.entered) })
	select {
	case <-g.release:
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("ok")),
	}, nil
}

func (g *gatedTransport) SetRedirectPolicy(ctx context.Context, followRedirects bool, maxRedirects int) (context.Context, *redirectSettings) {
	return ctx, nil
}

func (g *gatedTransport) Close() error { return nil }

func (g *gatedTransport) letThrough() { g.releaseOnce.Do(func() { close(g.release) }) }

func (g *gatedTransport) waitEntered(timeout time.Duration) bool {
	select {
	case <-g.entered:
		return true
	case <-time.After(timeout):
		return false
	}
}

// panicTransport implements transportManager with a panicking RoundTrip.
type panicTransport struct{}

func (p panicTransport) RoundTrip(*http.Request) (*http.Response, error) {
	panic("transport exploded mid-flight")
}

func (p panicTransport) SetRedirectPolicy(ctx context.Context, followRedirects bool, maxRedirects int) (context.Context, *redirectSettings) {
	return ctx, nil
}

func (p panicTransport) Close() error { return nil }

// freshResponseTransport implements transportManager returning a NEW response
// per RoundTrip: mockTransport hands every caller the SAME response object,
// so concurrent requests would share one body reader — a data race in the
// fixture, not the engine. The race test must not supply that hazard itself.
type freshResponseTransport struct {
	mu    sync.Mutex
	calls int
}

func (f *freshResponseTransport) RoundTrip(*http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader("ok")),
	}, nil
}

func (f *freshResponseTransport) SetRedirectPolicy(ctx context.Context, followRedirects bool, maxRedirects int) (context.Context, *redirectSettings) {
	return ctx, nil
}

func (f *freshResponseTransport) Close() error { return nil }

// newDrainTestClient builds an engine client around a custom transport.
func newDrainTestClient(t *testing.T, tm transportManager) *Client {
	t.Helper()
	cfg := &Config{
		Timeout:    30 * time.Second,
		MaxRetries: 0,
		UserAgent:  "test/1.0",
		Connection: connection.Config{AllowPrivateIPs: true},
	}
	client, err := NewClient(cfg, func(opts *clientOptions) { opts.customTransport = tm })
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

// streamOption switches the request onto the streaming response path.
func streamOption(r types.RequestMutator) error {
	r.(*Request).SetStreamBody(true)
	return nil
}

// TestClientCloseDoesNotDrain pins the Close contract: it returns immediately
// while a request is still in flight, and later requests fail with
// ErrClientClosed.
func TestClientCloseDoesNotDrain(t *testing.T) {
	gt := newGatedTransport()
	client := newDrainTestClient(t, gt)
	defer func() {
		gt.letThrough()
		_ = client.Close()
	}()

	reqDone := make(chan error, 1)
	go func() {
		_, err := client.Request(backgroundCtx, "GET", "https://example.com")
		reqDone <- err
	}()
	if !gt.waitEntered(2 * time.Second) {
		t.Fatal("request never reached the transport")
	}

	closeReturned := make(chan struct{})
	go func() {
		_ = client.Close()
		close(closeReturned)
	}()
	select {
	case <-closeReturned:
	case <-time.After(2 * time.Second):
		t.Fatal("Close must not wait for in-flight requests")
	}

	if _, err := client.Request(backgroundCtx, "GET", "https://example.com"); !errors.Is(err, ErrClientClosed) {
		t.Errorf("Request after Close = %v, want ErrClientClosed", err)
	}

	gt.letThrough()
	select {
	case err := <-reqDone:
		if err != nil {
			t.Errorf("in-flight request failed after gate release: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight request did not finish after gate release")
	}
}

// TestClientCloseWithDrainWaitsForBufferedInFlight covers the buffered path:
// the drain returns only after the in-flight request completes.
func TestClientCloseWithDrainWaitsForBufferedInFlight(t *testing.T) {
	gt := newGatedTransport()
	client := newDrainTestClient(t, gt)
	defer func() { gt.letThrough() }()

	reqDone := make(chan error, 1)
	go func() {
		_, err := client.Request(backgroundCtx, "GET", "https://example.com")
		reqDone <- err
	}()
	if !gt.waitEntered(2 * time.Second) {
		t.Fatal("request never reached the transport")
	}

	drainDone := make(chan struct{})
	go func() {
		_ = client.CloseWithDrain(context.Background())
		close(drainDone)
	}()
	select {
	case <-drainDone:
		t.Fatal("CloseWithDrain returned while a request was in flight")
	case <-time.After(100 * time.Millisecond):
	}

	gt.letThrough()
	select {
	case <-drainDone:
	case <-time.After(2 * time.Second):
		t.Fatal("CloseWithDrain did not return after the in-flight request finished")
	}
	select {
	case err := <-reqDone:
		if err != nil {
			t.Errorf("request failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("request did not finish")
	}
	if !client.IsClosed() {
		t.Error("client must be closed after CloseWithDrain")
	}
	if got := client.inFlight.Load(); got != 0 {
		t.Errorf("inFlight = %d, want 0", got)
	}
}

// TestClientCloseWithDrainContextDeadline pins that ctx bounds only the wait:
// CloseWithDrain returns on deadline (releasing resources) while the request
// is still blocked, without surfacing ctx.Err().
func TestClientCloseWithDrainContextDeadline(t *testing.T) {
	gt := newGatedTransport()
	client := newDrainTestClient(t, gt)
	defer func() {
		gt.letThrough()
		_ = client.Close()
	}()

	reqDone := make(chan error, 1)
	go func() {
		_, err := client.Request(backgroundCtx, "GET", "https://example.com")
		reqDone <- err
	}()
	if !gt.waitEntered(2 * time.Second) {
		t.Fatal("request never reached the transport")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := client.CloseWithDrain(ctx)
	elapsed := time.Since(start)
	if err != nil {
		t.Errorf("CloseWithDrain = %v, want nil (ctx.Err() must not surface)", err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("CloseWithDrain blocked %v; ctx deadline must bound the wait", elapsed)
	}
	if !client.IsClosed() {
		t.Error("client must be closed even when the drain timed out")
	}

	gt.letThrough()
	select {
	case err := <-reqDone:
		if err != nil {
			t.Errorf("request failed after gate release: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("request did not finish after gate release")
	}
}

// TestClientCloseWithDrainBlocksUntilStreamingRelease covers the streaming
// path: the slot transfers onto the Response and the drain blocks until
// ReleaseResponse fires it.
func TestClientCloseWithDrainBlocksUntilStreamingRelease(t *testing.T) {
	mock := newMockTransport(200, "streamed payload")
	client := newDrainTestClient(t, mock)
	defer func() { _ = client.Close() }()

	resp, err := client.Request(backgroundCtx, "GET", "https://example.com", streamOption)
	if err != nil {
		t.Fatalf("streaming request: %v", err)
	}
	defer ReleaseResponse(resp)

	drainDone := make(chan struct{})
	go func() {
		_ = client.CloseWithDrain(context.Background())
		close(drainDone)
	}()
	select {
	case <-drainDone:
		t.Fatal("drain returned while a streaming response was still held")
	case <-time.After(100 * time.Millisecond):
	}

	ReleaseResponse(resp) // fires the in-flight hook
	select {
	case <-drainDone:
	case <-time.After(2 * time.Second):
		t.Fatal("drain did not unblock after ReleaseResponse")
	}
	if got := client.inFlight.Load(); got != 0 {
		t.Errorf("inFlight = %d after release, want 0", got)
	}
}

// TestRequestPanicDoesNotLeakInFlight pins the panic safety of the slot
// accounting: whatever exits Request, the slot is freed.
func TestRequestPanicDoesNotLeakInFlight(t *testing.T) {
	client := newDrainTestClient(t, panicTransport{})
	defer func() { _ = client.Close() }()

	func() {
		defer func() { _ = recover() }()
		_, _ = client.Request(backgroundCtx, "GET", "https://example.com")
	}()
	if got := client.inFlight.Load(); got != 0 {
		t.Errorf("inFlight = %d after a panicking request, want 0", got)
	}
}

// TestInFlightRetryAccounting pins the retry-loop interaction: an
// error-terminal request frees the slot via the Request defer, and a
// success-terminal streaming request holds exactly one slot for the final
// response (superseded attempts were released internally without a slot).
func TestInFlightRetryAccounting(t *testing.T) {
	// Error terminal.
	mock := newMockTransport(200, "never reached")
	mock.SetError(retryableTimeoutErr{})
	client := newDrainTestClient(t, mock)
	defer func() { _ = client.Close() }()
	if _, err := client.Request(backgroundCtx, "GET", "https://example.com"); err == nil {
		t.Fatal("expected error after retries exhausted")
	}
	if got := client.inFlight.Load(); got != 0 {
		t.Errorf("inFlight = %d after error-terminal request, want 0", got)
	}

	// Streaming success after one failed attempt.
	mock2 := newMockTransport(200, "streamed payload")
	mock2.failFirst = 1 // errForcedFailure ("connection reset by peer") is retryable
	cfg := &Config{
		Timeout:    30 * time.Second,
		MaxRetries: 2,
		UserAgent:  "test/1.0",
		Connection: connection.Config{AllowPrivateIPs: true},
	}
	client2, err := NewClient(cfg, withMockTransport(mock2))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer func() { _ = client2.Close() }()

	resp, err := client2.Request(backgroundCtx, "GET", "https://example.com", streamOption)
	if err != nil {
		t.Fatalf("streaming request after retry: %v", err)
	}
	if got := client2.inFlight.Load(); got != 1 {
		t.Errorf("inFlight = %d with a held streaming response, want 1", got)
	}
	ReleaseResponse(resp)
	if got := client2.inFlight.Load(); got != 0 {
		t.Errorf("inFlight = %d after release, want 0 (no double decrement across retries)", got)
	}
}

// TestInFlightClosedRace hammers Request against CloseWithDrain under -race:
// every request either completes (and frees its slot) or fails with
// ErrClientClosed, and the counter lands on exactly zero.
func TestInFlightClosedRace(t *testing.T) {
	cfg := &Config{
		Timeout:    30 * time.Second,
		MaxRetries: 0,
		UserAgent:  "test/1.0",
		Connection: connection.Config{AllowPrivateIPs: true},
	}
	client, err := NewClient(cfg, func(opts *clientOptions) { opts.customTransport = &freshResponseTransport{} })
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				resp, err := client.Request(backgroundCtx, "GET", "https://example.com")
				if err == nil {
					ReleaseResponse(resp)
					continue
				}
				if !errors.Is(err, ErrClientClosed) {
					t.Errorf("unexpected error: %v", err)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = client.CloseWithDrain(context.Background())
	}()
	wg.Wait()

	if got := client.inFlight.Load(); got != 0 {
		t.Errorf("inFlight = %d after the race, want 0 (no negative leaks)", got)
	}
	if !client.IsClosed() {
		t.Error("client must be closed after CloseWithDrain")
	}
}

// TestReleaseResponseFiresInFlightReleaseExactlyOnce pins the released-CAS
// guarantee: a double ReleaseResponse runs the drain hook once, never twice.
func TestReleaseResponseFiresInFlightReleaseExactlyOnce(t *testing.T) {
	mock := newMockTransport(200, "streamed payload")
	client := newDrainTestClient(t, mock)
	defer func() { _ = client.Close() }()

	resp, err := client.Request(backgroundCtx, "GET", "https://example.com", streamOption)
	if err != nil {
		t.Fatalf("streaming request: %v", err)
	}
	if got := client.inFlight.Load(); got != 1 {
		t.Fatalf("inFlight = %d with a held streaming response, want 1", got)
	}

	ReleaseResponse(resp)
	ReleaseResponse(resp) // second call is a no-op behind the released CAS

	if got := client.inFlight.Load(); got != 0 {
		t.Errorf("inFlight = %d after double release, want 0 (hook must fire exactly once)", got)
	}
}
