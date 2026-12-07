package httpc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

// TestDrainCloserAssertion pins that the concrete client type returned by New
// implements DrainCloser (the graceful-shutdown capability contract).
func TestDrainCloserAssertion(t *testing.T) {
	client, err := newTestClient()
	if err != nil {
		t.Fatalf("newTestClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	dc, ok := client.(DrainCloser)
	if !ok {
		t.Fatal("client returned by New must implement DrainCloser")
	}
	// A drain on an idle client must complete immediately.
	if err := dc.CloseWithDrain(context.Background()); err != nil {
		t.Errorf("CloseWithDrain on idle client = %v, want nil", err)
	}
}

// TestClientCloseWithDrainPublic covers the public drain semantics end to end:
// an in-flight download holds the drain open until it completes.
func TestClientCloseWithDrainPublic(t *testing.T) {
	handlerEntered := make(chan struct{})
	gate := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(handlerEntered)
		select {
		case <-gate:
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("download payload"))
	}))
	defer srv.Close()

	client, err := newTestClient()
	if err != nil {
		t.Fatalf("newTestClient: %v", err)
	}
	dc, ok := client.(DrainCloser)
	if !ok {
		t.Fatal("client must implement DrainCloser for the drain test")
	}

	dlDone := make(chan error, 1)
	go func() {
		cfg := DefaultDownloadConfig()
		cfg.FilePath = filepath.Join(t.TempDir(), "drain.bin")
		_, err := client.Download(context.Background(), srv.URL, cfg)
		dlDone <- err
	}()

	select {
	case <-handlerEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("handler never entered; download never started")
	}

	drainDone := make(chan struct{})
	go func() {
		_ = dc.CloseWithDrain(context.Background())
		close(drainDone)
	}()
	select {
	case <-drainDone:
		t.Fatal("CloseWithDrain returned while the download was in flight")
	case <-time.After(100 * time.Millisecond):
	}

	close(gate)
	select {
	case <-drainDone:
	case <-time.After(5 * time.Second):
		t.Fatal("CloseWithDrain did not return after the download finished")
	}
	select {
	case err := <-dlDone:
		if err != nil {
			t.Fatalf("download failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("download did not finish after gate release")
	}
}
