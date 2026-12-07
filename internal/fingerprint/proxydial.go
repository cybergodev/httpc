// Proxy dialing for the fingerprint transport.
//
// The transport accepts a custom dialer factory, which is what this package
// uses instead of its built-in proxy support. Two reasons:
//
//   - The built-in CONNECT path derives its socket deadline from the client
//     timeout, so a client created with WithTimeoutSeconds(0) (which is what
//     this package asks for, because the engine owns the deadline budget) sets
//     a deadline of "now" and every proxied request dies with an i/o timeout.
//   - Deadlines here come from the request context, matching the rest of
//     httpc: cancellation interrupts a stuck CONNECT, and a successful tunnel
//     hands the connection over with no deadline left on it.
//
// Supported schemes: http and https (CONNECT; https negotiates http/1.1 for
// the tunnel leg, and that leg's certificate is verified against the system
// roots and the proxy hostname — unless the owning config sets
// InsecureSkipVerify, mirroring the standard transport), plus socks5/5h
// through golang.org/x/net/proxy. socks4/socks4a are deliberately not
// supported — x/net/proxy implements SOCKS5 only (see validateProxyScheme).

package fingerprint

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	ehttp "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	"golang.org/x/net/proxy"
)

// proxyDialTimeout bounds the TCP connect to the proxy when the context
// carries no deadline of its own.
const proxyDialTimeout = 30 * time.Second

// contextlessDialTimeout bounds tunnel establishment (and, on the direct
// path, the dial) when the dial context carries no deadline of its own.
//
// The engine normally owns the deadline budget through the request context,
// but tls-client dials HTTP/2 REPLACEMENT connections — the second and later
// connections to one address, after GOAWAY, stream exhaustion, or an
// idle-timeout race — through its legacy context-less DialTLS hook with
// context.Background(), so the request deadline and the CONNECT watchdog
// never reach those dials. Without this bound, a proxy that accepts TCP but
// stalls its TLS handshake or CONNECT reply hangs the replacement dial (and
// the request riding it) forever.
//
// Mutable only by tests, and only from non-parallel ones: production dial
// paths read it unsynchronized on every context-less dial.
var contextlessDialTimeout = 30 * time.Second

// withDialDeadline applies contextlessDialTimeout when ctx carries no
// deadline of its own — the "apply only when absent" invariant in one place.
// cancel is nil when the context already had a deadline (nothing to own).
// Shared by the proxy tunnel dialer and the validating direct dialer, which
// previously carried byte-identical copies of this block.
func withDialDeadline(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, nil
	}
	return context.WithTimeout(ctx, contextlessDialTimeout)
}

// proxyLegError marks a failure that occurred while establishing the proxy
// leg — TCP/TLS dial to the proxy, the CONNECT exchange, or the SOCKS
// handshake — i.e. before any target traffic existed. The adapter's circuit
// breaker counts ONLY these against the proxy (see isProxyLegFailure),
// following the standard path's principle — a slow or failing TARGET behind
// a healthy proxy must not open the proxy's circuit — though this path counts
// more classes than proxypool.ReportFailure's raw first-hop dial scope,
// because this dialer observes TLS/CONNECT/SOCKS establishment directly.
// The message is the wrapped error verbatim so error strings (and their
// tests) are unchanged.
type proxyLegError struct{ err error }

func (e *proxyLegError) Error() string { return e.err.Error() }
func (e *proxyLegError) Unwrap() error { return e.err }

// newProxyDialerFactory returns a factory that dials every target through
// proxyURL. The URL is fixed per backend: the httpc proxy pool rotates by
// selecting a different backend, never by re-pointing a live one.
func newProxyDialerFactory(proxyURL *url.URL, insecureSkipVerify bool) (tls_client.ProxyDialerFactory, error) {
	if err := validateProxyScheme(proxyURL.Scheme); err != nil {
		return nil, err
	}
	target := *proxyURL

	return func(_ string, _ time.Duration, localAddr *net.TCPAddr, _ ehttp.Header, _ tls_client.Logger) (proxy.ContextDialer, error) {
		// The proxy URL and the timeout are fixed per backend: the transport's
		// arguments restate them, and the deadline actually honoured comes
		// from the request context.
		return newConnectDialer(target, localAddr, insecureSkipVerify), nil
	}, nil
}

// validateProxyScheme rejects schemes the fingerprint path cannot tunnel.
// socks4/socks4a are deliberately absent: the SOCKS branch dials through
// x/net/proxy.FromURL, which implements socks5/socks5h only — accepting them
// here would construct cleanly and then fail on every dial with
// "proxy: unknown scheme".
func validateProxyScheme(scheme string) error {
	switch scheme {
	case "http", "https", "socks5", "socks5h":
		return nil
	default:
		return fmt.Errorf("fingerprint: unsupported proxy scheme %q", scheme)
	}
}

// connectDialer dials every target through one fixed proxy.
type connectDialer struct {
	proxy              url.URL
	localAddr          *net.TCPAddr
	insecureSkipVerify bool
	tcp                *net.Dialer
	socks              func() (proxy.Dialer, error) // lazily built; nil for CONNECT proxies
}

// newConnectDialer builds the dialer for one proxy URL.
func newConnectDialer(proxyURL url.URL, localAddr *net.TCPAddr, insecureSkipVerify bool) *connectDialer {
	d := &connectDialer{
		proxy:              proxyURL,
		localAddr:          localAddr,
		insecureSkipVerify: insecureSkipVerify,
		tcp:                &net.Dialer{Timeout: proxyDialTimeout, LocalAddr: localAddr},
	}
	if strings.HasPrefix(proxyURL.Scheme, "socks") {
		d.socks = func() (proxy.Dialer, error) { return proxy.FromURL(&proxyURL, d.tcp) }
	}
	return d
}

// Dial implements the non-context half of the dialer contract.
func (d *connectDialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

// DialContext establishes the tunnel to addr: SOCKS handshake for socks
// schemes, CONNECT for http/https.
func (d *connectDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	// Context-less H2 replacement dials (see contextlessDialTimeout) arrive
	// with context.Background(); give the whole tunnel establishment a
	// default deadline so every downstream piece (SetDeadline from ctx,
	// HandshakeContext, the watchdog) works exactly as on the
	// request-context path.
	ctx, cancel := withDialDeadline(ctx)
	if cancel != nil {
		defer cancel()
	}
	if d.socks != nil {
		conn, err := d.dialSOCKS(ctx, network, addr)
		if err != nil {
			return nil, &proxyLegError{err: err}
		}
		return conn, nil
	}
	conn, err := d.dialConnect(ctx, network, addr)
	if err != nil {
		return nil, &proxyLegError{err: err}
	}
	return conn, nil
}

// dialSOCKS tunnels through a SOCKS proxy. The dialer is built per dial (no
// shared mutable state) and prefers the context-aware path so cancellation
// interrupts a stalled forward dial.
func (d *connectDialer) dialSOCKS(ctx context.Context, network, addr string) (net.Conn, error) {
	base, err := d.socks()
	if err != nil {
		return nil, fmt.Errorf("fingerprint: socks proxy dialer: %w", err)
	}
	cd, ok := base.(proxy.ContextDialer)
	if !ok {
		return nil, fmt.Errorf("fingerprint: socks proxy dialer does not support contexts")
	}
	return cd.DialContext(ctx, network, addr)
}

// dialConnect opens a CONNECT tunnel: TCP (plus TLS for an https proxy) to the
// proxy, the CONNECT exchange, then the raw tunnel with no deadline attached.
func (d *connectDialer) dialConnect(ctx context.Context, network, addr string) (net.Conn, error) {
	host := d.proxy.Hostname()
	port := d.proxy.Port()
	if port == "" {
		if d.proxy.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	conn, err := d.tcp.DialContext(ctx, network, net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline) // best-effort: ctx deadline bounds the tunnel exchange
	}

	if d.proxy.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{
			NextProtos: []string{"http/1.1"},
			// Verify the proxy leg the way the standard transport verifies
			// every TLS peer: full chain + hostname validation against the
			// system roots. InsecureSkipVerify is the user's explicit opt-out
			// (Security.InsecureSkipVerify), honoured here for parity — a
			// spoofed browser handshake to the target is no reason to accept
			// an unauthenticated MITM on the proxy leg.
			ServerName:         host,
			InsecureSkipVerify: d.insecureSkipVerify,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close() // best-effort: the proxy leg failed; nothing to keep
			return nil, fmt.Errorf("fingerprint: TLS to proxy: %w", err)
		}
		conn = tlsConn
	}

	if err := writeConnect(ctx, conn, &d.proxy, addr); err != nil {
		_ = conn.Close() // best-effort: CONNECT failed; nothing to keep
		return nil, err
	}

	// The tunnel is up; the engine's request context governs everything above
	// this layer, so no deadline is left on the socket.
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// writeConnect performs the CONNECT exchange and requires a 200 response. The
// buffered reader used for the proxy's reply may buffer past it, but a proxy
// sends nothing after the 200 until the client speaks first, so discarding it
// is safe.
func writeConnect(ctx context.Context, conn net.Conn, proxyURL *url.URL, addr string) error {
	req := (&http.Request{
		Method:     http.MethodConnect,
		URL:        &url.URL{Host: addr},
		Host:       addr,
		Header:     make(http.Header),
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
	}).WithContext(ctx)

	if user := proxyURL.User; user != nil && user.Username() != "" {
		password, _ := user.Password()
		creds := user.Username() + ":" + password
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(creds)))
	}

	// A canceled context must interrupt a stuck CONNECT by expiring the
	// socket deadline. RACE (accepted): if the exchange finishes between the
	// watchdog's non-blocking done check and its SetDeadline, the expired
	// deadline can land on a connection dialConnect has already cleared and
	// returned; that window only opens when the caller's context is already
	// canceled, so the request is being abandoned anyway.
	done := make(chan struct{})
	defer close(done)
	go func() {
		// The caller's recover net cannot reach this goroutine; a panic here
		// would kill the process. Contain it — worst case the stuck CONNECT is
		// not interrupted by the deadline.
		defer func() { _ = recover() }()
		select {
		case <-ctx.Done():
			select {
			case <-done:
				return // the exchange finished; the caller owns the conn now
			default:
			}
			_ = conn.SetDeadline(time.Now().Add(-time.Second))
		case <-done:
		}
	}()

	if err := req.Write(conn); err != nil {
		return err
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fingerprint: proxy response status: %s", resp.Status)
	}
	return nil
}
