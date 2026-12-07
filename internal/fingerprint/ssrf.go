package fingerprint

import (
	"net/http"

	"github.com/cybergodev/httpc/internal/connection"
	"github.com/cybergodev/httpc/internal/validation"
)

// preflightSSRF validates the request target before handing it to the backend:
// the shared proxied-target sequence (validation.ValidateResolvedHost) under
// this path's "fingerprint: SSRF protection" / "fingerprint: SSRF pre-flight"
// wording. For DIRECT connections this is now defense-in-depth: the validating
// dialer (directdial.go) resolve-validates-pins every dial, so the pre-flight
// only fails the request earlier and never widens what can connect. For
// PROXIED requests the pinner runs through the CONNECT/SOCKS tunnel
// (end-to-end TLS — every backend installs it, transport.go), so the
// pre-flight is defense-in-depth there too; the residual risk is the proxy's
// remote DNS resolution — the same trust-the-proxy residual as the standard
// path's validateProxiedTarget.
//
// A per-request AllowPrivateIPs override on the context
// (WithAllowPrivateIPs) takes precedence, matching both the standard dialer
// and the validating dialer's behavior.
//
// dialTimeout 0 keeps the 10s cap this pre-flight always applied;
// DNSLookup (nil = system resolver) keeps the check on the same resolver the
// dials use; the opt-in cache (nil = always resolve) fronts the rule for
// repeat hosts — the validating dialer below never caches, so dial-time
// resolution stays fresh per connection.
func (a *Adapter) preflightSSRF(req *http.Request) error {
	allowPrivateIPs := a.cfg.AllowPrivateIPs
	if override, ok := connection.AllowPrivateIPsOverrideFromContext(req.Context()); ok {
		allowPrivateIPs = override
	}
	if allowPrivateIPs {
		return nil
	}

	return validation.ValidateResolvedHost(req.Context(), req.URL.Hostname(),
		a.cfg.ExemptNets, a.cfg.BlockBenchmarkRange, 0, a.cfg.DNSLookup, a.cfg.ResolveCache,
		"fingerprint: SSRF protection", "fingerprint: SSRF pre-flight")
}
