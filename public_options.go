package httpc

import (
	"fmt"
	"net/http"

	"github.com/cybergodev/httpc/internal/validation"
)

// headerOption is the named request-option type backing WithHeader:
// SessionManager.captureFromOptions recognizes it and extracts the header statically,
// without executing the option.
type headerOption struct {
	key   string
	value string
}

// apply implements the RequestOption contract for headerOption.
func (o *headerOption) apply(r RequestMutator) error {
	if err := validation.ValidateHeaderKeyValue(o.key, o.value); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidHeader, err)
	}
	r.SetHeader(o.key, o.value)
	return nil
}

// headerMapOption is the named request-option type backing WithHeaderMap.
// See headerOption for why it is named rather than an anonymous closure.
type headerMapOption struct {
	headers map[string]string
}

// apply implements the RequestOption contract for headerMapOption.
func (o *headerMapOption) apply(r RequestMutator) error {
	// Validate in sorted key order,
	// so the reported offending key is deterministic regardless of map iteration order.
	for _, k := range sortedKeys(o.headers) {
		if err := validation.ValidateHeaderKeyValue(k, o.headers[k]); err != nil {
			return fmt.Errorf("%w %q: %w", ErrInvalidHeader, k, err)
		}
		r.SetHeader(k, o.headers[k])
	}
	return nil
}

// cookieOption is the named request-option type backing WithCookies,
// WithCookieMap, and WithCookieString (see headerOption for why it is named).
// The concrete cookie slice is stored so captureFromOptions can extract it statically.
type cookieOption struct {
	cookies []http.Cookie
}

// apply implements the RequestOption contract for cookieOption.
func (o *cookieOption) apply(r RequestMutator) error {
	if len(o.cookies) == 0 {
		return nil
	}

	// Last-set-wins per name: a cookie whose name already exists is REPLACED,
	// not appended, whether it came from an earlier option or session state;
	// appending yields "Cookie: sid=old; sid=new",
	// and first-match servers (net/http r.Cookie) read the stale value.
	existing := ensureCookieCapacity(r.Cookies(), len(o.cookies))

	for i := range o.cookies {
		if err := validation.ValidateCookie(&o.cookies[i]); err != nil {
			return fmt.Errorf("%w %s: %w", ErrInvalidCookie, o.cookies[i].Name, err)
		}
		replaced := false
		for j := range existing {
			if existing[j].Name == o.cookies[i].Name {
				existing[j] = o.cookies[i]
				replaced = true
				break
			}
		}
		if !replaced {
			existing = append(existing, o.cookies[i])
		}
	}

	r.SetCookies(existing)
	return nil
}

// proxyOption is the named request-option type backing WithProxy:
// a package-level ROUTING option rather than a per-request modifier.
// The package-level dispatch (withDefault / Download) extracts it statically —
// before any request is built —
// and routes the call to a dedicated proxy client instead of the default client.
// It never reaches the engine.
type proxyOption struct {
	url string
}

// apply implements the RequestOption contract for proxyOption. It always returns an error:
// WithProxy is meaningful only on package-level functions, which strip the option during routing.
// On an explicit client (client.Get, DomainClient, ...) it has no per-request meaning,
// so failing loudly is honest — use Config.Connection.ProxyURL there instead.
func (o *proxyOption) apply(r RequestMutator) error {
	return fmt.Errorf("%w: WithProxy is a package-level routing option; set Config.Connection.ProxyURL on the client instance instead", ErrRoutingOptionScope)
}

// fingerprintOption is the named request-option type backing WithTLSFingerprint.
// Like proxyOption it is a package-level ROUTING option:
// the dispatch layer extracts it statically,
// and routes the call to a dedicated fingerprinted client.
// It never reaches the engine.
type fingerprintOption struct {
	preset string
}

// apply implements the RequestOption contract for fingerprintOption. It always returns an error:
// WithTLSFingerprint is meaningful only on package-level functions, which strip the option during routing.
// On an explicit client instance use Config.Security.TLSFingerprint instead.
func (o *fingerprintOption) apply(r RequestMutator) error {
	return fmt.Errorf("%w: WithTLSFingerprint is a package-level routing option; set Config.Security.TLSFingerprint on the client instance instead", ErrRoutingOptionScope)
}

// systemProxyOption is the named request-option type backing WithSystemProxy.
// Like proxyOption and fingerprintOption it is a package-level ROUTING option:
// the dispatch layer extracts it statically and routes the call to a dedicated client,
// enabling system-proxy detection. It never reaches the engine and carries no data (a marker).
type systemProxyOption struct{}

// apply implements the RequestOption contract for systemProxyOption. It always returns an error:
// WithSystemProxy is meaningful only on package-level functions, which strip the option during routing.
// On an explicit client instance use Config.Connection.EnableSystemProxy instead.
func (o *systemProxyOption) apply(r RequestMutator) error {
	return fmt.Errorf("%w: WithSystemProxy is a package-level routing option; set Config.Connection.EnableSystemProxy on the client instance instead", ErrRoutingOptionScope)
}
