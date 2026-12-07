//go:build darwin

package proxy

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cybergodev/httpc/internal/validation"
)

// detectPlatform reads proxy settings from macOS system configuration
// using the networksetup command-line tool
func (d *Detector) detectPlatform() func(*http.Request) (*url.URL, error) {
	// Resolve the network service once: each getMacOSProxy call previously
	// re-ran -listallnetworkservices, doubling the exec round-trips (and the
	// windows of opportunity for the 2s timeout to fire) on every detection.
	//
	// Candidates are tried in order until one YIELDS a proxy. A single pick
	// (the former behavior) silently missed the proxy whenever the preferred
	// service was enabled but not the one carrying it — the classic docked
	// Mac: the Wi-Fi service exists and is enabled but unconnected, while the
	// corporate proxy lives on the Ethernet service; querying Wi-Fi alone
	// returned nil for both schemes and every request went direct.
	candidates := d.listNetworkServiceCandidates()
	var service string
	var httpURL, httpsURL *url.URL
	for _, name := range candidates {
		httpURL = d.getMacOSProxy(name, "getwebproxy")
		httpsURL = d.getMacOSProxy(name, "getsecurewebproxy")
		if httpURL != nil || httpsURL != nil {
			service = name
			break
		}
	}
	if service == "" {
		return nil
	}

	// Per-scheme routes, mirroring parseWindowsProxyRoutes on Windows: HTTP
	// traffic uses the Web Proxy, HTTPS traffic the Secure Web Proxy. The
	// per-service settings are independent: a scheme with no (or disabled)
	// proxy connects DIRECTLY — macOS has no cross-scheme fallback for this
	// form, and the previous http↔https force-fallback sent plaintext traffic
	// to a TLS-only proxy port (or vice versa) while calling it "the macOS
	// fallback". The earlier version still preferred the Web Proxy for EVERY
	// scheme, sending https:// traffic through the plaintext HTTP proxy
	// whenever both were configured (net/http's env path is per-scheme as
	// well).

	bypass := d.getMacOSBypassDomains(service)

	return func(req *http.Request) (*url.URL, error) {
		// Loopback targets and the user's bypass-domains exception list
		// ("*.corp.example", CIDR ranges, ...) stay direct — matching the
		// Windows ProxyOverride path and the environment path (NO_PROXY).
		// The bypass list was previously ignored entirely, leaking intranet
		// URLs to the proxy and breaking direct intranet routing.
		if isLoopbackRequest(req) || darwinProxyBypass(req.URL.Hostname(), bypass) {
			return nil, nil
		}
		// A nil route is net/http's direct connection — the scheme's proxy is
		// simply not configured (see the detection comment above).
		if req.URL.Scheme == "http" {
			return httpURL, nil
		}
		return httpsURL, nil
	}
}

// darwinProxyBypass reports whether host matches a macOS bypass-domains
// entry: the shared system-proxy grammar (see matchProxyBypassEntry) plus
// IP and CIDR entries, which macOS supports and Windows ProxyOverride does
// not.
func darwinProxyBypass(host string, entries []string) bool {
	for _, entry := range entries {
		if matchProxyBypassEntry(host, entry) || matchBypassCIDR(host, entry) {
			return true
		}
	}
	return false
}

// matchBypassCIDR reports whether entry is an IP or CIDR bypass entry
// ("10.0.0.1", "192.168.0.0/16") covering host, which must be an IP literal.
func matchBypassCIDR(host, entry string) bool {
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	// Bare-IP entries compare in PARSED form: bypass lists carry whatever the
	// user typed ("::0:0:0:1", "0:0::1"), and string equality against
	// ip.String() misses every non-canonical spelling of the same address —
	// the same reason the NO_PROXY path uses net.IP.Equal.
	if pe := net.ParseIP(strings.TrimSpace(entry)); pe != nil {
		return pe.Equal(ip)
	}
	_, cidr, err := net.ParseCIDR(strings.TrimSpace(entry))
	return err == nil && cidr.Contains(ip)
}

// getMacOSProxy retrieves proxy settings using the networksetup command.
// toolType is "getwebproxy" (HTTP) or "getsecurewebproxy" (HTTPS); service is
// the network service name to query (resolved once by the caller).
func (d *Detector) getMacOSProxy(service, toolType string) *url.URL {
	// Run networksetup command to get proxy settings. Bounded by a timeout:
	// this runs on the client-construction path, so a wedged networksetup
	// would otherwise block NewClient forever.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "networksetup", "-"+toolType, service)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout

	if err := cmd.Run(); err != nil {
		return nil // unrunnable/failed networksetup: no proxy to report
	}

	// Parse output
	// Format:
	// Enabled: Yes/No
	// Server: hostname
	// Port: port
	// Authenticated Proxy Enabled: 0/1
	// ...
	output := stdout.String()
	return d.parseNetworkSetupOutput(output)
}

// getMacOSBypassDomains returns the system proxy bypass domains configured
// for the service ("*.corp.example", "192.168.0.0/16", ...), or nil when none
// are configured. Bounded by the same 2s timeout as the proxy reads.
func (d *Detector) getMacOSBypassDomains(service string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "networksetup", "-getproxybypassdomains", service)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout

	if err := cmd.Run(); err != nil {
		return nil
	}

	var entries []string
	for line := range strings.SplitSeq(stdout.String(), "\n") {
		// Real bypass entries are single tokens. When no bypass domains are
		// configured, networksetup prints a prose sentence ("There aren't
		// any bypass domains set on this computer.") — the whitespace check
		// filters it out along with empty lines.
		if entry := strings.TrimSpace(line); entry != "" && !strings.ContainsAny(entry, " \t") {
			entries = append(entries, entry)
		}
	}
	return entries
}

// listNetworkServiceCandidates returns enabled network service names to probe
// for proxy settings, most promising first. The list keeps the historical
// name preference (Wi-Fi before Ethernet before the adapter spellings) and
// appends every other enabled service in networksetup's listed order, so the
// probe order is stable and the common single-service case is unchanged.
func (d *Detector) listNetworkServiceCandidates() []string {
	// Get list of network services. Bounded by a timeout — see getMacOSProxy.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "networksetup", "-listallnetworkservices")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout

	if err := cmd.Run(); err != nil {
		// No service list → no detection: platform proxy discovery is
		// disabled entirely for this call (there is no fallback list; the
		// environment-variable path still applies upstream).
		return nil
	}

	lines := strings.Split(stdout.String(), "\n")
	if len(lines) < 2 {
		return nil
	}

	// First line is a header, skip it. Lines starting with "*" are disabled
	// services (networksetup marks them); they never carry an active proxy.
	// Prefix match, not Contains: a service whose NAME legitimately contains
	// an asterisk (e.g. "Wi-Fi*备份") is enabled and must stay probeable.
	var enabled []string
	for _, line := range lines[1:] {
		name := strings.TrimSpace(line)
		if name == "" || strings.HasPrefix(name, "*") {
			continue
		}
		enabled = append(enabled, name)
	}
	if len(enabled) == 0 {
		return nil
	}

	// Historical name preference first …
	preferredServices := []string{
		"Wi-Fi",
		"Ethernet",
		"USB 10/100/1000 LAN",
		"Thunderbolt Ethernet",
		"Bluetooth PAN",
	}
	var candidates []string
	for _, preferred := range preferredServices {
		for _, name := range enabled {
			if strings.EqualFold(name, preferred) {
				candidates = append(candidates, name)
			}
		}
	}
	// … then every remaining enabled service in listed order.
	for _, name := range enabled {
		if !slices.Contains(candidates, name) {
			candidates = append(candidates, name)
		}
	}
	return candidates
}

// parseNetworkSetupOutput parses networksetup command output
func (d *Detector) parseNetworkSetupOutput(output string) *url.URL {
	lines := strings.Split(output, "\n")

	var enabled bool
	var server string
	var port int

	for _, line := range lines {
		line = strings.TrimSpace(line)
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}

		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])

		switch strings.ToLower(key) {
		case "enabled":
			enabled = strings.EqualFold(value, "yes") || value == "1"
		case "server":
			server = value
		case "port":
			if p, err := strconv.Atoi(value); err == nil {
				port = p
			}
		}
	}

	if !enabled || server == "" || port == 0 {
		return nil
	}
	// Reject a corrupt service port at parse time: the environment and
	// Windows paths both validate through validation.ParseSystemProxyURL,
	// and a bare host:port here gets the same treatment. (The former direct
	// url.Parse accepted out-of-range ports like 70000, deferring the
	// failure to a confusing per-request dial error.)
	if port < 1 || port > 65535 {
		return nil
	}

	// ParseSystemProxyURL prefixes http:// onto the bare host:port and
	// applies the shared scheme/host validation. JoinHostPort brackets an
	// IPv6 server literal — the former Sprintf produced
	// "http://fe80::1:8080", which url.Parse rejects ("invalid port"),
	// silently dropping the system proxy on IPv6 setups.
	proxyURL, err := validation.ParseSystemProxyURL(net.JoinHostPort(server, strconv.Itoa(port)))
	if err != nil || proxyURL == nil {
		return nil
	}

	return proxyURL
}
