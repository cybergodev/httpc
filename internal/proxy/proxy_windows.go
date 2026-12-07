//go:build windows

package proxy

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/cybergodev/httpc/internal/validation"
)

// readWindowsProxySettings is the seam tests replace to drive detectPlatform's
// arms without touching the real registry (defaults to getWindowsProxySettings).
var readWindowsProxySettings = getWindowsProxySettings

// detectPlatform reads proxy settings from Windows registry/system settings
func (d *Detector) detectPlatform() func(*http.Request) (*url.URL, error) {
	proxyServer, proxyOverride, proxyEnable, err := readWindowsProxySettings()
	if err != nil {
		return nil
	}

	if !proxyEnable || proxyServer == "" {
		return nil
	}

	// Parse proxy server string into per-scheme routes
	routes, err := parseWindowsProxyRoutes(proxyServer)
	if err != nil {
		return nil
	}
	bypass := parseProxyOverride(proxyOverride)

	return func(req *http.Request) (*url.URL, error) {
		// Loopback targets bypass the system proxy, matching net/http and the
		// environment path (isLoopbackRequest). ProxyOverride entries (the
		// user's exception list: "<local>", "*.suffix", exact hosts) bypass
		// as well.
		if isLoopbackRequest(req) || windowsProxyBypass(req.URL.Hostname(), bypass) {
			return nil, nil
		}
		// Per-protocol registry values route by scheme; a scheme with no (or
		// an unparsable) entry has a nil route, and returning (nil, nil) is
		// net/http's direct connection — Windows' own per-protocol semantics.
		if req.URL.Scheme == "http" {
			return routes.httpURL, nil
		}
		return routes.httpsURL, nil
	}
}

// getWindowsProxySettings retrieves proxy settings from Windows registry.
// proxyOverride carries the ProxyOverride exception list ("" when unset).
func getWindowsProxySettings() (proxyServer, proxyOverride string, proxyEnable bool, err error) {
	// Try to read from Windows registry using WinAPI
	// Registry path: HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings

	var hKey syscall.Handle

	// Open registry key
	keyPath, err := windows.UTF16PtrFromString(`Software\Microsoft\Windows\CurrentVersion\Internet Settings`)
	if err != nil {
		return "", "", false, err
	}

	if err := syscall.RegOpenKeyEx(
		syscall.HKEY_CURRENT_USER,
		keyPath,
		0,
		syscall.KEY_READ,
		&hKey,
	); err != nil {
		return "", "", false, fmt.Errorf("failed to open registry key: %w", err)
	}
	defer func() { _ = syscall.RegCloseKey(hKey) }() // best-effort registry key cleanup

	// Read ProxyEnable value
	valueName, _ := windows.UTF16PtrFromString("ProxyEnable") // compile-time constant; cannot fail
	var dataType uint32
	var dataSize uint32

	err = syscall.RegQueryValueEx(
		hKey,
		valueName,
		nil,
		&dataType,
		nil,
		&dataSize,
	)

	// dataType must be REG_DWORD, not just 4 bytes long: a value corrupted
	// into a 4-byte REG_SZ would otherwise be read as a little-endian
	// integer and misjudge the enable flag (a first byte like '0'/'1'
	// decodes to a nonzero uint32).
	if err == nil && dataSize == 4 && dataType == syscall.REG_DWORD {
		var enableValue uint32
		err = syscall.RegQueryValueEx(
			hKey,
			valueName,
			nil,
			&dataType,
			(*byte)(unsafe.Pointer(&enableValue)),
			&dataSize,
		)
		// Re-check the type on the SECOND read too: a value flipped to a
		// non-DWORD type between the two queries would otherwise still be
		// consumed as an integer.
		if err == nil && dataType == syscall.REG_DWORD {
			proxyEnable = enableValue != 0
		}
	}

	if !proxyEnable {
		return "", "", false, nil
	}

	// Read ProxyServer value
	valueName, _ = windows.UTF16PtrFromString("ProxyServer") // "ProxyServer" is a compile-time constant; cannot fail
	err = syscall.RegQueryValueEx(
		hKey,
		valueName,
		nil,
		&dataType,
		nil,
		&dataSize,
	)

	if err != nil {
		return "", "", false, nil
	}

	buf := make([]uint16, dataSize/2+1)
	err = syscall.RegQueryValueEx(
		hKey,
		valueName,
		nil,
		&dataType,
		(*byte)(unsafe.Pointer(&buf[0])),
		&dataSize,
	)

	if err == nil {
		proxyServer = windows.UTF16ToString(buf)
	}

	// Read ProxyOverride value (the user's proxy-exception list, e.g.
	// "<local>;*.corp.example"). Absence is not an error — an unset list
	// simply produces no bypass entries.
	valueName, _ = windows.UTF16PtrFromString("ProxyOverride") // compile-time constant; cannot fail
	err = syscall.RegQueryValueEx(
		hKey,
		valueName,
		nil,
		&dataType,
		nil,
		&dataSize,
	)
	if err == nil {
		buf := make([]uint16, dataSize/2+1)
		if err = syscall.RegQueryValueEx(
			hKey,
			valueName,
			nil,
			&dataType,
			(*byte)(unsafe.Pointer(&buf[0])),
			&dataSize,
		); err == nil {
			proxyOverride = windows.UTF16ToString(buf)
		}
	}

	return proxyServer, proxyOverride, proxyEnable, nil
}

// (parseWindowsProxyString — a single-URL wrapper over parseWindowsProxyRoutes
// kept alive only by tests — was removed as production-dead; its historical
// https-preferred selection contract lives on in the table test in
// proxy_windows_test.go, which asserts routes.httpsURL directly.)

// windowsProxyRoutes holds the per-scheme proxy URLs parsed from the
// registry ProxyServer value.
type windowsProxyRoutes struct {
	httpURL, httpsURL *url.URL
}

// parseWindowsProxyRoutes parses "server:port" (one proxy for both schemes)
// or per-protocol "http=a:80;https=b:443" syntax. The simple form serves both
// schemes — that is Windows' single-value ProxyServer semantics. The
// per-protocol form routes by scheme: a scheme with no (or an unparsable)
// entry stays nil, which the consumer reads as "connect directly" — Windows
// itself routes per-protocol and does NOT fall back from one scheme to the
// other (the previous http↔https force-fallback sent plaintext traffic to a
// TLS-only proxy port while claiming to match an OS fallback that does not
// exist for this form).
func parseWindowsProxyRoutes(proxyStr string) (*windowsProxyRoutes, error) {
	proxyStr = strings.TrimSpace(proxyStr)
	if proxyStr == "" {
		return nil, fmt.Errorf("empty proxy string")
	}

	// Check for per-protocol configuration
	if strings.Contains(proxyStr, "=") {
		servers := make(map[string]string)
		for part := range strings.SplitSeq(proxyStr, ";") {
			if kv := strings.SplitN(part, "=", 2); len(kv) == 2 {
				servers[strings.ToLower(strings.TrimSpace(kv[0]))] = strings.TrimSpace(kv[1])
			}
		}
		// Parse via the shared system-source parser (validation.ParseSystemProxyURL)
		// rather than a local variant: the registry path previously accepted any
		// scheme here (a "socks://" per-protocol value kept a scheme net/http
		// cannot use, failing per-request instead of at detection) and skipped
		// the bare-socks normalization its own simple-format branch below applied.
		// An unparsable entry is SKIPPED, not fatal: Windows keeps the remaining
		// protocol's proxy, while aborting the whole detection silently disabled
		// the system proxy even for the valid scheme.
		parse := func(server string) *url.URL {
			u, err := validation.ParseSystemProxyURL(server)
			if err != nil {
				return nil // invalid entry: that scheme routes direct
			}
			return u
		}
		httpURL := parse(servers["http"])
		httpsURL := parse(servers["https"])
		if httpURL == nil && httpsURL == nil {
			return nil, fmt.Errorf("no http/https proxy found in per-protocol config: %q", proxyStr)
		}
		// Missing (or invalid) entries stay nil — the consumer treats a nil
		// scheme route as "connect directly", mirroring Windows per-protocol
		// semantics. No cross-scheme fallback: see the function doc above.
		return &windowsProxyRoutes{httpURL: httpURL, httpsURL: httpsURL}, nil
	}

	// Simple server:port format (possibly with an explicit scheme). Shared
	// system-source parsing (validation.ParseSystemProxyURL) applies the bare
	// host:port and bare-socks normalizations and the scheme allow-list —
	// case-insensitively: the former case-sensitive prefix checks turned an
	// uppercase-scheme registry value ("HTTP://proxy:8080") into
	// "http://HTTP://…" and silently disabled the system proxy on the parse
	// error.
	u, err := validation.ParseSystemProxyURL(proxyStr)
	if err != nil {
		return nil, err
	}
	return &windowsProxyRoutes{httpURL: u, httpsURL: u}, nil
}

// parseProxyOverride splits the registry ProxyOverride value (";"-separated)
// into bypass entries: "<local>", wildcard patterns ("*.corp.example"), and
// exact host names.
func parseProxyOverride(override string) []string {
	override = strings.TrimSpace(override)
	if override == "" {
		return nil
	}
	entries := make([]string, 0, 4)
	for part := range strings.SplitSeq(override, ";") {
		if part = strings.TrimSpace(part); part != "" {
			entries = append(entries, part)
		}
	}
	return entries
}

// windowsProxyBypass reports whether host matches a ProxyOverride entry.
// Entry semantics live in the shared matchProxyBypassEntry ("<local>" matches
// dotless hostnames, "*.suffix" matches strict subdomains, exact otherwise);
// this wrapper keeps the ProxyOverride-specific name for the registry path.
func windowsProxyBypass(host string, entries []string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	for _, entry := range entries {
		if matchProxyBypassEntry(host, entry) {
			return true
		}
	}
	return false
}
