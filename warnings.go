package httpc

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// testingConfigWarnOnce ensures the TestingConfig warning is printed at most once per process.
var testingConfigWarnOnce sync.Once

// insecureSkipVerifyWarnOnce ensures the InsecureSkipVerify warning is printed at most once per process.
// Separate from testingConfigWarnOnce so that each warning fires independently.
var insecureSkipVerifyWarnOnce sync.Once

// handBuiltConfigWarnOnce flags the hand-built-Config zero-value trap once per process;
// see the Config struct doc in types.go and the detection site in newFromConfig.
var handBuiltConfigWarnOnce sync.Once

// ssrfResolveCacheProxyWarnOnce flags the SSRF-resolve-cache + proxy stacking
// once per process; see the SecurityConfig.SSRFResolveCacheEnabled residual note.
var ssrfResolveCacheProxyWarnOnce sync.Once

// ssrfCacheProxyStacked reports whether the cache+proxy residual applies:
// the opt-in verdict cache also fronts the two proxy-path pre-check layers,
// and both only matter when a proxy carries the request.
func ssrfCacheProxyStacked(cfg *Config) bool {
	if cfg == nil || !cfg.Security.SSRFResolveCacheEnabled {
		return false
	}
	return cfg.Connection.ProxyURL != "" || cfg.Connection.EnableSystemProxy
}

// warnSSRFResolveCacheWithProxy emits a one-time warning when the opt-in SSRF
// verdict cache runs with a configured proxy: the cached verdict also gates
// the proxy-path pre-checks while the proxy's remote resolver answers
// independently, so the TTL bounds the rebinding window on that path.
func warnSSRFResolveCacheWithProxy() {
	ssrfResolveCacheProxyWarnOnce.Do(func() {
		w := getSecurityWarnOutput()
		// Best-effort warnings: write errors are intentionally ignored.
		_, _ = fmt.Fprintf(w, "[SECURITY WARNING] SSRFResolveCacheEnabled is set while a proxy is configured: cached verdicts also gate the proxy-path pre-checks, and the proxy's remote resolver answers independently — the TTL bounds the rebinding window there. Shorten Security.SSRFResolveCacheTTL or disable the cache for untrusted egress proxies.\n")
	})
}

// securityWarnMu protects securityWarnOutput from concurrent read/write.
var securityWarnMu sync.RWMutex

// securityWarnOutput is the writer used for security warnings. Defaults to os.Stderr.
// Can be redirected via SetSecurityWarnOutput for testing or suppression.
var securityWarnOutput io.Writer = os.Stderr

// SetSecurityWarnOutput redirects security warnings to the specified writer,
// e.g. those from TestingConfig and InsecureSkipVerify.
// Pass io.Discard to suppress all warnings.
// A nil writer is normalized to io.Discard:
// storing nil would make the next New() panic inside fmt.Fprintf,
// far from the misconfigured call site.
func SetSecurityWarnOutput(w io.Writer) {
	if w == nil {
		w = io.Discard
	}
	securityWarnMu.Lock()
	defer securityWarnMu.Unlock()
	securityWarnOutput = w
}

// getSecurityWarnOutput returns the current security warning output writer.
func getSecurityWarnOutput() io.Writer {
	securityWarnMu.RLock()
	defer securityWarnMu.RUnlock()
	return securityWarnOutput
}

// isTestEnvironment detects if the code is running in a test environment.
// This is used to warn against using TestingConfig in production.
func isTestEnvironment() bool {
	// Embedded hosts may clear os.Args; index defensively instead of panicking.
	exe := ""
	if len(os.Args) > 0 {
		exe = os.Args[0]
	}
	return isTestEnvironmentFrom(filepath.Base(exe), os.Getenv("GO_TEST"), os.Getenv("GOTEST"))
}

// isTestEnvironmentFrom is the pure core of isTestEnvironment.
// Taking the inputs as parameters lets tests exercise every branch deterministically,
// without mutating os.Args or the environment;
// those package globals are not safe to write while other goroutines read them.
// Concurrent reads in production are safe because both are set once at startup,
// never mutated during normal operation;
// tests that flip them race with parallel callers of New() -> isTestEnvironment() under -race.
// Testing this pure function removes that race at zero production cost.
func isTestEnvironmentFrom(executable, goTest, gotest string) bool {
	// Check for common test executable patterns;
	// "foo.test.exe" is covered by the Contains(".test.") clause.
	if strings.HasSuffix(executable, ".test") ||
		strings.Contains(executable, ".test.") {
		return true
	}
	// Check for Go test environment.
	// Both variables use the same "1" rule: treating any non-empty GO_TEST value
	// as a test environment let a stray GO_TEST=0 (or placeholder) in a
	// production environment silently suppress the security warnings.
	if goTest == "1" || gotest == "1" {
		return true
	}
	return false
}

// warnTestingConfigInProduction logs a warning if TestingConfig is used outside of a test environment.
// The warning is printed at most once per process via sync.Once.
func warnTestingConfigInProduction() {
	if !isTestEnvironment() {
		testingConfigWarnOnce.Do(func() {
			w := getSecurityWarnOutput()
			// Best-effort warnings: write errors are intentionally ignored.
			_, _ = fmt.Fprintf(w, "[SECURITY WARNING] TestingConfig is being used in a non-test environment!\n")
			_, _ = fmt.Fprintf(w, "[SECURITY WARNING] This configuration disables critical security features:\n")
			_, _ = fmt.Fprintf(w, "[SECURITY WARNING]   - TLS certificate verification is DISABLED\n")
			_, _ = fmt.Fprintf(w, "[SECURITY WARNING]   - SSRF protection is DISABLED\n")
			_, _ = fmt.Fprintf(w, "[SECURITY WARNING]   - URL/Header validation is DISABLED\n")
			_, _ = fmt.Fprintf(w, "[SECURITY WARNING] Use SecureConfig() or DefaultConfig() for production!\n")
		})
	}
}
