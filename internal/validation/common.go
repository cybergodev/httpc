// Package validation provides input sanitization and validation utilities
// for credentials, headers, cookies, URLs, and network addresses.
package validation

import (
	"fmt"
	"net/http"
	"strings"
)

// Validation length limits for credentials, query parameters, cookies, headers,
// and filenames used across the validation package.
const (
	// MaxCredLen is the maximum allowed length for credentials (username/password).
	MaxCredLen = 255
	// MaxTokenLen is the maximum allowed length for bearer tokens.
	MaxTokenLen = 2048
	// MaxKeyLen is the maximum allowed length for query parameter keys.
	MaxKeyLen = 256
	// MaxValueLen is the maximum allowed length for query parameter values.
	MaxValueLen = 8192
	// MaxFilenameLen is the maximum allowed filename length for file uploads.
	MaxFilenameLen = 256

	// MaxCookieNameLen is the maximum allowed length for cookie names.
	MaxCookieNameLen = 256
	// MaxCookieValueLen is the maximum allowed length for cookie values.
	MaxCookieValueLen = 4096
	// MaxCookieDomainLen is the maximum allowed length for cookie domains.
	MaxCookieDomainLen = 255
	// MaxCookiePathLen is the maximum allowed length for cookie paths.
	MaxCookiePathLen = 1024

	// MaxHeaderKeyLen is the maximum allowed length for HTTP header keys.
	MaxHeaderKeyLen = 256
	// MaxHeaderValueLen is the maximum allowed length for HTTP header values.
	MaxHeaderValueLen = 8192

	maxURLLen = 2048 // Maximum URL length
)

// validateInputString performs common string validation to prevent injection attacks.
func validateInputString(input string, maxLen int, name string, additionalChecks func(rune) error) error {
	inputLen := len(input)
	if inputLen == 0 {
		return fmt.Errorf("%s cannot be empty", name)
	}
	if inputLen > maxLen {
		return fmt.Errorf("%s too long (max %d)", name, maxLen)
	}

	for _, r := range input {
		if r < 0x20 || r == 0x7F {
			return fmt.Errorf("%s contains invalid characters", name)
		}

		if additionalChecks != nil {
			if err := additionalChecks(r); err != nil {
				return fmt.Errorf("%s validation failed: %w", name, err)
			}
		}
	}
	return nil
}

// ValidateCredential validates credentials for Basic Auth.
// Returns an error if cred is empty, exceeds maxLen, contains control characters,
// or — when checkColon is set — contains a colon.
func ValidateCredential(cred string, maxLen int, checkColon bool, credType string) error {
	return validateInputString(cred, maxLen, credType, func(r rune) error {
		if checkColon && r == ':' {
			return fmt.Errorf("username cannot contain colon")
		}
		return nil
	})
}

// ValidateToken validates bearer tokens according to RFC 6750.
// Returns an error if token is empty, exceeds MaxTokenLen, or contains control characters or spaces.
func ValidateToken(token string) error {
	return validateInputString(token, MaxTokenLen, "token", func(r rune) error {
		if r == ' ' {
			return fmt.Errorf("token cannot contain spaces")
		}
		return nil
	})
}

// ValidateQueryKey validates query parameter keys.
// Returns an error if key is empty, exceeds MaxKeyLen, contains control characters, or a reserved character (&, =, #, ?).
func ValidateQueryKey(key string) error {
	return validateInputString(key, MaxKeyLen, "query key", func(r rune) error {
		if r == '&' || r == '=' || r == '#' || r == '?' {
			return fmt.Errorf("query key contains reserved characters")
		}
		return nil
	})
}

// ValidateFieldName validates form field names and filenames.
// It checks for dangerous characters and path traversal patterns to prevent
// directory traversal attacks and injection vulnerabilities.
// Returns an error if name contains path traversal or dangerous characters, or exceeds MaxFilenameLen.
func ValidateFieldName(name string, fieldType string) error {
	// Check for path traversal patterns before character validation
	if strings.Contains(name, "..") || strings.ContainsAny(name, "/\\") {
		return fmt.Errorf("field contains path traversal characters")
	}

	return validateInputString(name, MaxFilenameLen, fieldType, func(r rune) error {
		if r == '"' || r == '\'' || r == '<' || r == '>' || r == '&' {
			return fmt.Errorf("field contains dangerous characters")
		}
		return nil
	})
}

// ValidateMultipartToken validates a token (form field name or filename)
// that will be embedded in a Content-Disposition quoted-string at the multipart encoding sink
// (engine request building). It rejects control characters —
// the bytes that can break out of the quoted string and inject additional MIME headers (CR/LF)
// or corrupt the part stream — plus excessive length.
//
// Unlike ValidateFieldName (the stricter option-layer policy applied by WithFile),
// characters such as '/', '&', or non-ASCII remain legal here:
// they cannot escape a quoted-string parameter value because the encoder backslash-escapes '"' and '\',
// and the multipart writer quotes every value.
// Every path that encodes a *FormData must call this:
// the validation cannot be bypassed by constructing FormData directly instead of via WithFile.
func ValidateMultipartToken(s, what string) error {
	if len(s) > MaxFilenameLen {
		return fmt.Errorf("%s too long (max %d)", what, MaxFilenameLen)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7F {
			return fmt.Errorf("%s contains control characters", what)
		}
	}
	return nil
}

// ValidateHeaderKeyValue validates HTTP header keys and values.
//
// Byte-level fast path:
// the generic validateInputString walks the key as runes and calls a per-character closure,
// which costs ~35% of this function's time (measured: 220ns → 138ns for a six-header request)
// on a path that runs for every header of every validated request.
// The loop and the value check below produce byte-identical results and error messages to that generic form:
//   - the empty/too-long checks mirror validateInputString's guards;
//   - a byte >= 0x80 fails the ASCII-only header-key table, so any non-ASCII rune
//     (whose UTF-8 lead byte is >= 0x80) is rejected, exactly like the generic per-rune form would;
//   - bytes < 0x20 or == 0x7F are rejected first, so the table lookup only runs for printable ASCII
//     (the table itself marks them invalid, so the ordering only affects which message is produced,
//     not the outcome).
func ValidateHeaderKeyValue(key, value string) error {
	if key == "" {
		return fmt.Errorf("header key cannot be empty")
	}
	if len(key) > MaxHeaderKeyLen {
		return fmt.Errorf("header key too long (max %d)", MaxHeaderKeyLen)
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c < 0x20 || c == 0x7F {
			return fmt.Errorf("header key contains invalid characters")
		}
		// Non-ASCII bytes fail here: the table only covers 0..127, and a
		// multi-byte rune's lead byte is always >= 0x80.
		if c >= 0x80 || !validHeaderCharTable[c] {
			// Name the offending byte and its position: valid keys this
			// layer rejects (see the table's DELIBERATELY NARROW note) arrive
			// from real traffic, and "invalid character" alone sent users
			// hunting through the whole header for it.
			return fmt.Errorf("header key validation failed: invalid character %#02x at offset %d", c, i)
		}
	}

	if len(value) > MaxHeaderValueLen {
		return fmt.Errorf("header value too long")
	}

	// Same rule as IsValidHeaderString ("no control chars except tab, no
	// DEL"), inlined so the hot path takes no extra call.
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x20 && c != 0x09 {
			return fmt.Errorf("header value contains invalid characters")
		}
		if c == 0x7F {
			return fmt.Errorf("header value contains invalid characters")
		}
	}

	return nil
}

// validHeaderCharTable is a lookup table for valid HTTP header characters.
// Valid characters are: a-z, A-Z, 0-9, and '-' (hyphen).
//
// DELIBERATELY NARROWER than RFC 9110's tchar set ("!#$%&'*+-.^_`|~" plus
// alphanumerics): underscore-header names real traffic carries ("X_Custom_Header",
// nginx's underscores-as-dashes world) are REJECTED here, fail-closed. The
// list is a security policy, not an RFC mirror — widening it to full tchar is
// a deliberate (non-breaking, validation-relaxing) change, not a bug fix.
var validHeaderCharTable = [128]bool{
	// Digits 0-9 (0x30-0x39)
	0x30: true, true, true, true, true, true, true, true, true, true,
	// Uppercase A-Z (0x41-0x5A)
	0x41: true, true, true, true, true, true, true, true, true, true, // A-J
	0x4B: true, true, true, true, true, true, true, true, true, true, // K-T
	0x55: true, true, true, true, true, true, // U-Z
	// Hyphen (0x2D)
	0x2D: true,
	// Lowercase a-z (0x61-0x7A)
	0x61: true, true, true, true, true, true, true, true, true, true, // a-j
	0x6B: true, true, true, true, true, true, true, true, true, true, // k-t
	0x75: true, true, true, true, true, true, // u-z
}

// IsValidHeaderString checks if a string contains only valid characters for HTTP headers.
// It returns true if the string contains no control characters (except tab), DEL, or CR/LF.
// Optimized to use byte-level checks instead of rune iteration.
func IsValidHeaderString(s string) bool {
	// Fast path: check for common valid characters first
	// Most header values are printable ASCII
	for i := 0; i < len(s); i++ {
		c := s[i]
		// Allow printable ASCII (0x20-0x7E) and tab (0x09)
		// Block control characters (0x00-0x1F except 0x09), DEL (0x7F), CR (0x0D), LF (0x0A)
		if c < 0x20 {
			if c != 0x09 { // tab is allowed
				return false
			}
		} else if c == 0x7F {
			return false
		}
		// CR and LF are in the 0x00-0x1F range, already handled above
	}
	return true
}

// validateCookieName validates HTTP cookie names.
func validateCookieName(name string) error {
	return validateInputString(name, MaxCookieNameLen, "cookie name", func(r rune) error {
		if r == ';' || r == ',' {
			return fmt.Errorf("cookie name contains invalid characters")
		}
		return nil
	})
}

// validateCookieValue validates HTTP cookie values.
func validateCookieValue(value string) error {
	if len(value) > MaxCookieValueLen {
		return fmt.Errorf("cookie value too long")
	}

	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7F {
			return fmt.Errorf("cookie value contains invalid characters")
		}
	}
	return nil
}

// ValidateCookie validates an HTTP cookie's name, value, domain, and path attributes.
// Returns an error if cookie is nil or a set attribute fails validation.
func ValidateCookie(cookie *http.Cookie) error {
	if cookie == nil {
		return fmt.Errorf("cookie is nil")
	}
	if err := validateCookieName(cookie.Name); err != nil {
		return err
	}

	if err := validateCookieValue(cookie.Value); err != nil {
		return err
	}

	// Validate domain if set
	if cookie.Domain != "" {
		domainLen := len(cookie.Domain)
		if domainLen > MaxCookieDomainLen {
			return fmt.Errorf("cookie domain too long (max %d)", MaxCookieDomainLen)
		}
		for i, r := range cookie.Domain {
			if r < 0x20 || r == 0x7F {
				return fmt.Errorf("cookie domain contains invalid characters at position %d", i)
			}
		}
	}

	// Validate path if set
	if cookie.Path != "" {
		pathLen := len(cookie.Path)
		if pathLen > MaxCookiePathLen {
			return fmt.Errorf("cookie path too long (max %d)", MaxCookiePathLen)
		}
		for i, r := range cookie.Path {
			if r < 0x20 || r == 0x7F {
				return fmt.Errorf("cookie path contains invalid characters at position %d", i)
			}
		}
	}

	return nil
}
