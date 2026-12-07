package httpc

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/cybergodev/httpc/internal/engine"
	"github.com/cybergodev/httpc/internal/validation"
)

// WithJSON sets the request body as JSON and sets Content-Type to application/json.
// Convenience form of WithBody(data, BodyJSON).
// The value is JSON-encoded regardless of input type:
// a string "hello" is sent as the JSON value "hello" (quoted).
// To send raw JSON text or bytes verbatim,
// use WithBody(data) (auto) with an explicit Content-Type header instead.
// Returns an error if data is nil or cannot be encoded.
func WithJSON(data any) RequestOption {
	if data == nil {
		// Keep the format-specific nil message;
		// delegating to WithBody would surface its generic "request body cannot be nil" instead.
		return RequestOptionFunc(func(RequestMutator) error {
			return fmt.Errorf("%w (JSON data)", ErrNilBody)
		})
	}
	// Delegate the encode→SetBody→SetHeader sequence to WithBody's BodyJSON branch:
	// one implementation for both entry points (the applyFormBody pattern).
	return WithBody(data, BodyJSON)
}

// WithXML sets the request body as XML and sets Content-Type to application/xml.
// Convenience form of WithBody(data, BodyXML).
// The value is XML-encoded regardless of input type.
// Like WithJSON, encoding is unconditional: a string "hello" is XML-encoded as <string>hello</string>;
// to send raw XML text verbatim, use WithBody with an explicit Content-Type header.
// Returns an error if data is nil or cannot be encoded.
func WithXML(data any) RequestOption {
	if data == nil {
		// Keep the format-specific nil message; see WithJSON.
		return RequestOptionFunc(func(RequestMutator) error {
			return fmt.Errorf("%w (XML data)", ErrNilBody)
		})
	}
	// Delegate to WithBody's BodyXML branch; see WithJSON.
	return WithBody(data, BodyXML)
}

// encodeExplicitBody enforces the contract of the explicit body kinds —
// "forces JSON/XML encoding regardless of input type":
// string and []byte inputs are passed through the encoder,
// (a raw "hello" becomes the JSON value "hello"; a []byte becomes its base64 JSON form),
// instead of reaching the engine's verbatim string/[]byte branches.
// Every other type passes through unchanged: the engine's Build already marshals those per the kind,
// and io.Reader bodies keep their pass-through semantics (an encoder cannot consume a stream).
func encodeExplicitBody(data any, encode func(any) ([]byte, error)) (any, error) {
	switch data.(type) {
	case string, []byte:
		return encode(data)
	default:
		return data, nil
	}
}

// WithBody sets the request body with automatic or explicit type detection.
// When kind is BodyAuto (or omitted), the body type is auto-detected based on the input:
//   - string → text/plain
//   - []byte → application/octet-stream
//   - map[string]string → application/x-www-form-urlencoded
//   - *FormData → multipart/form-data
//   - io.Reader → passed through (no Content-Type set)
//   - other types → application/json (default)
//
// Note: when Security.MaxRequestBodySize is configured,
// io.Reader bodies are enforced at send time by a counting reader,
// which aborts the transfer once the limit is crossed (known body types are sized before sending).
//
// Ownership: a plain io.Reader body is consumed and CLOSED by the client, matching
// net/http semantics for request bodies. On a retry-enabled request the engine
// additionally buffers it in memory (capped by Retry.MaxRetryBodySize, default 8MB)
// before the first send, and larger streams fail fast as a validation error —
// pass []byte or *bytes.Reader to retain a reusable, size-known body.
//
// Explicit kinds (BodyJSON, BodyXML, BodyForm, BodyBinary, BodyMultipart) override auto-detection.
//
// Example:
//
//	// Auto-detect (JSON for struct/map)
//	result, err := client.Post(url, httpc.WithBody(data, httpc.BodyAuto))
//
//	// Explicit XML
//	result, err = client.Post(url, httpc.WithBody(data, httpc.BodyXML))
//
//	// Auto-detect omitted (same as BodyAuto)
//	result, err = client.Post(url, httpc.WithBody(data))
//
// Returns an error if data is nil,
// or if the body type is incompatible with the specified BodyKind:
// (e.g., BodyMultipart requires *FormData, BodyForm requires map[string]string or url.Values,
// BodyBinary requires []byte or string).
// Under BodyAuto an EMPTY []byte (len 0) is also rejected —
// "binary data cannot be empty", while an empty string is sent as a zero-length text/plain body —
// for an intentionally empty request body, omit the body option entirely or pass WithBody("").
func WithBody(data any, kind ...BodyKind) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if data == nil {
			return ErrNilBody
		}

		bodyKind := BodyAuto
		if len(kind) > 0 {
			bodyKind = kind[0]
		}
		// Reject out-of-range kinds instead of silently treating them as BodyAuto:
		// BodyKind is an untyped int enum,
		// so a computed value like BodyKind(42) would otherwise send an unintended Content-Type.
		// It matches the range checks on the other numeric options in this file.
		if bodyKind != BodyAuto && (bodyKind < BodyJSON || bodyKind > BodyMultipart) {
			return fmt.Errorf("%w: %d", ErrInvalidBodyKind, bodyKind)
		}

		switch bodyKind {
		case BodyJSON:
			v, err := encodeExplicitBody(data, json.Marshal)
			if err != nil {
				return fmt.Errorf("JSON encode failed: %w", err)
			}
			r.SetBody(v)
			r.SetHeader("Content-Type", "application/json")
		case BodyXML:
			v, err := encodeExplicitBody(data, xml.Marshal)
			if err != nil {
				return fmt.Errorf("XML encode failed: %w", err)
			}
			r.SetBody(v)
			r.SetHeader("Content-Type", "application/xml")
		case BodyForm:
			// Shared validate-then-encode path with WithForm (see applyFormBody),
			// so both entry points use identical ordering and cannot drift.
			if err := applyFormBody(r, data); err != nil {
				return err
			}
		case BodyBinary:
			binaryData, err := convertToBinary(data)
			if err != nil {
				return fmt.Errorf("convert to binary: %w", err)
			}
			r.SetBody(binaryData)
			r.SetHeader("Content-Type", "application/octet-stream")
		case BodyMultipart:
			formData, ok := data.(*FormData)
			if !ok || formData == nil {
				// A typed-nil passes the assertion,
				// but would panic the encoder at Build time —
				// fd.Fields on a nil pointer.
				return fmt.Errorf("multipart body requires non-nil *FormData, got %T", data)
			}
			r.SetBody(formData)
		case BodyAuto:
			fallthrough
		default:
			contentType, err := setAutoDetectedBody(r, data)
			if err != nil {
				return err
			}
			if contentType != "" {
				r.SetHeader("Content-Type", contentType)
			}
		}

		return nil
	})
}

// formBuilderPool reduces buffer allocations for building form-encoded strings.
// It pools *bytes.Buffer —
// NOT strings.Builder (whose Reset discards the backing array, retaining only the ~32-byte header);
// bytes.Buffer.Reset keeps the backing slice.
// String() itself returns an independent copy (the []byte→string conversion) —
// only Bytes() aliases the live buffer.
var formBuilderPool = sync.Pool{
	New: func() any { return &bytes.Buffer{} },
}

// formKeysPool reduces allocations for the scratch key slice —
// used to sort multi-field form maps in encodeFormFields (the facade twin of the engine's queryKeysPool).
// It stores *[]string because the stable pointer lets the backing array be reused;
// boxing a bare slice value into any would allocate a fresh slice header on every Put,
// defeating the pool.
var formKeysPool = sync.Pool{
	New: func() any {
		s := make([]string, 0, 4)
		return &s
	},
}

// maxFormKeys caps the pooled scratch slice to prevent memory bloat,
// matching the engine's maxQueryKeys guard.
const maxFormKeys = 64

// getFormKeys returns a pointer to a zero-length scratch slice for collecting form keys.
// Append through the pointer (*kp = append(*kp, ...)) so growth updates the shared header.
func getFormKeys() *[]string {
	kp, ok := formKeysPool.Get().(*[]string)
	if !ok || kp == nil {
		s := make([]string, 0, 4)
		return &s
	}
	*kp = (*kp)[:0]
	return kp
}

// putFormKeys returns a scratch key slice to the pool after clearing the live string references.
// clear zeroes len(*kp) slots only:
// key strings from earlier, larger forms remain reachable in the backing array,
// up to cap (bounded at maxFormKeys = 64), until overwritten by later use —
// the same bounded-residue trade-off the engine's putQueryKeys documents.
func putFormKeys(kp *[]string) {
	if kp == nil || cap(*kp) > maxFormKeys {
		return // oversized scratch is left for GC
	}
	clear(*kp)
	*kp = (*kp)[:0]
	formKeysPool.Put(kp)
}

// encodeFormFields encodes a map[string]string to url-encoded form string.
// Uses a pooled *bytes.Buffer (formBuilderPool) and a pooled scratch key slice (formKeysPool),
// to avoid the intermediate url.Values map and per-call key allocations.
// Writes escaped keys/values straight into the builder via AppendQueryEscape,
// avoiding the intermediate string allocations that QueryEscape would incur.
//
// Keys are sorted alphabetically before encoding,
// producing deterministic output matching url.Values.Encode() semantics —
// the consistent wire format matters for test determinism, request signing/HMAC, and caching.
func encodeFormFields(data map[string]string) string {
	if len(data) == 0 {
		return ""
	}

	sb, ok := formBuilderPool.Get().(*bytes.Buffer)
	if !ok || sb == nil {
		sb = &bytes.Buffer{}
	}
	sb.Reset()
	sb.Grow(len(data) * 32)

	if len(data) == 1 {
		// Single field skips the key scratch slice: nothing to sort,
		// and the one-field form is the common case —
		// mirrors the engine's appendQueryParams single fast path.
		for k, v := range data {
			engine.AppendQueryEscape(sb, k)
			sb.WriteByte('=')
			engine.AppendQueryEscape(sb, v)
		}
	} else {
		// Sort keys for deterministic encoding (matches url.Values.Encode behavior).
		kp := getFormKeys()
		for k := range data {
			*kp = append(*kp, k)
		}
		slices.Sort(*kp)

		for i, k := range *kp {
			if i > 0 {
				sb.WriteByte('&')
			}
			engine.AppendQueryEscape(sb, k)
			sb.WriteByte('=')
			engine.AppendQueryEscape(sb, data[k])
		}
		putFormKeys(kp)
	}

	result := sb.String() // String() copies; nothing aliases the pooled buffer
	if sb.Cap() <= 4096 {
		formBuilderPool.Put(sb)
	}
	return result
}

// convertToForm converts data to url-encoded form string.
func convertToForm(data any) (string, error) {
	switch v := data.(type) {
	case map[string]string:
		if v == nil {
			return "", fmt.Errorf("form data cannot be nil")
		}
		return encodeFormFields(v), nil
	case url.Values:
		if v == nil {
			return "", fmt.Errorf("form data cannot be nil")
		}
		return v.Encode(), nil
	default:
		return "", fmt.Errorf("form body requires map[string]string or url.Values, got %T", data)
	}
}

// applyFormBody is the single shared validate-then-encode path for the two form-body entry points,
// WithForm and WithBody(data, BodyForm): validation runs before encoding,
// so both entry points reject invalid input identically.
func applyFormBody(r RequestMutator, data any) error {
	if err := validateFormInput(data); err != nil {
		return err
	}
	encoded, err := convertToForm(data)
	if err != nil {
		return err
	}
	r.SetBody(encoded)
	r.SetHeader("Content-Type", "application/x-www-form-urlencoded")
	return nil
}

// convertToBinary converts data to []byte for binary body.
func convertToBinary(data any) ([]byte, error) {
	switch v := data.(type) {
	case []byte:
		if len(v) == 0 {
			return nil, fmt.Errorf("binary data cannot be empty")
		}
		return v, nil
	case string:
		if v == "" {
			return nil, fmt.Errorf("binary data cannot be empty")
		}
		return []byte(v), nil
	default:
		return nil, fmt.Errorf("binary body requires []byte or string, got %T", data)
	}
}

// setAutoDetectedBody sets body with auto-detected content type.
// Returns the content type to set, or empty string if no Content-Type should be set.
func setAutoDetectedBody(r RequestMutator, data any) (string, error) {
	switch v := data.(type) {
	case string:
		r.SetBody(v)
		return "text/plain; charset=utf-8", nil
	case []byte:
		// Empty and nil are rejected by the shared gate (convertToBinary) —
		// one owner of "binary data cannot be empty" (shared with WithBinary and BodyBinary's branch).
		if _, err := convertToBinary(v); err != nil {
			return "", err
		}
		r.SetBody(v)
		return "application/octet-stream", nil
	case *FormData:
		if v == nil {
			return "", fmt.Errorf("form data cannot be nil")
		}
		r.SetBody(v)
		// Content-Type will be set by multipart writer with boundary
		return "", nil
	case io.Reader:
		r.SetBody(v)
		// Don't set Content-Type for raw reader, let caller handle it
		return "", nil
	case map[string]string:
		if v == nil {
			return "", fmt.Errorf("form data cannot be nil")
		}
		// Routed through applyFormBody;
		// auto-detected form bodies get the same field validation as WithForm;
		// Content-Type is set by applyFormBody,
		// hence the empty return.
		if err := applyFormBody(r, v); err != nil {
			return "", err
		}
		return "", nil
	default:
		r.SetBody(data)
		return "application/json", nil
	}
}

// WithForm sets the request body as URL-encoded form data.
// Each field key and value is validated for control characters and size limits.
// Convenience form of WithBody(data, BodyForm).
// Returns an error if data is nil,
// or if any field key or value contains control characters or exceeds the maximum length.
func WithForm(data map[string]string) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if data == nil {
			return fmt.Errorf("form data cannot be nil")
		}
		// Shared validate-then-encode path with WithBody(BodyForm) (see applyFormBody).
		return applyFormBody(r, data)
	})
}

// validateFormKey checks a form field key (name) for emptiness, length, and control characters.
// Less restrictive than header validation — allows underscores, dots, brackets,
// and other characters valid in form field names.
func validateFormKey(key string) error {
	if key == "" {
		return fmt.Errorf("form field key cannot be empty")
	}
	if len(key) > validation.MaxHeaderKeyLen {
		return fmt.Errorf("form field key too long: %s (max %d)", key, validation.MaxHeaderKeyLen)
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x20 || key[i] == 0x7F {
			return fmt.Errorf("form field key %q contains control characters", key)
		}
	}
	return nil
}

// validateFormValue checks a single form field value for size and control characters.
// The key is used only for error context.
func validateFormValue(key, value string) error {
	if len(value) > validation.MaxValueLen {
		return fmt.Errorf("form field value too long for key %s (max %d)", key, validation.MaxValueLen)
	}
	for i := 0; i < len(value); i++ {
		if (value[i] < 0x20 && value[i] != 0x09) || value[i] == 0x7F {
			return fmt.Errorf("form field value for key %q contains control characters", key)
		}
	}
	return nil
}

// validateFormField checks form field key and value for control characters and size limits.
// Convenience wrapper around validateFormKey + validateFormValue.
func validateFormField(key, value string) error {
	if err := validateFormKey(key); err != nil {
		return err
	}
	return validateFormValue(key, value)
}

// validateFormInput validates all fields in form input data.
// Handles both map[string]string and url.Values,
// keeping validation consistent regardless of the input type used.
// Rejects nil inputs so validation (not encoding) is the single gatekeeper for invalid data.
// Fields are validated in sorted key order,
// so the reported offending field is deterministic —
// regardless of map iteration order (see WithHeaderMap).
func validateFormInput(data any) error {
	switch v := data.(type) {
	case map[string]string:
		if v == nil {
			return fmt.Errorf("form data cannot be nil")
		}
		keys := sortedKeys(v)
		for _, k := range keys {
			if err := validateFormField(k, v[k]); err != nil {
				return err
			}
		}
	case url.Values:
		if v == nil {
			return fmt.Errorf("form data cannot be nil")
		}
		keys := sortedKeys(v)
		for _, k := range keys {
			// Validate the key once (covers the case of a key with no values,
			// which the per-value loop below would skip).
			if err := validateFormKey(k); err != nil {
				return err
			}
			for _, val := range v[k] {
				if err := validateFormValue(k, val); err != nil {
					return err
				}
			}
		}
	default:
		return fmt.Errorf("form data must be map[string]string or url.Values, got %T", data)
	}
	return nil
}

// WithFormData sets the request body as multipart/form-data.
// Convenience form of WithBody(data, BodyMultipart).
//
// Concurrency: the *FormData is used as-is, not copied.
// A single FormData value must not be shared across concurrently executing requests —
// the WithFile option mutates its Files map in place,
// and concurrent requests sharing one value would race on that map.
//
// Validation: field names, filenames, and per-file ContentType values,
// when containing control characters (CR/LF/NUL/DEL, etc.), are rejected —
// they would otherwise allow MIME header injection in the outgoing body.
// The same check runs at the encoding layer,
// so a FormData constructed directly (not via WithFile) is subject to identical limits.
// A nil *FileData map entry fails the request rather than silently dropping the file.
// Returns an error if data is nil.
func WithFormData(data *FormData) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if data == nil {
			return fmt.Errorf("form data cannot be nil")
		}
		r.SetBody(data)
		return nil
	})
}

// validateFileNames applies the field-name/filename validation ladder shared
// by WithFile and WithFileStream: non-empty, ValidateFieldName on both, and
// the bare-name degenerate "." rejected. Single definition so the two options
// cannot drift on exactly the rules every file part must pass.
func validateFileNames(fieldName, filename string) error {
	if fieldName == "" {
		return fmt.Errorf("field name cannot be empty")
	}
	if filename == "" {
		return fmt.Errorf("filename cannot be empty")
	}
	if err := validation.ValidateFieldName(fieldName, "field name"); err != nil {
		return fmt.Errorf("invalid field name: %w", err)
	}
	if err := validation.ValidateFieldName(filename, "filename"); err != nil {
		return fmt.Errorf("invalid filename: %w", err)
	}
	// ValidateFieldName has already rejected separators and ".." components,
	// so the filename is a bare name here; the only surviving degenerate is the current-directory spelling.
	if filename == "." {
		return fmt.Errorf("invalid filename: %q", filename)
	}
	return nil
}

// WithFile adds a file upload to the request as multipart/form-data.
// Multiple WithFile options merge their files into a single multipart body;
// the same field name is overwritten. Any non-form body set earlier is replaced.
// A field name already used by a stream part (WithFileStream/WithFileFromPath) is rejected:
// two same-named parts are ambiguous (servers disagree on which wins), whatever the option order.
// The merge mutates the request's existing *FormData in place —
// see the WithFormData doc for why a FormData value must not be shared across concurrent requests.
// Only bare filenames are accepted: path separators, traversal sequences (".."),
// and the name "." are rejected outright (not resolved).
// Returns an error if fieldName or filename is empty, contains a path separator or "..",
// is ".", or otherwise fails field-name validation.
func WithFile(fieldName, filename string, content []byte) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if err := validateFileNames(fieldName, filename); err != nil {
			return err
		}

		// Merge into an existing FormData body so multiple WithFile options upload together;
		// any other body type (including a typed nil) is replaced.
		if existing, ok := r.Body().(*FormData); ok && existing != nil {
			// Mirror appendStreamFile's collision guard in the other direction:
			// a buffered part may not shadow an earlier stream part of the same name.
			for i := range existing.Streams {
				if existing.Streams[i].FieldName == fieldName {
					return fmt.Errorf("file field %q already used by a stream part", fieldName)
				}
			}
			if existing.Files == nil {
				existing.Files = make(map[string]*FileData, 1)
			}
			existing.Files[fieldName] = &FileData{
				Filename: filename,
				Content:  content,
			}
		} else {
			r.SetBody(&FormData{
				Files: map[string]*FileData{
					fieldName: {
						Filename: filename,
						Content:  content,
					},
				},
			})
		}
		return nil
	})
}

// WithFileStream adds a STREAMED file upload to the request as multipart/form-data:
// the content is read from src at send time and never buffered in memory,
// so uploads of arbitrary size cost constant memory.
// Merge semantics mirror WithFile (appended to the request's existing *FormData;
// any non-form body set earlier is replaced;
// the same field name must not appear in Files or twice in streams).
//
// io.Reader sources are single-shot:
// the request is sent with Transfer-Encoding: chunked (no exact Content-Length),
// 307/308 redirects are returned unfollowed (the body cannot be replayed),
// and enabling retries on the request fails fast — the reader is exhausted after the first attempt.
// Use WithFileFromPath for exact Content-Length, redirect replay, and retry support.
// Returns an error if fieldName or filename is empty or invalid, src is nil,
// or fieldName duplicates an existing file or stream part.
func WithFileStream(fieldName, filename string, src io.Reader) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if err := validateFileNames(fieldName, filename); err != nil {
			return err
		}
		if src == nil {
			return fmt.Errorf("stream source cannot be nil")
		}
		return appendStreamFile(r, StreamFileData{
			FieldName: fieldName,
			Filename:  filename,
			Reader:    src,
		})
	})
}

// WithFileFromPath adds a file upload streamed from disk:
// the file is opened at send time (never loaded into memory),
// the request carries an exact Content-Length derived from the file size,
// 307/308 redirects replay by re-opening the file, and retries re-open it per attempt.
// A file that changes size between request build and send fails the request,
// instead of uploading truncated content.
//
// filename defaults to the base name of path,
// and is validated like WithFile's (bare names only: no separators, no "..").
// Merge semantics mirror WithFileStream.
// Returns an error if fieldName is empty or invalid, or path is empty, ends in a separator,
// or does not end in a usable filename.
func WithFileFromPath(fieldName, path string) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if fieldName == "" {
			return fmt.Errorf("field name cannot be empty")
		}
		if err := validation.ValidateFieldName(fieldName, "field name"); err != nil {
			return fmt.Errorf("invalid field name: %w", err)
		}
		if path == "" {
			return fmt.Errorf("file path cannot be empty")
		}
		if path == "." || strings.HasSuffix(path, "/") || strings.HasSuffix(path, "\\") {
			return fmt.Errorf("invalid file path: %q", path)
		}
		// The derived filename is what lands in Content-Disposition,
		// so it must pass the same bare-name gates as WithFile's.
		// filepath.Base is GOOS-specific (backslashes are not separators on Unix),
		// so both separator styles are checked explicitly,
		// rather than relying on the token validator to catch them.
		filename := filepath.Base(filepath.Clean(path))
		if filename == "." || filename == string(filepath.Separator) ||
			strings.ContainsAny(filename, `/\`) || strings.Contains(filename, "..") {
			return fmt.Errorf("path %q does not end in a usable filename", path)
		}
		if err := validation.ValidateFieldName(filename, "filename"); err != nil {
			return fmt.Errorf("invalid filename derived from path: %w", err)
		}
		return appendStreamFile(r, StreamFileData{
			FieldName: fieldName,
			Filename:  filename,
			Path:      path,
		})
	})
}

// appendStreamFile merges one StreamFileData into the request's FormData,
// mirroring WithFile's in-place merge,
// and rejecting a field name that would produce two same-named parts (one in Files,
// one in Streams — servers disagree on which wins, so the ambiguity is refused).
func appendStreamFile(r RequestMutator, sf StreamFileData) error {
	existing, ok := r.Body().(*FormData)
	if !ok || existing == nil {
		existing = &FormData{}
		r.SetBody(existing)
	}
	if _, dup := existing.Files[sf.FieldName]; dup {
		return fmt.Errorf("stream field %q already used by a buffered file part", sf.FieldName)
	}
	for i := range existing.Streams {
		if existing.Streams[i].FieldName == sf.FieldName {
			return fmt.Errorf("stream field %q already used by another stream part", sf.FieldName)
		}
	}
	existing.Streams = append(existing.Streams, sf)
	return nil
}

// WithBinary sets binary data as the request body with an optional content type.
// Returns an error if data is empty (nil or zero length —
// the shared convertToBinary gate,
// matching WithBody(BodyBinary)) or the content type contains invalid characters.
func WithBinary(data []byte, contentType ...string) RequestOption {
	return RequestOptionFunc(func(r RequestMutator) error {
		if _, err := convertToBinary(data); err != nil {
			return err
		}

		ct := "application/octet-stream"
		if len(contentType) > 0 && contentType[0] != "" {
			ct = contentType[0]
		}
		if err := validation.ValidateHeaderKeyValue("Content-Type", ct); err != nil {
			return fmt.Errorf("invalid content type: %w", err)
		}

		r.SetBody(data)
		r.SetHeader("Content-Type", ct)
		return nil
	})
}
