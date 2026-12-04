// Package types provides shared type definitions used across the httpc library.
// This package eliminates interface duplication between public and internal layers,
// enabling compile-time type checking without runtime type assertions.
package types

import "io"

// FormData represents multipart form data for HTTP requests.
// It contains both text fields and file uploads.
//
// Example:
//
//	form := &types.FormData{
//	    Fields: map[string]string{
//	        "username": "john",
//	        "email": "john@example.com",
//	    },
//	    Files: map[string]*types.FileData{
//	        "avatar": {
//	            Filename:    "avatar.png",
//	            Content:     imageData,
//	            ContentType: "image/png",
//	        },
//	    },
//	}
//	client.Post("/upload", httpc.WithFormData(form))
//
// Streams adds large uploads that must not be buffered in memory (see
// StreamFileData): a FormData with Streams is serialized part-by-part at send
// time instead of into one in-memory buffer.
type FormData struct {
	// Fields contains the text form fields.
	Fields map[string]string
	// Files contains the file uploads mapped by field name.
	Files map[string]*FileData
	// Streams contains file uploads streamed from an io.Reader or a file
	// path at send time. Parts are ordered fields, then Files, then Streams.
	// Populated via WithFileStream/WithFileFromPath; see StreamFileData for
	// the retry/redirect semantics of each source kind.
	Streams []StreamFileData
}

// FileData represents a file to be uploaded in a multipart form.
// It contains the filename, file content, and content type.
type FileData struct {
	// Filename is the name of the file as sent to the server.
	Filename string
	// Content is the raw file content.
	Content []byte
	// ContentType is the MIME type of the file (e.g., "image/png", "application/pdf").
	ContentType string
}

// StreamFileData is one streamed multipart file upload. Exactly one of Reader
// or Path must be set (validated at request build):
//
//   - Path sources are re-openable: the request sends an exact
//     Content-Length (stat-derived), can be replayed on 307/308 redirects,
//     and is safe to retry — each attempt re-opens the file. A file that
//     changes size between build and send fails the request instead of
//     uploading truncated content.
//
//   - Reader sources are single-shot: the request is sent chunked
//     (Transfer-Encoding: chunked) unless every source is a Path, 307/308
//     redirects are returned unfollowed (the body cannot be replayed), and
//     enabling retries on such a request fails fast — an exhausted reader
//     would silently upload an empty body on the second attempt.
type StreamFileData struct {
	// FieldName is the form field name of the part.
	FieldName string
	// Filename is the name of the file as sent to the server.
	Filename string
	// ContentType is the MIME type of the part; empty means
	// application/octet-stream, matching FileData.
	ContentType string
	// Reader is a single-shot content source. Exactly one of Reader/Path
	// must be non-nil/non-empty.
	Reader io.Reader
	// Path is a re-openable on-disk content source.
	Path string
}
