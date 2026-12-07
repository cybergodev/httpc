package httpc

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

// ============================================================================
// DOWNLOAD TESTS - File downloads, resume, progress tracking
// ============================================================================

// TestDownload_HappyPath consolidates the former Basic / EmptyFile /
// LargeFile / CreateDirectories tests (identical scaffold; only content size
// and path nesting varied).
func TestDownload_HappyPath(t *testing.T) {
	tests := []struct {
		name        string
		contentSize int
		nestedDirs  int // directory levels below the temp dir
		wantSpeed   bool
	}{
		{"basic file", 15, 0, false},
		{"empty file", 0, 0, false},
		{"1MB file", 1024 * 1024, 0, true},
		{"nested directories created", 12, 2, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content := []byte(strings.Repeat("x", tt.contentSize))
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Length", fmt.Sprintf("%d", len(content)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(content)
			}))
			defer server.Close()

			config := DefaultConfig()
			config.Security.AllowPrivateIPs = true
			client, err := New(config)
			if err != nil {
				t.Fatalf("New() failed: %v", err)
			}
			defer func() { _ = client.Close() }()

			filePath := filepath.Join(t.TempDir(), "file.bin")
			for range tt.nestedDirs {
				filePath = filepath.Join(filepath.Dir(filePath), "sub", filepath.Base(filePath))
			}

			result, err := client.Download(context.Background(), server.URL, &DownloadConfig{FilePath: filePath})
			if err != nil {
				t.Fatalf("Download failed: %v", err)
			}
			if result.FilePath != filePath {
				t.Errorf("file path = %s, want %s", result.FilePath, filePath)
			}
			if result.BytesWritten != int64(tt.contentSize) {
				t.Errorf("bytes written = %d, want %d", result.BytesWritten, tt.contentSize)
			}
			if result.StatusCode != 200 {
				t.Errorf("status = %d, want 200", result.StatusCode)
			}
			if tt.wantSpeed && result.AverageSpeed <= 0 {
				t.Error("AverageSpeed should be positive for a non-empty download")
			}

			fileInfo, err := os.Stat(filePath)
			if err != nil {
				t.Fatalf("File not created: %v", err)
			}
			if fileInfo.Size() != int64(tt.contentSize) {
				t.Errorf("file size = %d, want %d", fileInfo.Size(), tt.contentSize)
			}
		})
	}
}

// TestDownload_BodyExceedsLimit verifies that a download larger than
// Security.MaxResponseBodySize fails loudly instead of silently truncating
// the file at the limit. The streaming path used to hit the limit reader's
// synthetic EOF and report success, writing a corrupted (truncated) file.
func TestDownload_BodyExceedsLimit(t *testing.T) {
	content := []byte(strings.Repeat("x", 2000)) // server serves 2000 bytes

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(content)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(content)
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	config.Security.MaxResponseBodySize = 1000
	client, err := New(config)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	tempDir := t.TempDir()

	// Body exactly at the limit: must succeed (limit is inclusive).
	exactPath := filepath.Join(tempDir, "exact.bin")
	exactServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(content[:1000])
	}))
	defer exactServer.Close()
	result, err := client.Download(context.Background(), exactServer.URL, &DownloadConfig{FilePath: exactPath})
	if err != nil {
		t.Fatalf("Download at exact limit should succeed, got: %v", err)
	}
	if result.BytesWritten != 1000 {
		t.Errorf("Exact-limit download: expected 1000 bytes, got %d", result.BytesWritten)
	}

	// Body over the limit: must fail and leave no file behind.
	overPath := filepath.Join(tempDir, "over.bin")
	result, err = client.Download(context.Background(), server.URL, &DownloadConfig{FilePath: overPath})
	if err == nil {
		t.Fatalf("Download over limit should fail, got success with %d bytes", result.BytesWritten)
	}
	if !strings.Contains(err.Error(), "exceeds size limit") {
		t.Errorf("Expected size-limit error, got: %v", err)
	}
	if _, statErr := os.Stat(overPath); statErr == nil {
		t.Error("Truncated download file should have been removed on failure")
	}
}

// (TestDownload_WithProgress — client.Download e2e with a progress callback —
// was removed as one of three progress-callback tests. The kept coverage:
// TestWriteDownloadBody_ProgressCallback (unit, asserts the final
// downloaded/total values) and TestDownload_PackageLevel/WithProgressCallback
// (e2e; the package-level Download delegates to the default client's
// Download, so the client path with a callback is still exercised.)

func TestDownload_WithTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("slow response"))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	config.Timeouts.Request = 100 * time.Millisecond
	client, _ := New(config)
	defer func() { _ = client.Close() }()

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "timeout-test.txt")

	_, err := client.Download(context.Background(), server.URL, &DownloadConfig{FilePath: filePath})
	if err == nil {
		t.Error("Expected timeout error")
	}
}

func TestDownload_ResumeNotSupported(t *testing.T) {
	content := []byte("test content")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Server doesn't support range requests
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(content)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(content)
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	client, _ := New(config)
	defer func() { _ = client.Close() }()

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "resume-test.txt")

	// Create partial file
	_ = os.WriteFile(filePath, []byte("partial"), 0644)

	opts := &DownloadConfig{
		FilePath:       filePath,
		ResumeDownload: true,
	}

	result, err := client.Download(context.Background(), server.URL, opts)
	if err == nil {
		t.Fatal("Expected error when server does not support range requests")
	}
	if result != nil {
		t.Fatal("Expected nil result when server does not support range requests")
	}
	if !strings.Contains(err.Error(), "does not support range requests") {
		t.Errorf("Error should mention range requests, got: %v", err)
	}
}

func TestDownload_PartialContent(t *testing.T) {
	fullContent := []byte("full file content here")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rangeHeader := r.Header.Get("Range")
		if rangeHeader != "" {
			// Support range requests
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 7-%d/%d", len(fullContent)-1, len(fullContent)))
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(fullContent)-7))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(fullContent[7:])
		} else {
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(fullContent)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(fullContent)
		}
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	client, _ := New(config)
	defer func() { _ = client.Close() }()

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "partial-test.txt")

	// Create partial file
	_ = os.WriteFile(filePath, []byte("partial"), 0644)

	opts := &DownloadConfig{
		FilePath:       filePath,
		ResumeDownload: true,
	}

	result, err := client.Download(context.Background(), server.URL, opts)
	if err != nil {
		t.Fatalf("Download failed: %v", err)
	}

	if result.StatusCode != http.StatusPartialContent {
		t.Errorf("Expected status 206, got %d", result.StatusCode)
	}
}

func TestDownload_InvalidPath(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("content"))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	client, _ := New(config)
	defer func() { _ = client.Close() }()

	// Invalid path with directory traversal attempt
	_, err := client.Download(context.Background(), server.URL, &DownloadConfig{FilePath: "../../../etc/passwd"})
	if err == nil {
		t.Error("Expected error for invalid path")
	}
}

func TestDownload_FileAlreadyExists(t *testing.T) {
	content := []byte("new content")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(content)
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	client, _ := New(config)
	defer func() { _ = client.Close() }()

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "existing.txt")

	// Create existing file
	_ = os.WriteFile(filePath, []byte("old content"), 0644)

	// Try download without overwrite
	opts := &DownloadConfig{
		FilePath:  filePath,
		Overwrite: false,
	}
	_, err := client.Download(context.Background(), server.URL, opts)
	if err == nil {
		t.Error("Expected error when file exists and overwrite is false")
	}

	// Try with overwrite
	opts.Overwrite = true
	result, err := client.Download(context.Background(), server.URL, opts)
	if err != nil {
		t.Fatalf("Download with overwrite failed: %v", err)
	}
	if result.BytesWritten != int64(len(content)) {
		t.Errorf("Expected %d bytes, got %d", len(content), result.BytesWritten)
	}
}

// TestDownload_CreateDirectories was folded into TestDownload_HappyPath
// ("nested directories created" row).

// (TestResult_SaveToFile — the happy path — moved to response_test.go, beside
// TestResult_SaveToFile_Boundaries, so result.go's SaveToFile has one home.)

// ----------------------------------------------------------------------------
// Package-Level Download Functions
// ----------------------------------------------------------------------------

func TestDownload_PackageLevel(t *testing.T) {
	t.Run("WithFilePath", func(t *testing.T) {
		content := []byte("package level download test")
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(content)
		}))
		defer server.Close()

		// Setup default client
		config := TestingConfig()
		client, _ := New(config)
		_ = SetDefaultClient(client)
		defer func() { _ = CloseDefaultClient() }() // best-effort cleanup

		tempDir := t.TempDir()
		filePath := filepath.Join(tempDir, "pkg-level-test.txt")

		result, err := Download(context.Background(), server.URL, &DownloadConfig{FilePath: filePath})
		if err != nil {
			t.Fatalf("Download failed: %v", err)
		}

		if result.BytesWritten != int64(len(content)) {
			t.Errorf("Expected %d bytes, got %d", len(content), result.BytesWritten)
		}

		// BytesWritten reports success; verify the file itself holds the content.
		data, err := os.ReadFile(filePath)
		if err != nil {
			t.Fatalf("ReadFile failed: %v", err)
		}
		if string(data) != string(content) {
			t.Errorf("file content mismatch: got %q, want %q", data, content)
		}
	})

	t.Run("WithProgressCallback", func(t *testing.T) {
		content := []byte("download with options test")
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(content)
		}))
		defer server.Close()

		// Setup default client
		config := TestingConfig()
		client, _ := New(config)
		_ = SetDefaultClient(client)
		defer func() { _ = CloseDefaultClient() }() // best-effort cleanup

		tempDir := t.TempDir()
		filePath := filepath.Join(tempDir, "opts-test.txt")

		progressCalled := false
		opts := &DownloadConfig{
			FilePath: filePath,
			ProgressCallback: func(downloaded, total int64, speed float64) {
				progressCalled = true
			},
		}

		result, err := Download(context.Background(), server.URL, opts)
		if err != nil {
			t.Fatalf("Download failed: %v", err)
		}

		if result.BytesWritten != int64(len(content)) {
			t.Errorf("Expected %d bytes, got %d", len(content), result.BytesWritten)
		}
		if !progressCalled {
			t.Error("Progress callback was not called")
		}
	})
}

// ----------------------------------------------------------------------------
// Edge Cases
// ----------------------------------------------------------------------------

func TestDownload_EdgeCases(t *testing.T) {
	t.Run("EmptyFilePath", func(t *testing.T) {
		config := DefaultConfig()
		config.Security.AllowPrivateIPs = true
		client, _ := New(config)
		defer func() { _ = client.Close() }()

		_, err := client.Download(context.Background(), "http://example.com/file.txt", &DownloadConfig{FilePath: ""})
		if err == nil {
			t.Error("Expected error for empty file path")
		}
	})

	t.Run("NilOptions", func(t *testing.T) {
		config := DefaultConfig()
		config.Security.AllowPrivateIPs = true
		client, _ := New(config)
		defer func() { _ = client.Close() }()

		_, err := client.Download(context.Background(), "http://example.com/file.txt", nil)
		if err == nil {
			t.Error("Expected error for nil options")
		}
	})

	t.Run("InvalidURL", func(t *testing.T) {
		config := DefaultConfig()
		config.Security.AllowPrivateIPs = true
		client, _ := New(config)
		defer func() { _ = client.Close() }()

		for _, u := range []string{"://invalid", "not a url", ""} {
			_, err := client.Download(context.Background(), u, &DownloadConfig{FilePath: filepath.Join(t.TempDir(), "out.bin")})
			if err == nil {
				t.Errorf("Expected error for invalid URL %q", u)
			}
		}
	})

	t.Run("DefaultDownloadConfig", func(t *testing.T) {
		opts := DefaultDownloadConfig()

		// The former assertion here was a tautology (assign then compare the
		// same variable). Meaningful default: no fixed output path, and the
		// destructive/resume behaviors opt-in only.
		if opts.FilePath != "" {
			t.Errorf("Expected empty default FilePath, got %q", opts.FilePath)
		}
		if opts.Overwrite {
			t.Error("Expected Overwrite=false by default")
		}
		if opts.ResumeDownload {
			t.Error("Expected ResumeDownload=false by default")
		}
	})
}

// ----------------------------------------------------------------------------
// Security Tests - prepareFilePath
// ----------------------------------------------------------------------------

func TestPrepareFilePath_Security(t *testing.T) {
	t.Run("Empty path", func(t *testing.T) {
		_, err := prepareFilePath("")
		if err == nil {
			t.Error("Expected error for empty path")
		}
		if err != ErrEmptyFilePath {
			t.Errorf("Expected ErrEmptyFilePath, got %v", err)
		}
	})

	t.Run("UNC path rejection", func(t *testing.T) {
		uncPaths := []string{
			"\\\\server\\share\\file.txt",
			"//server/share/file.txt",
			"\\/server/share/file.txt",               // mixed separators: Clean canonicalizes to \\server\share
			"/\\server/share/file.txt",               // mixed separators, opposite order
			"\\/localhost/c$/windows/system32/x.exe", // admin-share spelling
		}

		for _, path := range uncPaths {
			_, err := prepareFilePath(path)
			if err == nil {
				t.Errorf("Expected UNC path rejection for: %s", path)
			}
			if err != nil && !strings.Contains(err.Error(), "UNC") {
				t.Errorf("Expected UNC error message for: %s, got: %v", path, err)
			}
		}
	})

	t.Run("Control characters rejection", func(t *testing.T) {
		controlCharPaths := []string{
			"/tmp/file\x00name.txt", // null byte
			"/tmp/file\x01name.txt", // SOH
			"/tmp/file\x1fname.txt", // US
			"/tmp/file\x7fname.txt", // DEL
		}

		for _, path := range controlCharPaths {
			_, err := prepareFilePath(path)
			if err == nil {
				t.Errorf("Expected control character rejection for path with byte: %q", path)
			}
			if err != nil && !strings.Contains(err.Error(), "invalid characters") {
				t.Errorf("Expected invalid characters error for: %q, got: %v", path, err)
			}
		}
	})

	t.Run("Path too long", func(t *testing.T) {
		// Create a path longer than maxFilePathLen (4096)
		longPath := "/tmp/" + strings.Repeat("a", 4100)
		_, err := prepareFilePath(longPath)
		if err == nil {
			t.Error("Expected error for path too long")
		}
		if err != nil && !strings.Contains(err.Error(), "too long") {
			t.Errorf("Expected 'too long' error, got: %v", err)
		}
	})

	t.Run("Path traversal detection", func(t *testing.T) {
		traversalPaths := []string{
			"../../../etc/passwd",
		}
		// Backslash is a path separator only on Windows; on Unix it is a legal
		// filename character, so the traversal expectation cannot hold there
		// (this suite runs under -race on Linux containers).
		if runtime.GOOS == "windows" {
			traversalPaths = append(traversalPaths, `..\..\..\windows\system32`)
		}

		for _, path := range traversalPaths {
			_, err := prepareFilePath(path)
			if err == nil {
				t.Errorf("Expected path traversal rejection for: %s", path)
			}
		}
	})

	t.Run("Parent directory is a file", func(t *testing.T) {
		// A path component occupied by an existing FILE makes MkdirAll fail —
		// the last line of defense before the download lock is taken.
		blocker := filepath.Join(t.TempDir(), "blocker")
		if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := prepareFilePath(filepath.Join(blocker, "sub", "file.txt"))
		if err == nil || !strings.Contains(err.Error(), "create directories") {
			t.Errorf("prepareFilePath under a file parent = %v, want MkdirAll failure", err)
		}
	})

	t.Run("Valid path accepted", func(t *testing.T) {
		tempDir := t.TempDir()
		validPath := filepath.Join(tempDir, "subdir", "file.txt")

		_, err := prepareFilePath(validPath)
		if err != nil {
			t.Errorf("Valid path should be accepted: %v", err)
		}

		// Verify directory was created
		if _, err := os.Stat(filepath.Dir(validPath)); os.IsNotExist(err) {
			t.Error("Expected parent directory to be created")
		}
	})

	t.Run("Symlink rejection", func(t *testing.T) {
		tempDir := t.TempDir()

		// Create a symlink (skip on Windows if not admin)
		targetPath := filepath.Join(tempDir, "target.txt")
		_ = os.WriteFile(targetPath, []byte("target"), 0644)

		symlinkPath := filepath.Join(tempDir, "link.txt")
		err := os.Symlink(targetPath, symlinkPath)
		if err != nil {
			// Skip if symlinks not supported (Windows without admin)
			t.Skipf("Symlink not supported: %v", err)
		}

		// prepareFilePath should reject the symlink
		_, err = prepareFilePath(symlinkPath)
		if err == nil {
			t.Error("Expected symlink rejection")
		}
		if err != nil && !strings.Contains(err.Error(), "symlink") {
			t.Errorf("Expected symlink error, got: %v", err)
		}
	})
	t.Run("Max length path accepted", func(t *testing.T) {
		tempDir := t.TempDir()
		maxLenPath := filepath.Join(tempDir, strings.Repeat("a", 4096-len(tempDir)-1))
		_, err := prepareFilePath(maxLenPath)
		if err != nil {
			t.Errorf("Max length path should be accepted: %v", err)
		}
	})

	// System-path denial through the full prepareFilePath wiring (TestIsSystemPath
	// pins the predicate itself): a protected directory must be rejected as a
	// download destination, not just flagged by the predicate.
	t.Run("System path denied", func(t *testing.T) {
		systemPath := map[string]string{
			"windows": `C:\Windows\Temp\httpc-e2e-evil.exe`,
			"darwin":  "/usr/bin/httpc-e2e-evil",
			"linux":   "/etc/httpc-e2e-evil",
		}[runtime.GOOS]
		if systemPath == "" {
			t.Skipf("no system-path pin for GOOS=%s", runtime.GOOS)
		}
		_, err := prepareFilePath(systemPath)
		if err == nil || !strings.Contains(err.Error(), "system path") {
			t.Errorf("prepareFilePath(%q) = %v, want system-path denial", systemPath, err)
		}
	})
}

func TestPrepareFilePath_ValidPaths(t *testing.T) {
	tests := []struct {
		name string
		path string
	}{
		{"Simple path", "/tmp/file.txt"},
		{"Nested directories", "/tmp/a/b/c/file.txt"},
		{"With extension", "/tmp/archive.tar.gz"},
		{"Relative path", "downloads/file.txt"},
		{"Path with spaces", "/tmp/my file.txt"},
		{"Path with unicode", "/tmp/文件.txt"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Use temp dir for actual file operations
			tempDir := t.TempDir()
			if filepath.IsAbs(tt.path) {
				// For absolute paths, redirect to temp dir
				tt.path = filepath.Join(tempDir, filepath.Base(tt.path))
			} else {
				tt.path = filepath.Join(tempDir, tt.path)
			}

			got, err := prepareFilePath(tt.path)
			if err != nil {
				t.Fatalf("prepareFilePath(%q) error: %v", tt.path, err)
			}
			if got != tt.path {
				t.Errorf("prepareFilePath(%q) = %q, want unchanged path", tt.path, got)
			}
		})
	}
}

func TestIsSystemPath(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		isSystem bool
	}{
		{"Temp directory", os.TempDir(), false},
		{"Relative path", "myapp/data/file.txt", false},
		{"Dot path", "./config.yaml", false},
	}

	if runtime.GOOS == "windows" {
		tests = append(tests,
			[]struct {
				name     string
				path     string
				isSystem bool
			}{
				{"Windows system32", `C:\Windows\System32\cmd.exe`, true},
				{"Windows system dir", `C:\Windows\Fonts\arial.ttf`, true},
				{"Windows user path", `C:\Users\user\file.txt`, false},
				{"Windows program files", `C:\Program Files\App\app.exe`, true},
			}...,
		)
	} else {
		tests = append(tests,
			[]struct {
				name     string
				path     string
				isSystem bool
			}{
				{"Unix system bin", "/usr/bin/ls", true},
				{"Unix system lib", "/lib/x86_64-linux-gnu/libc.so", true},
				{"Unix user path", "/home/user/file.txt", false},
				{"Unix etc", "/etc/hosts", true},
			}...,
		)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isSystemPath(tt.path)
			if result != tt.isSystem {
				t.Errorf("isSystemPath(%q) = %v, want %v", tt.path, result, tt.isSystem)
			}
		})
	}
}

// ----------------------------------------------------------------------------
// handleDownloadStatus unit tests
// ----------------------------------------------------------------------------

func TestHandleDownloadStatus(t *testing.T) {
	tests := []struct {
		name        string
		statusCode  int
		body        io.Reader
		offset      int64
		preview     bool
		wantErr     bool
		errContains string
	}{
		{"416 with body and offset", http.StatusRequestedRangeNotSatisfiable, bytes.NewReader([]byte("data")), 100, true, true, "416"},
		{"416 nil body with offset", http.StatusRequestedRangeNotSatisfiable, nil, 100, true, true, "416"},
		{"416 zero offset falls through", http.StatusRequestedRangeNotSatisfiable, bytes.NewReader([]byte("data")), 0, true, true, "unexpected status code"},
		{"500 nil body", http.StatusInternalServerError, nil, 0, true, true, "unexpected status code: 500"},
		{"403 with body", http.StatusForbidden, bytes.NewReader([]byte("forbidden")), 0, true, true, "403"},
		{"200 nil body success", http.StatusOK, nil, 0, false, false, ""},
		{"206 partial content success", http.StatusPartialContent, bytes.NewReader([]byte("partial data")), 0, false, false, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := handleDownloadStatus(tt.statusCode, tt.body, tt.offset, tt.preview)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				if tt.errContains != "" && !strings.Contains(err.Error(), tt.errContains) {
					t.Errorf("error should contain %q, got: %v", tt.errContains, err)
				}
			} else {
				if err != nil {
					t.Errorf("expected nil error, got: %v", err)
				}
			}
		})
	}

	t.Run("body preview truncated", func(t *testing.T) {
		longBody := strings.Repeat("a", 300)
		err := handleDownloadStatus(http.StatusBadGateway, bytes.NewReader([]byte(longBody)), 0, true)
		if err == nil {
			t.Fatal("expected error for 502 status")
		}
		if !strings.Contains(err.Error(), "...") {
			t.Errorf("error should contain truncated body preview, got: %v", err)
		}
	})

	t.Run("preview disabled keeps the body out of the error", func(t *testing.T) {
		err := handleDownloadStatus(http.StatusBadGateway, bytes.NewReader([]byte("secret-token-content")), 0, false)
		if err == nil {
			t.Fatal("expected error for 502 status")
		}
		if strings.Contains(err.Error(), "secret-token-content") {
			t.Errorf("server body must not reach the error when ErrorBodyPreview is off, got: %v", err)
		}
		if !strings.Contains(err.Error(), "unexpected status code: 502") {
			t.Errorf("status code itself must still be reported, got: %v", err)
		}
	})
}

// ============================================================================
// CHECKSUM VERIFICATION TESTS
// ============================================================================

func TestWriteDownloadBody_ChecksumVerification(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.bin")
	content := []byte("hello world checksum test")

	// Compute expected checksum
	hash := sha256.Sum256(content)
	expectedChecksum := hex.EncodeToString(hash[:])

	t.Run("ValidChecksum", func(t *testing.T) {
		opts := &DownloadConfig{
			FilePath:          filePath,
			Checksum:          expectedChecksum,
			ChecksumAlgorithm: ChecksumSHA256,
		}
		result, err := writeDownloadBody(downloadWriteParams{
			bodyReader:    bytes.NewReader(content),
			filePath:      opts.FilePath,
			opts:          opts,
			resumed:       false,
			resumeOffset:  0,
			statusCode:    200,
			contentLength: int64(len(content)),
			downloadStart: time.Now(),
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result.ActualChecksum != expectedChecksum {
			t.Errorf("checksum mismatch: got %s, want %s", result.ActualChecksum, expectedChecksum)
		}
	})

	t.Run("InvalidChecksum", func(t *testing.T) {
		filePath2 := filepath.Join(tmpDir, "test2.bin")
		opts := &DownloadConfig{
			FilePath:          filePath2,
			Checksum:          "0000000000000000000000000000000000000000000000000000000000000000",
			ChecksumAlgorithm: ChecksumSHA256,
		}
		_, err := writeDownloadBody(downloadWriteParams{
			bodyReader:    bytes.NewReader(content),
			filePath:      opts.FilePath,
			opts:          opts,
			resumed:       false,
			resumeOffset:  0,
			statusCode:    200,
			contentLength: int64(len(content)),
			downloadStart: time.Now(),
		})
		if err == nil {
			t.Fatal("expected checksum mismatch error")
		}
		if !strings.Contains(err.Error(), "checksum mismatch") {
			t.Errorf("error should mention checksum mismatch, got: %v", err)
		}
		// File should be removed on checksum failure
		if _, statErr := os.Stat(filePath2); !os.IsNotExist(statErr) {
			t.Error("file should be removed after checksum mismatch")
		}
	})

	t.Run("NoChecksum", func(t *testing.T) {
		filePath3 := filepath.Join(tmpDir, "test3.bin")
		opts := &DownloadConfig{
			FilePath: filePath3,
		}
		result, err := writeDownloadBody(downloadWriteParams{
			bodyReader:    bytes.NewReader(content),
			filePath:      opts.FilePath,
			opts:          opts,
			resumed:       false,
			resumeOffset:  0,
			statusCode:    200,
			contentLength: int64(len(content)),
			downloadStart: time.Now(),
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result.ActualChecksum != "" {
			t.Errorf("checksum should be empty when not requested, got: %s", result.ActualChecksum)
		}
	})
}

// ============================================================================
// Boundary condition tests for download helpers
// ============================================================================

func TestCalculateSpeed_BoundaryConditions(t *testing.T) {
	tests := []struct {
		name     string
		bytes    int64
		duration time.Duration
		want     float64
	}{
		{"zero duration", 1024, 0, 0},
		{"zero bytes", 0, time.Second, 0},
		{"1 second", 1024, time.Second, 1024},
		{"500ms", 512, 500 * time.Millisecond, 1024},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := calculateSpeed(tt.bytes, tt.duration)
			if tt.want == 0 && got != 0 {
				t.Errorf("calculateSpeed() = %v, want 0", got)
			} else if tt.want > 0 && got <= 0 {
				t.Errorf("calculateSpeed() = %v, want > 0", got)
			}
		})
	}
}

func TestProgressWriter_BoundaryConditions(t *testing.T) {
	t.Run("write triggers callback after interval", func(t *testing.T) {
		var callbackCalled bool
		var callbackOffset, callbackTotal int64
		var callbackSpeed float64

		pw := &progressWriter{
			w: io.Discard,
			callback: func(offset, total int64, speed float64) {
				callbackCalled = true
				callbackOffset = offset
				callbackTotal = total
				callbackSpeed = speed
			},
			total:        2048,
			startTime:    time.Now().Add(-500 * time.Millisecond),
			lastCallback: time.Now().Add(-500 * time.Millisecond), // Old enough to trigger
		}

		data := make([]byte, 1024)
		n, err := pw.Write(data)
		if err != nil {
			t.Fatalf("Write() error: %v", err)
		}
		if n != 1024 {
			t.Errorf("Write() = %d, want 1024", n)
		}
		if !callbackCalled {
			t.Error("expected progress callback to be called")
		}
		if callbackTotal != 2048 {
			t.Errorf("callback total = %d, want 2048", callbackTotal)
		}
		if callbackOffset != 1024 {
			t.Errorf("callback offset = %d, want 1024", callbackOffset)
		}
		if callbackSpeed <= 0 {
			t.Error("callback speed should be > 0")
		}
	})

	t.Run("write skips callback if interval not elapsed", func(t *testing.T) {
		var callCount int
		now := time.Now()
		pw := &progressWriter{
			w: io.Discard,
			callback: func(offset, total int64, speed float64) {
				callCount++
			},
			total:        2048,
			startTime:    now,
			lastCallback: now, // Just called, should not trigger again
		}

		data := make([]byte, 100)
		_, _ = pw.Write(data)
		if callCount != 0 {
			t.Error("callback should not fire within progressInterval")
		}
	})

	t.Run("zero-length write no callback", func(t *testing.T) {
		var called bool
		now := time.Now().Add(-1 * time.Second)
		pw := &progressWriter{
			w: io.Discard,
			callback: func(offset, total int64, speed float64) {
				called = true
			},
			total:        100,
			startTime:    now,
			lastCallback: now,
		}

		n, err := pw.Write([]byte{})
		if err != nil {
			t.Fatalf("Write() error: %v", err)
		}
		if n != 0 {
			t.Errorf("Write() = %d, want 0", n)
		}
		if called {
			t.Error("no callback expected for zero-length write")
		}
	})
}

// TestGetSystemPaths_TableDriven was removed: it pinned the strings'
// formatting (trailing separators) rather than behavior. What matters — that
// these paths are actually enforced — is covered by TestIsSystemPath_* and
// TestPrepareFilePath_* below; cross-platform branch selection is inherently
// single-branch per GOOS.

func TestIsSystemPath_CurrentDirectory(t *testing.T) {
	// Current working directory should NOT be a system path
	cwd, err := os.Getwd()
	if err != nil {
		t.Skip("cannot get cwd")
	}
	if isSystemPath(cwd) {
		t.Errorf("CWD %q should not be a system path", cwd)
	}
}

func TestCheckParentDirSymlinks_BoundaryConditions(t *testing.T) {
	t.Parallel()

	t.Run("max depth exceeded", func(t *testing.T) {
		err := checkParentDirSymlinks("/tmp", 33)
		if err == nil {
			t.Error("expected depth limit error")
		}
		if !strings.Contains(err.Error(), "depth limit") {
			t.Errorf("error should mention depth limit, got: %v", err)
		}
	})

	t.Run("nonexistent directory chain", func(t *testing.T) {
		tempDir := t.TempDir()
		deepPath := filepath.Join(tempDir, "a", "b", "c", "nonexistent")
		err := checkParentDirSymlinks(deepPath, 0)
		// Should not error - nonexistent dirs are OK during traversal
		if err != nil {
			t.Errorf("nonexistent dir chain should not error: %v", err)
		}
	})

	t.Run("symlink to system path", func(t *testing.T) {
		tempDir := t.TempDir()
		// Use a directory symlink that resolves into a system directory.
		// We create a subdirectory inside the system dir so the resolved
		// path has a prefix match (e.g. C:\Windows\System32 starts with c:\windows\).
		var systemSubdir string
		if runtime.GOOS == "windows" {
			systemSubdir = filepath.Join(os.Getenv("SystemRoot"), "System32")
		} else {
			systemSubdir = "/etc/ssl"
		}
		linkPath := filepath.Join(tempDir, "syslink")
		err := os.Symlink(systemSubdir, linkPath)
		if err != nil {
			t.Skipf("symlink not supported: %v", err)
		}
		// Verify the symlink resolves to a system path
		resolved, _ := filepath.EvalSymlinks(linkPath)
		if !isSystemPath(resolved) {
			t.Skipf("resolved path %q not detected as system path on this platform", resolved)
		}
		err = checkParentDirSymlinks(linkPath, 0)
		if err == nil {
			t.Error("expected symlink-to-system-path rejection")
		}
		if err != nil && !strings.Contains(err.Error(), "system path") {
			t.Errorf("error should mention system path, got: %v", err)
		}
	})
}

// ----------------------------------------------------------------------------
// writeDownloadBody error paths and checksum/progress coverage (FIX-001)
//
// isSystemPath's env-var expansion branch (download.go:671-679) runs on Windows
// only, expanding the ${SystemRoot}/${windir}/${ProgramFiles} patterns at check
// time. It is platform-gated and cannot run on this (non-Windows) host, so it is
// not exercised here. The non-Windows path-normalization branch (:660) is
// likewise platform-gated.
// ----------------------------------------------------------------------------

func TestWriteDownloadBody_UnsupportedChecksumAlgorithm(t *testing.T) {
	// A bad algorithm must be rejected BEFORE the destination file is touched
	// (the SEC guard at download.go:343 — a config error must not O_TRUNC a file).
	dest := filepath.Join(t.TempDir(), "should_not_exist")
	opts := &DownloadConfig{
		FilePath:          dest,
		Checksum:          "deadbeef",
		ChecksumAlgorithm: "crc32", // unsupported
	}

	_, err := writeDownloadBody(downloadWriteParams{
		bodyReader:    strings.NewReader("hello"),
		filePath:      dest,
		opts:          opts,
		resumed:       false,
		resumeOffset:  0,
		statusCode:    200,
		contentLength: 5,
		downloadStart: time.Now(),
	})
	if err == nil || !strings.Contains(err.Error(), "unsupported checksum algorithm") {
		t.Fatalf("expected unsupported-algorithm error, got %v", err)
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Errorf("destination must not be created on bad algorithm; statErr=%v", statErr)
	}
}

func TestWriteDownloadBody_ChecksumPrefixHashedBeforeOpen(t *testing.T) {
	// C5 regression: with resumed + Checksum, the resume-prefix hash must run
	// BEFORE the destination is opened for append. Pointing FilePath at a
	// directory makes prefix hashing fail (reading a directory handle errors
	// on every platform) — the error must surface from the prefix step, proving
	// no append handle was ever opened (and therefore none can leak; on
	// Windows a leaked handle keeps the destination locked until the GC
	// finalizer runs, breaking delete/rename/next-resume attempts).
	dir := t.TempDir()
	opts := &DownloadConfig{
		FilePath:          dir,
		Checksum:          "deadbeef",
		ChecksumAlgorithm: ChecksumSHA256,
		ResumeDownload:    true,
	}

	_, err := writeDownloadBody(downloadWriteParams{
		bodyReader:    strings.NewReader("hello"),
		filePath:      dir,
		opts:          opts,
		resumed:       true,
		resumeOffset:  0,
		statusCode:    206,
		contentLength: 5,
		downloadStart: time.Now(),
	})
	if err == nil || !strings.Contains(err.Error(), "failed to hash existing file prefix") {
		t.Fatalf("expected prefix-hash error (hash must run before destination open), got %v", err)
	}
}

func TestWriteDownloadBody_OpenFileFailure(t *testing.T) {
	// Passing a directory as FilePath makes the final rename fail (the body is
	// streamed to the .httpc-tmp sibling, which cannot replace a directory).
	// The full Download() flow rejects directories earlier, in prepareResumeState.
	dir := t.TempDir()
	opts := &DownloadConfig{FilePath: dir, ChecksumAlgorithm: ChecksumSHA256}

	_, err := writeDownloadBody(downloadWriteParams{
		bodyReader:    strings.NewReader("hello"),
		filePath:      dir,
		opts:          opts,
		resumed:       false,
		resumeOffset:  0,
		statusCode:    200,
		contentLength: 5,
		downloadStart: time.Now(),
	})
	if err == nil || !strings.Contains(err.Error(), "failed to finalize") {
		t.Errorf("expected 'failed to finalize' error (shared finalizeAtomicReplace ladder), got %v", err)
	}
	// The temp sibling must not linger after the failed rename.
	if _, statErr := os.Stat(dir + downloadTmpSuffix); !os.IsNotExist(statErr) {
		t.Errorf("temp sibling must be cleaned up after rename failure; statErr=%v", statErr)
	}
}

func TestWriteDownloadBody_ProgressCallback(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "prog.bin")
	var lastDownloaded, lastTotal int64
	var callbackInvoked bool
	opts := &DownloadConfig{
		FilePath: dest,
		ProgressCallback: func(downloaded, total int64, speed float64) {
			lastDownloaded = downloaded
			lastTotal = total
			callbackInvoked = true
		},
		ChecksumAlgorithm: ChecksumSHA256,
	}

	res, err := writeDownloadBody(downloadWriteParams{
		bodyReader:    strings.NewReader("hello"),
		filePath:      dest,
		opts:          opts,
		resumed:       false,
		resumeOffset:  0,
		statusCode:    200,
		contentLength: 5,
		downloadStart: time.Now(),
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if !callbackInvoked {
		t.Error("progress callback was not invoked")
	}
	if lastDownloaded != 5 || lastTotal != 5 {
		t.Errorf("final progress = (%d/%d), want (5/5)", lastDownloaded, lastTotal)
	}
	if res.BytesWritten != 5 {
		t.Errorf("expected 5 bytes written, got %d", res.BytesWritten)
	}
}

// errorAfterReader returns the first n bytes of data successfully, then
// returns err on the next Read — simulating a mid-stream network failure.
type errorAfterReader struct {
	data []byte
	pos  int
	n    int
	err  error
}

func (r *errorAfterReader) Read(p []byte) (int, error) {
	if r.pos >= r.n {
		return 0, r.err
	}
	end := r.pos + len(p)
	if end > r.n {
		end = r.n
	}
	copied := copy(p, r.data[r.pos:end])
	r.pos += copied
	if r.pos >= r.n {
		return copied, r.err
	}
	return copied, nil
}

// TestWriteDownloadBody_WriteFailureRemovesFile exercises the io.Copy error
// path for a non-resumed download: the partial file must be removed and the
// error must contain the underlying cause.
func TestWriteDownloadBody_WriteFailureRemovesFile(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "partial.bin")
	opts := &DownloadConfig{FilePath: dest, ChecksumAlgorithm: ChecksumSHA256}

	body := &errorAfterReader{
		data: []byte("hello world"),
		n:    5, // succeed for 5 bytes, then fail
		err:  errors.New("simulated network error"),
	}

	_, err := writeDownloadBody(downloadWriteParams{
		bodyReader:    body,
		filePath:      dest,
		opts:          opts,
		resumed:       false,
		resumeOffset:  0,
		statusCode:    200,
		contentLength: 11,
		downloadStart: time.Now(),
	})
	if err == nil || !strings.Contains(err.Error(), "failed to write file") {
		t.Fatalf("expected 'failed to write file' error, got %v", err)
	}
	// Non-resumed download must clean up the partial file.
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Errorf("partial file must be removed after write failure; statErr=%v", statErr)
	}
}

// TestWriteDownloadBody_ResumeWriteFailurePreservesFile exercises the io.Copy
// error path for a resumed download: the pre-existing file must NOT be removed
// so the next resume attempt can retry.
func TestWriteDownloadBody_ResumeWriteFailurePreservesFile(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "resume.bin")
	// Pre-create the file with existing resume data.
	if writeErr := os.WriteFile(dest, []byte("existing"), 0o644); writeErr != nil {
		t.Fatalf("setup WriteFile: %v", writeErr)
	}

	opts := &DownloadConfig{FilePath: dest, ChecksumAlgorithm: ChecksumSHA256}

	body := &errorAfterReader{
		data: []byte("new data appended"),
		n:    3,
		err:  errors.New("simulated write error"),
	}

	_, err := writeDownloadBody(downloadWriteParams{
		bodyReader:    body,
		filePath:      dest,
		opts:          opts,
		resumed:       true,
		resumeOffset:  int64(len("existing")),
		statusCode:    206,
		contentLength: 15,
		downloadStart: time.Now(),
	})
	if err == nil || !strings.Contains(err.Error(), "failed to write file") {
		t.Fatalf("expected 'failed to write file' error, got %v", err)
	}
	// Resumed download must PRESERVE the existing file for the next retry.
	got, statErr := os.ReadFile(dest)
	if statErr != nil {
		t.Fatalf("file must be preserved after resume failure; statErr=%v", statErr)
	}
	if !bytes.Contains(got, []byte("existing")) {
		t.Errorf("original data must be preserved, got %q", got)
	}
}

// TestWriteDownloadBody_ResumeWithProgressCallback exercises the resume + progress
// callback branch where totalSize is adjusted by resumeOffset.
func TestWriteDownloadBody_ResumeWithProgressCallback(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "resume_progress.bin")

	// Pre-create the file so that O_APPEND mode has something to append to.
	if writeErr := os.WriteFile(dest, []byte("existing"), 0o644); writeErr != nil {
		t.Fatalf("setup WriteFile: %v", writeErr)
	}

	var observedTotal int64
	opts := &DownloadConfig{
		FilePath: dest,
		ProgressCallback: func(downloaded, total int64, speed float64) {
			observedTotal = total
		},
		ChecksumAlgorithm: ChecksumSHA256,
	}

	// resumed=true, resumeOffset=8 (len("existing")), contentLength=5.
	// The progress callback's total should be 8 + 5 = 13.
	res, err := writeDownloadBody(downloadWriteParams{
		bodyReader:    strings.NewReader("hello"),
		filePath:      dest,
		opts:          opts,
		resumed:       true,
		resumeOffset:  int64(len("existing")),
		statusCode:    206,
		contentLength: 5,
		downloadStart: time.Now(),
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if res.BytesWritten != 5 {
		t.Errorf("expected 5 new bytes written, got %d", res.BytesWritten)
	}
	if observedTotal != 13 {
		t.Errorf("progress total = %d, want 13 (resumeOffset 8 + contentLength 5)", observedTotal)
	}
}

// TestDownload_ResumeWithChecksum verifies that resuming a download with a
// checksum over the FULL content succeeds: the hasher must be seeded with the
// already-downloaded prefix, not just hash the newly received bytes.
func TestDownload_ResumeWithChecksum(t *testing.T) {
	fullContent := []byte("0123456789abcdefghij") // 20 bytes
	prefixLen := 8
	prefix := fullContent[:prefixLen]

	fullHash := sha256.Sum256(fullContent)
	fullChecksum := hex.EncodeToString(fullHash[:])

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rangeHeader := r.Header.Get("Range")
		if start := strings.Index(rangeHeader, "bytes="); start == 0 {
			var offset int
			if _, err := fmt.Sscanf(rangeHeader, "bytes=%d-", &offset); err != nil || offset < 0 || offset > len(fullContent) {
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			}
			remaining := fullContent[offset:]
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", offset, len(fullContent)-1, len(fullContent)))
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(remaining)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(remaining)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(fullContent)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(fullContent)
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	client, err := New(config)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = client.Close() }()

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "resume-checksum.bin")

	// Simulate a previously interrupted download: only the prefix exists.
	if err := os.WriteFile(filePath, prefix, 0o644); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}

	result, err := client.Download(context.Background(), server.URL, &DownloadConfig{
		FilePath:          filePath,
		ResumeDownload:    true,
		Checksum:          fullChecksum,
		ChecksumAlgorithm: ChecksumSHA256,
	})
	if err != nil {
		t.Fatalf("Download with resume+checksum failed: %v", err)
	}
	if result.StatusCode != http.StatusPartialContent {
		t.Errorf("Expected status 206, got %d", result.StatusCode)
	}

	got, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("ReadFile() error: %v", err)
	}
	if !bytes.Equal(got, fullContent) {
		t.Errorf("File content mismatch after resume: got %q, want %q", got, fullContent)
	}
}

// TestDownload_ResumeWithWrongChecksum verifies a genuinely corrupted file is
// still rejected (fail-closed) after the prefix-seeding fix.
func TestDownload_ResumeWithWrongChecksum(t *testing.T) {
	fullContent := []byte("0123456789abcdefghij")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" {
			remaining := fullContent[8:]
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 8-%d/%d", len(fullContent)-1, len(fullContent)))
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(remaining)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(remaining)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(fullContent)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(fullContent)
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	client, err := New(config)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = client.Close() }()

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "resume-wrong-checksum.bin")

	// Prefix on disk does NOT match the served content: checksum must fail.
	corruptedPrefix := append([]byte{}, fullContent[:8]...)
	corruptedPrefix[0] = 'X'
	if err := os.WriteFile(filePath, corruptedPrefix, 0o644); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}

	_, err = client.Download(context.Background(), server.URL, &DownloadConfig{
		FilePath:          filePath,
		ResumeDownload:    true,
		Checksum:          "deadbeef",
		ChecksumAlgorithm: ChecksumSHA256,
	})
	if err == nil {
		t.Fatal("Expected checksum mismatch error, got nil")
	}
	if !strings.Contains(err.Error(), "checksum mismatch") {
		t.Errorf("Error should mention checksum mismatch, got: %v", err)
	}
}

// TestDownload_ResumeContentRangeMismatch verifies a 206 response whose
// Content-Range does not start at the local file length is rejected instead
// of being blindly appended (which would silently corrupt the file).
func TestDownload_ResumeContentRangeMismatch(t *testing.T) {
	fullContent := []byte("0123456789abcdefghij")

	t.Run("RangeStartsAtZero", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Range") != "" {
				// Server ignores the offset and restarts from byte 0.
				w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(fullContent)-1, len(fullContent)))
				w.Header().Set("Content-Length", fmt.Sprintf("%d", len(fullContent)))
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(fullContent)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(fullContent)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(fullContent)
		}))
		defer server.Close()

		config := DefaultConfig()
		config.Security.AllowPrivateIPs = true
		client, err := New(config)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = client.Close() }()

		filePath := filepath.Join(t.TempDir(), "mismatch.bin")
		if err := os.WriteFile(filePath, fullContent[:8], 0o644); err != nil {
			t.Fatalf("WriteFile() error: %v", err)
		}

		_, err = client.Download(context.Background(), server.URL, &DownloadConfig{
			FilePath:       filePath,
			ResumeDownload: true,
		})
		if err == nil {
			t.Fatal("Expected content-range mismatch error, got nil")
		}
		if !strings.Contains(err.Error(), "range starting at byte 0") || !strings.Contains(err.Error(), "8 bytes") {
			t.Errorf("Error should describe the mismatch, got: %v", err)
		}
		// The partial file must be preserved, not truncated or corrupted.
		got, readErr := os.ReadFile(filePath)
		if readErr != nil {
			t.Fatalf("ReadFile() error: %v", readErr)
		}
		if !bytes.Equal(got, fullContent[:8]) {
			t.Errorf("Partial file must be preserved, got %q", got)
		}
	})

	t.Run("MissingContentRangeHeader", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Range") != "" {
				remaining := fullContent[8:]
				w.Header().Set("Content-Length", fmt.Sprintf("%d", len(remaining)))
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(remaining)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(fullContent)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(fullContent)
		}))
		defer server.Close()

		config := DefaultConfig()
		config.Security.AllowPrivateIPs = true
		client, err := New(config)
		if err != nil {
			t.Fatalf("New() error: %v", err)
		}
		defer func() { _ = client.Close() }()

		filePath := filepath.Join(t.TempDir(), "missing-cr.bin")
		if err := os.WriteFile(filePath, fullContent[:8], 0o644); err != nil {
			t.Fatalf("WriteFile() error: %v", err)
		}

		_, err = client.Download(context.Background(), server.URL, &DownloadConfig{
			FilePath:       filePath,
			ResumeDownload: true,
		})
		if err == nil || !strings.Contains(err.Error(), "Content-Range") {
			t.Fatalf("Expected missing Content-Range error, got %v", err)
		}
	})
}

// ----------------------------------------------------------------------------
// Checksum default algorithm / concurrent-download / complete-file resume
// (boundary additions; semantics read from download.go writeDownloadBody,
// acquireDownloadLock and handleDownloadStatus)
// ----------------------------------------------------------------------------

// TestDownload_ChecksumDefaultAlgorithm pins that a Checksum set WITHOUT
// ChecksumAlgorithm defaults to SHA-256 (writeDownloadBody: "both SHA-256 and
// the empty default map to SHA-256") — a correct hash passes and a wrong hash
// fails, so the default verification is real, not skipped.
func TestDownload_ChecksumDefaultAlgorithm(t *testing.T) {
	content := []byte("checksum without explicit algorithm")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(content)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(content)
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	client, err := New(config)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = client.Close() }()

	sum := sha256.Sum256(content)
	goodChecksum := hex.EncodeToString(sum[:])
	wrong := sha256.Sum256([]byte("other"))
	badChecksum := hex.EncodeToString(wrong[:])

	t.Run("correct checksum passes with default algorithm", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "default-alg-good.bin")
		result, err := client.Download(context.Background(), server.URL, &DownloadConfig{
			FilePath: path,
			Checksum: goodChecksum, // ChecksumAlgorithm intentionally unset
		})
		if err != nil {
			t.Fatalf("Download with default-algorithm checksum failed: %v", err)
		}
		if result.BytesWritten != int64(len(content)) {
			t.Errorf("BytesWritten = %d, want %d", result.BytesWritten, len(content))
		}
	})

	t.Run("wrong checksum fails with default algorithm", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "default-alg-bad.bin")
		_, err := client.Download(context.Background(), server.URL, &DownloadConfig{
			FilePath: path,
			Checksum: badChecksum,
		})
		if err == nil {
			t.Fatal("expected checksum-mismatch error, got success")
		}
		if !strings.Contains(err.Error(), "checksum mismatch") {
			t.Errorf("want checksum-mismatch error, got: %v", err)
		}
		if _, statErr := os.Stat(path); statErr == nil {
			t.Error("checksum-failing download must not leave the destination file behind")
		}
	})
}

// TestDownload_ChecksumAlgorithms pins that every supported ChecksumAlgorithm
// (sha256/sha1/sha512/md5) verifies end-to-end: a correct hash passes, a wrong
// hash of the same algorithm fails — proving the hasher is really switched,
// not silently falling back to SHA-256.
func TestDownload_ChecksumAlgorithms(t *testing.T) {
	content := []byte("multi-algorithm checksum payload")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(content)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(content)
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	client, err := New(config)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = client.Close() }()

	tests := []struct {
		name string
		alg  ChecksumAlgorithm
		good func() string
	}{
		{"sha256", ChecksumSHA256, func() string {
			s := sha256.Sum256(content)
			return hex.EncodeToString(s[:])
		}},
		{"sha1", ChecksumSHA1, func() string {
			s := sha1.Sum(content)
			return hex.EncodeToString(s[:])
		}},
		{"sha512", ChecksumSHA512, func() string {
			s := sha512.Sum512(content)
			return hex.EncodeToString(s[:])
		}},
		{"md5", ChecksumMD5, func() string {
			s := md5.Sum(content)
			return hex.EncodeToString(s[:])
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name+" correct", func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "alg-good.bin")
			result, err := client.Download(context.Background(), server.URL, &DownloadConfig{
				FilePath:          path,
				Checksum:          tt.good(),
				ChecksumAlgorithm: tt.alg,
			})
			if err != nil {
				t.Fatalf("Download with %s checksum failed: %v", tt.alg, err)
			}
			if result.ActualChecksum != tt.good() {
				t.Errorf("ActualChecksum = %s, want %s", result.ActualChecksum, tt.good())
			}
		})
		t.Run(tt.name+" wrong hash of same algorithm fails", func(t *testing.T) {
			// A wrong SHA-256 of the content would also fail under SHA-1 —
			// instead hash DIFFERENT bytes with the SAME algorithm so a
			// fallback to any other hasher would still mismatch.
			other := append(slices.Clone(content), '!')
			var bad string
			switch tt.alg {
			case ChecksumSHA1:
				s := sha1.Sum(other)
				bad = hex.EncodeToString(s[:])
			case ChecksumSHA512:
				s := sha512.Sum512(other)
				bad = hex.EncodeToString(s[:])
			case ChecksumMD5:
				s := md5.Sum(other)
				bad = hex.EncodeToString(s[:])
			default:
				s := sha256.Sum256(other)
				bad = hex.EncodeToString(s[:])
			}
			path := filepath.Join(t.TempDir(), "alg-bad.bin")
			_, err := client.Download(context.Background(), server.URL, &DownloadConfig{
				FilePath:          path,
				Checksum:          bad,
				ChecksumAlgorithm: tt.alg,
			})
			if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
				t.Fatalf("want checksum-mismatch for %s, got %v", tt.alg, err)
			}
		})
	}
}

// TestDownload_ConcurrentSamePath pins the in-process serialization contract:
// while one Download to a path is in flight, a second Download to the SAME
// path fails fast with ErrDownloadInProgress (rather than interleaving
// writes); both writers proceeding would corrupt the shared temp file.
func TestDownload_ConcurrentSamePath(t *testing.T) {
	inFlight := make(chan struct{})
	var once sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(inFlight) })
		time.Sleep(300 * time.Millisecond) // hold the first download's lock
		w.Header().Set("Content-Length", "7")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("payload"))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	client, err := New(config)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = client.Close() }()

	path := filepath.Join(t.TempDir(), "same-path.bin")

	firstDone := make(chan error, 1)
	go func() {
		_, err := client.Download(context.Background(), server.URL, &DownloadConfig{FilePath: path})
		firstDone <- err
	}()

	select {
	case <-inFlight: // first download is now inside the lock
	case <-time.After(5 * time.Second):
		t.Fatal("first download never reached the server")
	}

	_, secondErr := client.Download(context.Background(), server.URL, &DownloadConfig{FilePath: path})
	if !errors.Is(secondErr, ErrDownloadInProgress) {
		t.Errorf("second download error = %v, want ErrDownloadInProgress", secondErr)
	}

	if err := <-firstDone; err != nil {
		t.Errorf("first download failed: %v", err)
	}
}

// TestValidateResumeContentRange_Boundaries ladders validateResumeContentRange
// directly: every error branch (missing / malformed / offset-mismatched
// header) plus every total-size outcome (declared, "*", absent, unparseable —
// the last three report -1 "unknown" rather than guessing).
func TestValidateResumeContentRange_Boundaries(t *testing.T) {
	tests := []struct {
		name         string
		contentRange string
		resumeOffset int64
		wantTotal    int64
		wantErrPart  string // empty = success
	}{
		{"missing header", "", 100, 0, "missing Content-Range"},
		{"malformed: no bytes prefix", "5-10/20", 100, 0, "malformed Content-Range"},
		{"malformed: non-numeric start", "bytes abc-10/20", 100, 0, "malformed Content-Range"},
		{"start mismatch", "bytes 50-99/100", 100, 0, "starting at byte 50"},
		{"declared total", "bytes 100-199/200", 100, 200, ""},
		{"star total is unknown", "bytes 100-199/*", 100, -1, ""},
		{"no slash is unknown", "bytes 100-199", 100, -1, ""},
		{"unparseable total is unknown", "bytes 100-199/xyz", 100, -1, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var h http.Header
			if tt.contentRange != "" {
				h = http.Header{"Content-Range": []string{tt.contentRange}}
			} else {
				h = http.Header{}
			}
			total, err := validateResumeContentRange(h, tt.resumeOffset)
			if tt.wantErrPart != "" {
				if err == nil {
					t.Fatalf("validateResumeContentRange(%q) = (%d, nil), want error containing %q", tt.contentRange, total, tt.wantErrPart)
				}
				if !strings.Contains(err.Error(), tt.wantErrPart) {
					t.Errorf("error = %v, want containing %q", err, tt.wantErrPart)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateResumeContentRange(%q): %v", tt.contentRange, err)
			}
			if total != tt.wantTotal {
				t.Errorf("total = %d, want %d", total, tt.wantTotal)
			}
		})
	}
}

// TestDownload_ResumeLocalAtLeastRemote covers the resume boundary where the
// local file already matches (or exceeds) the remote length: the Range
// request is unsatisfiable (416), and the download fails with the specific
// diagnosis instead of appending or truncating — leaving the complete local
// file untouched.
func TestDownload_ResumeLocalAtLeastRemote(t *testing.T) {
	remote := []byte("0123456789") // 10 bytes

	tests := []struct {
		name      string
		localSize int
	}{
		{"local equals remote", len(remote)},
		{"local exceeds remote", len(remote) + 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotRange string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotRange = r.Header.Get("Range")
				// A range starting at/after the file length is unsatisfiable.
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			}))
			defer server.Close()

			config := DefaultConfig()
			config.Security.AllowPrivateIPs = true
			client, err := New(config)
			if err != nil {
				t.Fatalf("New() error: %v", err)
			}
			defer func() { _ = client.Close() }()

			// Local file of exactly localSize bytes (arbitrary content).
			local := bytes.Repeat([]byte("x"), tt.localSize)

			path := filepath.Join(t.TempDir(), "complete.bin")
			if err := os.WriteFile(path, local, 0o644); err != nil {
				t.Fatalf("WriteFile() error: %v", err)
			}

			_, err = client.Download(context.Background(), server.URL, &DownloadConfig{
				FilePath:       path,
				ResumeDownload: true,
			})
			if err == nil {
				t.Fatal("expected 416-range error for a complete local file, got success")
			}
			if !strings.Contains(err.Error(), "416") {
				t.Errorf("want 416 diagnosis, got: %v", err)
			}
			if want := fmt.Sprintf("bytes=%d-", tt.localSize); gotRange != want {
				t.Errorf("Range header = %q, want %q", gotRange, want)
			}

			// The pre-existing file must be preserved byte-for-byte.
			got, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatalf("ReadFile() error: %v", readErr)
			}
			if !bytes.Equal(got, local) {
				t.Errorf("local file mutated by failed resume: got %d bytes, want original %d", len(got), len(local))
			}
		})
	}
}

// TestDownload_ResumeShortBodyDetected pins the Content-Range total check:
// a 206 response that declares "bytes 8-19/20" but delivers fewer than the
// remaining 12 bytes must fail — io.Copy sees a clean EOF on a short body,
// so without this check a truncated file reported success (absent a
// checksum), and the pre-existing resume prefix must be preserved.
func TestDownload_ResumeShortBodyDetected(t *testing.T) {
	fullContent := []byte("0123456789abcdefghij") // 20 bytes
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" {
			// Declares the full remaining range but delivers only 5 of the
			// 12 remaining bytes.
			w.Header().Set("Content-Range", "bytes 8-19/20")
			w.Header().Set("Content-Length", "5")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(fullContent[8:13])
			return
		}
		w.Header().Set("Content-Length", "20")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(fullContent)
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	client, err := New(config)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = client.Close() }()

	filePath := filepath.Join(t.TempDir(), "short.bin")
	if err := os.WriteFile(filePath, fullContent[:8], 0o644); err != nil {
		t.Fatalf("WriteFile() error: %v", err)
	}

	_, err = client.Download(context.Background(), server.URL, &DownloadConfig{
		FilePath:       filePath,
		ResumeDownload: true,
	})
	if err == nil {
		t.Fatal("expected short-body error, got nil")
	}
	if !strings.Contains(err.Error(), "declared 20 total") {
		t.Errorf("error should name the declared total, got: %v", err)
	}

	// The pre-existing prefix must be preserved for the next resume attempt.
	got, readErr := os.ReadFile(filePath)
	if readErr != nil {
		t.Fatalf("ReadFile() error: %v", readErr)
	}
	if len(got) != 8 {
		t.Errorf("file = %d bytes after failed resume, want 8 (prefix preserved)", len(got))
	}
}

// TestDownloadUnsolicited206Accepted pins the documented face-value rule for
// unsolicited 206 responses on plain (no-Range) downloads: a server that
// answers with "206 Partial Content" and NO Content-Range declaration is
// taken at face value — the partial body is saved and reported as a
// successful download. DownloadConfig.Checksum is the documented detector
// for this class of server. (A DECLARED total, by contrast, is honored — see
// TestDownloadUnsolicited206DeclaredTotalTruncated.)
func TestDownloadUnsolicited206Accepted(t *testing.T) {
	body := []byte("partial-bytes")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" {
			t.Errorf("plain download must not send Range, got %q", r.Header.Get("Range"))
		}
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		w.WriteHeader(http.StatusPartialContent) // unsolicited: no Range was sent
		_, _ = w.Write(body)
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	client, err := New(config)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = client.Close() }()

	filePath := filepath.Join(t.TempDir(), "unsolicited.bin")
	result, err := client.Download(context.Background(), server.URL, &DownloadConfig{FilePath: filePath})
	if err != nil {
		t.Fatalf("Download failed: %v", err)
	}
	if result.StatusCode != http.StatusPartialContent {
		t.Errorf("status = %d, want 206", result.StatusCode)
	}
	if result.BytesWritten != int64(len(body)) {
		t.Errorf("bytes written = %d, want %d", result.BytesWritten, len(body))
	}
	got, readErr := os.ReadFile(filePath)
	if readErr != nil || string(got) != string(body) {
		t.Errorf("file = %q, %v; want the partial body verbatim", got, readErr)
	}
}

// TestDownloadUnsolicited206DeclaredTotalTruncated: when an unsolicited 206
// DOES declare a Content-Range total, the declaration is honored — a short
// body fails loudly (and cleans up the temp sibling) instead of being
// renamed into place as a successful download.
func TestDownloadUnsolicited206DeclaredTotalTruncated(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Declares bytes 0-9/100 but delivers only 10 bytes.
		w.Header().Set("Content-Range", "bytes 0-9/100")
		w.Header().Set("Content-Length", "10")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte("0123456789"))
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	client, err := New(config)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = client.Close() }()

	filePath := filepath.Join(t.TempDir(), "truncated.bin")
	_, err = client.Download(context.Background(), server.URL, &DownloadConfig{FilePath: filePath})
	if err == nil {
		t.Fatal("expected short-body error, got nil")
	}
	if !strings.Contains(err.Error(), "declared 100 total") {
		t.Errorf("error should name the declared total, got: %v", err)
	}
	// Neither the destination nor the temp sibling may survive.
	if _, statErr := os.Stat(filePath); statErr == nil {
		t.Error("destination file must not exist after a truncated download")
	}
	if _, statErr := os.Stat(filePath + downloadTmpSuffix); statErr == nil {
		t.Error("temp sibling must be removed after a truncated download")
	}
}

// TestDownload_InvalidAlgorithmFailsBeforeRequest pins the up-front checksum
// gate: a configuration error must cost no network round-trip (the request
// below would hang the test if issued — the handler blocks until the test
// body finishes).
func TestDownload_InvalidAlgorithmFailsBeforeRequest(t *testing.T) {
	requested := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	config := DefaultConfig()
	config.Security.AllowPrivateIPs = true
	client, err := New(config)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	defer func() { _ = client.Close() }()

	filePath := filepath.Join(t.TempDir(), "x.bin")
	_, err = client.Download(context.Background(), server.URL, &DownloadConfig{
		FilePath:          filePath,
		ChecksumAlgorithm: "crc32",
	})
	if err == nil || !strings.Contains(err.Error(), "unsupported checksum algorithm") {
		t.Fatalf("error = %v, want unsupported-algorithm rejection", err)
	}
	select {
	case <-requested:
		t.Error("invalid algorithm must fail BEFORE the HTTP request is issued")
	default:
	}
}

// TestAcquireDownloadLockTempSibling pins the dual-key lock: a download to
// file.bin writes file.bin.httpc-tmp, so a concurrent download whose
// destination IS file.bin.httpc-tmp must be rejected — previously the two
// held different lock keys and could O_TRUNC each other's writes.
func TestAcquireDownloadLockTempSibling(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "file.bin")
	sibling := dest + downloadTmpSuffix

	releaseA, ok := acquireDownloadLock(dest)
	if !ok {
		t.Fatal("first acquire(dest) failed")
	}

	// The sibling-as-destination must conflict in BOTH directions.
	if _, ok := acquireDownloadLock(sibling); ok {
		t.Error("acquire(sibling) succeeded while a download to dest (which writes the sibling) holds the lock")
	}
	releaseA()

	releaseB, ok := acquireDownloadLock(sibling)
	if !ok {
		t.Fatal("acquire(sibling) failed after release")
	}
	if _, ok := acquireDownloadLock(dest); ok {
		t.Error("acquire(dest) succeeded while the sibling-holding download owns dest's temp sibling")
	}
	releaseB()
}

// TestAcquireDownloadLock_SameFileIdentity closes the cross-spelling
// residual: a lock held under one path key must make an acquire under a
// DIFFERENT spelling of the same physical file report busy. A hard link is
// the deterministic stand-in for a Windows 8.3 short name (both are distinct
// path spellings whose os.Stat resolves to one file identity).
func TestAcquireDownloadLock_SameFileIdentity(t *testing.T) {
	dir := t.TempDir()
	primary := filepath.Join(dir, "data.bin")
	if err := os.WriteFile(primary, []byte("seed"), 0o600); err != nil {
		t.Fatalf("setup write: %v", err)
	}
	alias := filepath.Join(dir, "DATA~1.BIN")
	if err := os.Link(primary, alias); err != nil {
		t.Skipf("filesystem does not support hard links: %v", err)
	}

	release, ok := acquireDownloadLock(primary)
	if !ok {
		t.Fatal("first acquire(primary) failed")
	}
	if relAlias, ok := acquireDownloadLock(alias); ok {
		relAlias()
		t.Error("acquire(alias spelling of the held file) succeeded; same-file identity must report busy")
	}

	// A distinct file under its own key stays independent.
	other := filepath.Join(dir, "other.bin")
	if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
		t.Fatalf("setup write other: %v", err)
	}
	relOther, ok := acquireDownloadLock(other)
	if !ok {
		t.Error("acquire(distinct file) failed while the alias held the lock")
	} else {
		relOther()
	}
	release()

	// After release the alias spelling acquires again.
	relAlias, ok := acquireDownloadLock(alias)
	if !ok {
		t.Error("acquire(alias) failed after release")
	} else {
		relAlias()
	}
}

// TestAcquireDownloadLockReleaseRace hammers the acquire/release cycle and
// pins the one-writer invariant: at any instant at most one goroutine may
// hold ok==true for the same path. The pre-fix release ordering (Unlock
// before CompareAndDelete) let an acquirer take a mutex the holder had just
// detached from the map — two goroutines then both held ok==true on
// different mutexes for one destination, silently losing the serialization
// the lock exists to provide. Releasing holders must delete the entry while
// still holding the lock, and acquirers must verify the entry still points
// at their mutex before proceeding.
func TestAcquireDownloadLockReleaseRace(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "race.bin")

	var active, violations atomic.Int64
	var wg sync.WaitGroup
	stop := make(chan struct{})

	for range 8 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				release, ok := acquireDownloadLock(dest)
				if !ok {
					continue // contention is the common case under the hammer
				}
				if active.Add(1) > 1 {
					violations.Add(1)
				}
				// Widen the hold window so an overlapping (buggy) acquirer is
				// observable instead of straddling two adjacent instructions.
				runtime.Gosched()
				active.Add(-1)
				release()
			}
		})
	}

	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()

	if n := violations.Load(); n > 0 {
		t.Errorf("detected %d overlapping holders of the same-path download lock", n)
	}
}

// TestAcquireDownloadLockRollbackRace hammers the CONFLICTING path pair so the
// rollback branch of acquireDownloadLock executes constantly: with a download
// to file.bin.httpc-tmp active, an acquirer of file.bin claims key0, fails
// key1 (the shared tmp-sibling), and must roll back key0 — the branch the
// single-path hammer above can never reach (a same-path loser always fails at
// key0, whose rollback loop is empty). The pre-fix ordering had the same
// detached-mutex window on this rollback path as on the release closure.
func TestAcquireDownloadLockRollbackRace(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "rb.bin")
	tmpDest := dest + downloadTmpSuffix // tmpDest's key0 IS dest's key1

	var active, violations atomic.Int64
	var wg sync.WaitGroup
	stop := make(chan struct{})

	hammer := func(path string) {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				release, ok := acquireDownloadLock(path)
				if !ok {
					continue
				}
				// The two paths conflict on the shared tmp-sibling key, so at
				// most one holder may be active at any instant.
				if active.Add(1) > 1 {
					violations.Add(1)
				}
				runtime.Gosched()
				active.Add(-1)
				release()
			}
		})
	}

	hammer(dest)
	hammer(tmpDest)

	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()

	if n := violations.Load(); n > 0 {
		t.Errorf("detected %d overlapping holders across the conflicting path pair", n)
	}
}

// TestTruncateAtRuneBoundary pins the preview-cut rule: never split a
// multi-byte UTF-8 rune (a split rune renders as mojibake in the error
// string the preview becomes).
func TestTruncateAtRuneBoundary(t *testing.T) {
	tests := []struct {
		name, in string
		max      int
		want     string
	}{
		{"short passthrough", "abc", 10, "abc"},
		{"exact length", "abc", 3, "abc"},
		{"ascii cut", "abcdef", 3, "abc"},
		{"cut lands between runes", "ééé", 4, "éé"},
		{"cut lands mid-rune backs off", "ééé", 3, "é"},
		{"mid-rune at start of boundary", "aééé", 2, "a"},
		{"zero max", "abc", 0, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := truncateAtRuneBoundary(tt.in, tt.max); got != tt.want {
				t.Errorf("truncateAtRuneBoundary(%q, %d) = %q, want %q", tt.in, tt.max, got, tt.want)
			}
		})
	}
}

// TestHandleDownloadStatus_UTF8PreviewValidUTF8: the 500-body preview in the
// error string must stay valid UTF-8 after truncation.
func TestHandleDownloadStatus_UTF8PreviewValidUTF8(t *testing.T) {
	// 150 two-byte runes = 300 bytes: the 200-byte cut lands mid-rune without
	// the boundary backoff.
	body := strings.Repeat("é", 150)
	err := handleDownloadStatus(500, strings.NewReader(body), 0, true)
	if err == nil {
		t.Fatal("expected status error")
	}
	if !utf8.ValidString(err.Error()) {
		t.Errorf("error string is not valid UTF-8 after truncation: %q", err.Error())
	}
}

// TestDownloadTotalSize_ClampsOverflow: a hostile Content-Length plus the
// resume offset must clamp instead of wrapping the progress total negative.
func TestDownloadTotalSize_ClampsOverflow(t *testing.T) {
	if got := downloadTotalSize(math.MaxInt64-100, 200, true); got != math.MaxInt64 {
		t.Errorf("downloadTotalSize(MaxInt64-100, 200, true) = %d, want MaxInt64 clamp", got)
	}
	// The normal arithmetic is unchanged.
	if got := downloadTotalSize(100, 40, true); got != 140 {
		t.Errorf("downloadTotalSize(100, 40, true) = %d, want 140", got)
	}
	if got := downloadTotalSize(-1, 40, true); got != -1 {
		t.Errorf("downloadTotalSize(-1, 40, true) = %d, want -1 (chunked)", got)
	}
}

// ============================================================================
// DOWNLOAD SECURITY — temp-sibling symlink defense and panic-safety
// (from the former download_security_test.go)
// ============================================================================

// A planted symlink at the predictable "<dest>.httpc-tmp" name must be
// rejected before any O_TRUNC open: O_CREATE|O_TRUNC follows the link and
// would truncate whatever it points at, then rename the link entry onto the
// destination.
func TestWriteDownloadBody_RejectsSymlinkedTempSibling(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "file.bin")
	if err := os.WriteFile(dest, []byte("victim"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := dest + downloadTmpSuffix
	if err := os.Symlink(dest, link); err != nil {
		t.Skipf("symlink creation unavailable on this system: %v", err)
	}

	_, err := writeDownloadBody(downloadWriteParams{
		bodyReader: strings.NewReader("data"),
		filePath:   dest,
		opts:       &DownloadConfig{},
		statusCode: 200,
	})
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("err = %v, want symlink rejection", err)
	}
	got, readErr := os.ReadFile(dest)
	if readErr != nil || string(got) != "victim" {
		t.Fatalf("victim altered: readErr=%v content=%q", readErr, got)
	}
}

// SaveToFile shares the same temp-sibling scheme and must share the check.
func TestSaveToFile_RejectsSymlinkedTempSibling(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "saved.bin")
	if err := os.WriteFile(dest, []byte("victim"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := dest + downloadTmpSuffix
	if err := os.Symlink(dest, link); err != nil {
		t.Skipf("symlink creation unavailable on this system: %v", err)
	}

	r := &Result{Response: &ResponseInfo{RawBody: []byte("hello")}}
	err := r.SaveToFile(dest)
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("err = %v, want symlink rejection", err)
	}
	got, readErr := os.ReadFile(dest)
	if readErr != nil || string(got) != "victim" {
		t.Fatalf("victim altered: readErr=%v content=%q", readErr, got)
	}
}

// The resume branch appends to the destination itself (no temp sibling), so
// it re-checks the destination immediately before the O_APPEND open: a
// symlink swapped in during the network transfer would otherwise be opened
// through (prepareFilePath validated the path before the request ran).
func TestWriteDownloadBody_RejectsSymlinkedDestination_Resume(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "resume.bin")
	target := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(target, []byte("victim"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, dest); err != nil {
		t.Skipf("symlink creation unavailable on this system: %v", err)
	}

	_, err := writeDownloadBody(downloadWriteParams{
		bodyReader:   strings.NewReader("data"),
		filePath:     dest,
		opts:         &DownloadConfig{},
		resumed:      true,
		resumeOffset: 3,
		statusCode:   206,
	})
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("err = %v, want symlink rejection", err)
	}
	got, readErr := os.ReadFile(target)
	if readErr != nil || string(got) != "victim" {
		t.Fatalf("victim altered: readErr=%v content=%q", readErr, got)
	}
}

// panickingReader simulates user code failing mid-copy (a panicking
// ProgressCallback unwinds through the same frames).
type panickingReader struct{}

func (panickingReader) Read([]byte) (int, error) { panic("boom") }

// A panic between open and the explicit closes must not leak the file
// handle: writeDownloadBody's panic-safety defer closes it during unwinding.
// On Windows a still-open (delete-pending) handle blocks reopening the path
// by name, which is what this test observes.
func TestWriteDownloadBody_PanicClosesFileHandle(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "panic.bin")

	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_, _ = writeDownloadBody(downloadWriteParams{
			bodyReader: panickingReader{},
			filePath:   dest,
			opts:       &DownloadConfig{},
			statusCode: 200,
		})
	}()
	if recovered == nil {
		t.Fatal("expected panic to propagate to the caller")
	}

	tmp := dest + downloadTmpSuffix
	_ = os.Remove(tmp) // succeeds (delete-pending) even with a leaked handle
	// A leaked handle leaves the file delete-pending, so creating a new file
	// at the same path fails; with the defer's close it succeeds.
	if err := os.WriteFile(tmp, []byte("fresh"), filePermissions); err != nil {
		t.Fatalf("temp path not reusable (handle leaked?): %v", err)
	}
}

// ============================================================================
// FILE-PATH SECURITY POLICY — ADS / reserved devices / system paths
// (from the former file_security_test.go)
// ============================================================================

// Windows-reserved-path tests. The pure helpers (rejectAlternateDataStream,
// rejectReservedDeviceName) are exercised unconditionally — they encode the
// Windows policy itself and carry no runtime.GOOS branch — so Linux CI also
// covers the policy logic. The prepareFilePath integration cases only assert
// on windows, where the policy is active (elsewhere the check is a
// deliberate no-op so ordinary names like "com1" stay legal).

func TestRejectAlternateDataStream(t *testing.T) {
	allowed := []string{
		`C:\Users\me\report.pdf`,
		`C:\Users\me\data.tar.gz`,
		`C:`,
		`C:/Users/me/report.pdf`,
	}
	for _, p := range allowed {
		if err := rejectAlternateDataStream(p); err != nil {
			t.Errorf("rejectAlternateDataStream(%q) = %v, want nil", p, err)
		}
	}

	blocked := []string{
		`C:\Users\me\file.txt:ads`,      // classic ADS
		`C:\Users\me\file.txt:$DATA`,    // explicit stream name
		`C:\Users\me\dir:name\file.txt`, // colon in a directory component
		`file.txt:ads`,                  // relative form
		`C:\Users\me\a:b\c:d`,           // multiple colons
		`C:\Users\me\file.txt:hidden`,   // trailing stream
	}
	for _, p := range blocked {
		if err := rejectAlternateDataStream(p); err == nil {
			t.Errorf("rejectAlternateDataStream(%q) = nil, want error", p)
		}
	}
}

func TestRejectReservedDeviceName(t *testing.T) {
	blocked := []string{
		`CON`, `con`, `Con`,
		`CON.txt`, `con.tar.gz`, `NUL.log`,
		`COM1`, `com9`, `LPT1`, `lpt9`,
		`PRN`, `AUX`,
		`C:\data\CON`,           // absolute, final component only
		`C:\data\COM1.out`,      // device + extension
		`downloads/NUL.txt`,     // forward separators
		`NUL.`, `CON `, `NUL  `, // trailing dot/spaces
	}
	for _, p := range blocked {
		if err := rejectReservedDeviceName(p); err == nil {
			t.Errorf("rejectReservedDeviceName(%q) = nil, want error", p)
		}
	}

	allowed := []string{
		`console.log`, `connect.txt`, `contacts.csv`, // share a prefix, not equal
		`config.json`, `compute.go`,
		`C:\data\console.log`,
		`context_notes.txt`,
		``,
		`C:\`, `C:\data\`, // trailing separator: empty base component
		`pronto.txt`, `auxiliary.go`,
	}
	for _, p := range allowed {
		if err := rejectReservedDeviceName(p); err != nil {
			t.Errorf("rejectReservedDeviceName(%q) = %v, want nil", p, err)
		}
	}
}

// TestRejectShortNameComponents ladders the 8.3 alias detector over DIRECTORY
// components only (the final component is exempt — a new file may legitimately
// carry such a name). Short names alias existing directories, defeating the
// literal-text system-path and symlink comparisons.
func TestRejectShortNameComponents(t *testing.T) {
	blocked := []string{
		`C:\PROGRA~1\evil\x.exe`,    // classic Program Files alias
		`C:/PROGRA~1/evil/x.exe`,    // forward separators
		`C:\DOCUME~1\me\file.txt`,   // Documents and settings alias
		`C:\a~1\b~2\x.bin`,          // multiple alias components
		`C:\ab~1.123\x`,             // alias with a ≤3-char extension
		`relative/PROGRA~1/inner/x`, // relative directory portion
		`C:\PROGRA~1\x`,             // alias directory, file at its root
	}
	for _, p := range blocked {
		if err := rejectShortNameComponents(p); err == nil {
			t.Errorf("rejectShortNameComponents(%q) = nil, want rejection", p)
		}
	}

	allowed := []string{
		`C:\data\PROGRA~1`,      // final component exempt
		`report~1.txt`,          // no directory portion at all
		`C:\notes~2024\x`,       // base exceeds 8 chars — a long name
		`C:\PROGRA~10\x`,        // 9-char base exceeds the 8-char alias shape
		`C:\a~b~1\x`,            // non-digit after the first '~'
		`C:\ab~1.1234\x`,        // extension exceeds 3 chars
		`C:\longname~12345\x`,   // exceeds the 12-char component cap
		`C:\plain\dir\file.exe`, // no tildes anywhere
	}
	for _, p := range allowed {
		if err := rejectShortNameComponents(p); err != nil {
			t.Errorf("rejectShortNameComponents(%q) = %v, want nil", p, err)
		}
	}
}

// TestRejectTrailingDotOrSpace pins the lock-key aliasing rule: Win32 strips a
// trailing '.' or SP at creation, so "data.bin." and "data.bin" name the SAME
// physical file while acquireDownloadLock keys them apart. "." and ".." are
// Clean-resolved path elements, not filename spellings, and pass.
func TestRejectTrailingDotOrSpace(t *testing.T) {
	blocked := []string{
		`data.bin.`,
		`trailing space `,
		`C:\dir\x.`,
		`C:\dir\x `,
		`dir/x. `,
	}
	for _, p := range blocked {
		if err := rejectTrailingDotOrSpace(p); err == nil {
			t.Errorf("rejectTrailingDotOrSpace(%q) = nil, want rejection", p)
		}
	}

	allowed := []string{
		`.`,
		`..`,
		`data.bin`,
		`C:\dir\file.go`,
		`C:\`,     // empty final component
		"a\tab\t", // trailing TAB is not SP; Win32 does not strip it (only '.' and SP)
	}
	for _, p := range allowed {
		if err := rejectTrailingDotOrSpace(p); err != nil {
			t.Errorf("rejectTrailingDotOrSpace(%q) = %v, want nil", p, err)
		}
	}
}

func TestPrepareFilePath_WindowsReserved(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("DOS device / ADS filtering is active on windows only")
	}
	cases := []string{
		`CON`,
		`con.txt`,
		filepath.Join(t.TempDir(), "COM1"),
		filepath.Join(t.TempDir(), "report.pdf") + ":ads",
		// Trailing dot/space: Win32 strips both at creation, so these alias
		// the lock key of the plain name — two spellings of one physical file
		// must not reach the download lock.
		filepath.Join(t.TempDir(), "data.bin."),
		filepath.Join(t.TempDir(), "data.bin. "),
		filepath.Join(t.TempDir(), "trailing space "),
		// Trailing separator spellings: the RAW final component is empty, so
		// the first-pass checks are blind; Clean (and Abs) normalize these
		// back onto the device/dotted name, and the clean-form re-run rejects.
		filepath.Join(t.TempDir(), "CON") + "/",
		filepath.Join(t.TempDir(), "con. ") + "/",
		filepath.Join(t.TempDir(), "data.bin.") + "/",
		// 8.3 short name in a DIRECTORY component: aliases an existing
		// directory, defeating the literal system-path/symlink comparisons.
		filepath.Join(t.TempDir(), "PROGRA~1", "evil.exe"),
	}
	for _, p := range cases {
		_, err := prepareFilePath(p)
		if err == nil {
			t.Errorf("prepareFilePath(%q) = nil error, want rejection", p)
		}
	}

	// "." and ".." are Clean-resolved path elements, not filename spellings.
	for _, p := range []string{filepath.Join(t.TempDir(), "."), filepath.Join(t.TempDir(), "..", "x")} {
		if _, err := prepareFilePath(p); err != nil && strings.Contains(err.Error(), "trailing dot") {
			t.Errorf("prepareFilePath(%q) hit the dot/space rule; Clean should resolve it first", p)
		}
	}
}

// TestSystemPathsPerGOOS pins the per-platform system-path denylists. The
// lists are deliberately asymmetric: darwin blocks /usr and /var wholesale
// (both SIP-protected — user writes there fail anyway), while linux blocks
// the system-OWNED subtrees under /var individually and keeps /usr/local and
// /var/tmp open (user-writable by FHS design). A future edit that drops or
// widens an entry must update this pin consciously.
func TestSystemPathsPerGOOS(t *testing.T) {
	paths := getSystemPaths()
	if len(paths) == 0 {
		t.Fatal("getSystemPaths returned no entries")
	}
	mustContain := map[string][]string{
		"windows": {"c:\\windows\\"},
		"darwin":  {"/system/", "/usr/", "/var/"},
		"linux":   {"/etc/", "/usr/bin/", "/var/lib/", "/var/log/", "/var/run/", "/var/spool/"},
	}[runtime.GOOS]
	if mustContain == nil {
		t.Skipf("no denylist pin for GOOS=%s", runtime.GOOS)
	}
	for _, want := range mustContain {
		if !slices.Contains(paths, want) {
			t.Errorf("GOOS=%s denylist missing %q: %v", runtime.GOOS, want, paths)
		}
	}
	if runtime.GOOS == "linux" {
		for _, open := range []string{"/usr/local/", "/var/tmp/"} {
			if slices.Contains(paths, open) {
				t.Errorf("linux denylist must not block the user-writable %q", open)
			}
		}
	}
}

// TestIsSystemPath_UnsetEnvVar pins the empty-string sentinel: os.ExpandEnv
// substitutes "" for an unset variable, so the not-set check must compare
// against "" — the previous raw-pattern comparison never fired and an unset
// var degraded the prefix to "\", which fail-opened the non-C: Windows dirs
// the literal list doesn't cover while falsely matching every drive-relative
// "\..." path. Sequential test: it mutates process env (restored via cleanup).
func TestIsSystemPath_UnsetEnvVar(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("env-var system path patterns are windows-only")
	}

	const varName = "SystemRoot"
	saved, hadVar := os.LookupEnv(varName)
	t.Cleanup(func() {
		if hadVar {
			_ = os.Setenv(varName, saved)
		} else {
			_ = os.Unsetenv(varName)
		}
	})
	if err := os.Unsetenv(varName); err != nil {
		t.Fatalf("Unsetenv(%s): %v", varName, err)
	}

	if isSystemPath(`\foo\bar.txt`) {
		t.Errorf(`isSystemPath("\foo\bar.txt") = true with SystemRoot unset; want false (drive-relative paths are not system paths)`)
	}
	// The literal entries keep guarding the C: drive without the env var.
	if !isSystemPath(`C:\Windows\System32\drivers\etc\hosts`) {
		t.Errorf(`isSystemPath("C:\Windows\...") = false with SystemRoot unset; want true (literal entries)`)
	}

	// With the variable set to a non-C location, the expanded form gates it.
	if err := os.Setenv(varName, `D:\Windows`); err != nil {
		t.Fatalf("Setenv(%s): %v", varName, err)
	}
	if !isSystemPath(`D:\Windows\System32\x.dll`) {
		t.Errorf(`isSystemPath("D:\Windows\System32\x.dll") = false; want true (expanded ${SystemRoot} entry)`)
	}
}

// TestDownload_FilePathBoundaries pins the prepareResumeState guards at the
// public Download surface: (1) an existing DIRECTORY as FilePath fails with
// the "path is a directory" error instead of clobbering anything; (2) an
// existing FILE with neither Overwrite nor ResumeDownload fails with
// ErrFileExists; (3) with BOTH set, ResumeDownload wins — the request carries
// a Range header and the file is extended (server asserts the Range bytes).
func TestDownload_FilePathBoundaries(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rng := r.Header.Get("Range"); rng != "" {
			if rng != "bytes=5-" {
				t.Errorf("Range = %q, want bytes=5- (resume offset)", rng)
			}
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 5-%d/%d", 4+len("CONT"), 5+len("CONT")))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte("CONT"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()

	client, err := New(testConfig())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = client.Close() }()

	t.Run("directory path rejected", func(t *testing.T) {
		dir := t.TempDir()
		_, err := client.Download(context.Background(), srv.URL, &DownloadConfig{FilePath: dir})
		if err == nil {
			t.Fatal("expected directory-path rejection, got nil")
		}
		if !strings.Contains(err.Error(), "path is a directory") {
			t.Errorf("error = %v, want the directory message", err)
		}
	})

	t.Run("existing file without overwrite or resume", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "existing.txt")
		if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := client.Download(context.Background(), srv.URL, &DownloadConfig{FilePath: path})
		if !errors.Is(err, ErrFileExists) {
			t.Fatalf("err = %v, want ErrFileExists", err)
		}
	})

	t.Run("resume wins over overwrite", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "resume.txt")
		if err := os.WriteFile(path, []byte("HELLO"), 0o600); err != nil {
			t.Fatal(err)
		}
		result, err := client.Download(context.Background(), srv.URL, &DownloadConfig{
			FilePath:       path,
			Overwrite:      true,
			ResumeDownload: true,
		})
		if err != nil {
			t.Fatalf("Download: %v", err)
		}
		if result.StatusCode != http.StatusPartialContent {
			t.Errorf("status = %d, want 206 (Range request proves resume precedence)", result.StatusCode)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != "HELLOCONT" {
			t.Errorf("file = %q, want HELLOCONT (existing bytes extended, not replaced)", data)
		}
	})
}

// TestDownload_RedirectFollowed covers the redirect path of downloads: a 302
// chain must be followed before the body is persisted, and the final body —
// not the redirect hop's — lands in the file.
func TestDownload_RedirectFollowed(t *testing.T) {
	final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("final-content"))
	}))
	defer final.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, final.URL+"/real", http.StatusFound)
	}))
	defer redirector.Close()

	client, err := New(testConfig())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = client.Close() }()

	path := filepath.Join(t.TempDir(), "redirected.bin")
	result, err := client.Download(context.Background(), redirector.URL, &DownloadConfig{FilePath: path})
	if err != nil {
		t.Fatalf("Download through redirect: %v", err)
	}
	if result.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200 from the redirect target", result.StatusCode)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "final-content" {
		t.Errorf("file = %q, want the redirect target's body", data)
	}
}

// TestDrainBody_Limit pins the drain clamp: a body well past maxDrainBodySize
// is drained only up to the cap (best-effort connection reuse) without
// blocking, and a nil reader is a no-op.
func TestDrainBody_Limit(t *testing.T) {
	drainBody(nil) // must not panic

	big := bytes.Repeat([]byte("x"), maxDrainBodySize+4096)
	done := make(chan struct{})
	go func() {
		defer close(done)
		drainBody(bytes.NewReader(big))
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("drainBody blocked past the drain cap")
	}
}
