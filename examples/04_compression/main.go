//go:build examples

package main

import (
	"fmt"
	"log"

	"github.com/cybergodev/httpc"
)

func main() {
	fmt.Println("=== HTTP Response Decompression Example ===")

	// Example 1: Automatic gzip decompression
	demonstrateGzipDecompression()

	// Example 2: Automatic deflate decompression
	demonstrateDeflateDecompression()

	// Example 3: Without compression
	demonstrateNoCompression()

	// Example 4: Brotli decompression (opt-in via Accept-Encoding)
	demonstrateBrotliDecompression()

	fmt.Println("\n[OK] All compression examples completed successfully!")
	fmt.Println("\nNote:")
	fmt.Println("  - The library automatically detects and decompresses gzip, deflate, brotli and zstd responses")
	fmt.Println("  - Decompression is based on the Content-Encoding header")
	fmt.Println("  - Requests advertise 'Accept-Encoding: gzip, deflate' by default;")
	fmt.Println("    advertise more (e.g. 'gzip, deflate, br, zstd') to receive brotli/zstd")
	fmt.Println("  - Legacy compress formats (LZW) and multi-token lists (e.g. 'gzip, br')")
	fmt.Println("    fail with a clear error, never a silent garbled body")
}

// demonstrateGzipDecompression shows automatic gzip decompression
func demonstrateGzipDecompression() {
	fmt.Println("1. Automatic gzip decompression:")
	headers := map[string]string{
		"Accept-Encoding": "gzip, deflate",
		"User-Agent":      "httpc-example/1.0",
	}

	resp, err := httpc.Get("https://httpbin.org/gzip", httpc.WithHeaderMap(headers))
	if err != nil {
		log.Printf("Request failed: %v\n", err)
		return
	}

	fmt.Printf("   Status: %d\n", resp.StatusCode())
	fmt.Printf("   Content-Encoding: %s\n", resp.Response.Headers.Get("Content-Encoding"))
	body := resp.Body()
	fmt.Printf("   Decompressed body length: %d bytes\n", len(body))
	fmt.Printf("   Body preview: %.200s...\n\n", body)
}

// demonstrateDeflateDecompression shows automatic deflate decompression.
// httpbin.org/deflate always answers with a deflate-encoded body, so the
// decompression path below is exercised deterministically.
func demonstrateDeflateDecompression() {
	fmt.Println("2. Automatic deflate decompression:")
	headers := map[string]string{
		"Accept-Encoding": "gzip, deflate",
		"User-Agent":      "httpc-example/1.0",
	}

	resp, err := httpc.Get("https://httpbin.org/deflate", httpc.WithHeaderMap(headers))
	if err != nil {
		log.Printf("Request failed: %v\n", err)
		return
	}

	fmt.Printf("   Status: %d\n", resp.StatusCode())
	fmt.Printf("   Content-Encoding: %s\n", resp.Response.Headers.Get("Content-Encoding"))
	body := resp.Body()
	fmt.Printf("   Decompressed body length: %d bytes\n", len(body))
	fmt.Printf("   Body preview: %.200s...\n\n", body)
}

// demonstrateNoCompression shows response without compression
func demonstrateNoCompression() {
	fmt.Println("3. Without compression (no Accept-Encoding header):")

	resp, err := httpc.Get("https://httpbin.org/get")
	if err != nil {
		log.Printf("Request failed: %v\n", err)
		return
	}

	fmt.Printf("   Status: %d\n", resp.StatusCode())
	fmt.Printf("   Content-Encoding: %s\n", resp.Response.Headers.Get("Content-Encoding"))
	body := resp.Body()
	fmt.Printf("   Body length: %d bytes\n", len(body))
	fmt.Printf("   Body preview: %.200s...\n\n", body)
}

// demonstrateBrotliDecompression shows brotli decoding after opting in via
// Accept-Encoding (zstd decodes the same way once advertised).
func demonstrateBrotliDecompression() {
	fmt.Println("4. Automatic brotli decompression (advertise br first):")
	headers := map[string]string{
		"Accept-Encoding": "gzip, deflate, br, zstd",
		"User-Agent":      "httpc-example/1.0",
	}

	resp, err := httpc.Get("https://httpbin.org/brotli", httpc.WithHeaderMap(headers))
	if err != nil {
		log.Printf("Request failed: %v\n", err)
		return
	}

	fmt.Printf("   Status: %d\n", resp.StatusCode())
	fmt.Printf("   Content-Encoding: %s\n", resp.Response.Headers.Get("Content-Encoding"))
	body := resp.Body()
	fmt.Printf("   Decompressed body length: %d bytes\n", len(body))
	fmt.Printf("   Body preview: %.200s...\n\n", body)
}
