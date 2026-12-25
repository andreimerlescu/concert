//go:build wordpress || enterprise

package server

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestFastCGI_MaxBodyBytes_ContentLengthAndChunked(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.php"), []byte("<?php\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var phpCalls atomic.Int64
	sock, _ := startTestFPM(t, func(_ map[string]string, stdin []byte) []byte {
		phpCalls.Add(1)
		return []byte(fmt.Sprintf("Status: 200 OK\r\nContent-Type: text/plain\r\n\r\nphp=%d", len(stdin)))
	})

	cfg := testConfig("fcgi+unix://" + sock)
	cfg.staticRoot = root
	cfg.maxBodyBytes = 128
	cfg.upstreamCBFailures = 2
	a, front := newTestApp(t, cfg, nil)

	// 1. Known Content-Length > 128 rejected before touching php-fpm.
	req, _ := http.NewRequest(http.MethodPost, front.URL+"/index.php", bytes.NewReader(bytes.Repeat([]byte("a"), 256)))
	resp, err := testClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("fcgi fixed oversized status = %d, want 413", resp.StatusCode)
	}
	if phpCalls.Load() != 0 {
		t.Fatalf("phpCalls = %d after fixed oversized rejection, want 0", phpCalls.Load())
	}

	// 2. Chunked upload > 128 aborted mid-STDIN with 413 and without tripping circuit breaker.
	for i := range 3 {
		pr, pw := io.Pipe()
		go func() {
			defer pw.Close()
			_, _ = pw.Write(bytes.Repeat([]byte("b"), 256))
		}()
		creq, _ := http.NewRequest(http.MethodPost, front.URL+"/index.php", pr)
		creq.ContentLength = -1
		cl := &http.Client{Timeout: 5 * time.Second}
		cresp, err := cl.Do(creq)
		if err != nil {
			t.Fatalf("fcgi chunked oversized #%d: %v", i, err)
		}
		_, _ = io.ReadAll(cresp.Body)
		_ = cresp.Body.Close()
		if cresp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("fcgi chunked oversized #%d status = %d, want 413", i, cresp.StatusCode)
		}
	}

	// 3. Exact 128-byte chunked upload reaches PHP cleanly and succeeds (circuit still closed).
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		_, _ = pw.Write(bytes.Repeat([]byte("c"), 128))
	}()
	okReq, _ := http.NewRequest(http.MethodPost, front.URL+"/index.php", pr)
	okReq.ContentLength = -1
	cl := &http.Client{Timeout: 5 * time.Second}
	okResp, err := cl.Do(okReq)
	if err != nil {
		t.Fatalf("fcgi chunked exact 128: %v", err)
	}
	body, _ := io.ReadAll(okResp.Body)
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK || string(body) != "php=128" {
		t.Fatalf("fcgi chunked exact 128: status=%d body=%q, want 200 php=128", okResp.StatusCode, string(body))
	}
	if got := a.stats.bodyTooLarge.Load(); got != 4 {
		t.Fatalf("stats.bodyTooLarge = %d, want 4", got)
	}
	if got := a.stats.upstreamErrors.Load(); got != 0 {
		t.Fatalf("stats.upstreamErrors = %d, want 0", got)
	}
	if occ := a.room.Len(); occ != 0 {
		t.Fatalf("room occupancy = %d, want 0", occ)
	}
}
