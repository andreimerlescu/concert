package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMaxBodyBytes_EarlyRejectionContentLength(t *testing.T) {
	var upstreamHits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = fmt.Fprintf(w, "len=%d", len(b))
	}))
	defer origin.Close()

	cfg := testConfig(origin.URL)
	cfg.maxBodyBytes = 128
	a, front := newTestApp(t, cfg, nil)

	// 1. Exact boundary (128 bytes) succeeds.
	exactReq, err := http.NewRequest(http.MethodPost, front.URL+"/submit", bytes.NewReader(bytes.Repeat([]byte("a"), 128)))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := testClient.Do(exactReq)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "len=128" {
		t.Fatalf("exact boundary: status=%d body=%q, want 200 len=128", resp.StatusCode, string(body))
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("upstreamHits = %d, want 1", upstreamHits.Load())
	}

	// 2. Oversized Content-Length (129 bytes) rejected with 413 before reaching upstream.
	overReq, err := http.NewRequest(http.MethodPost, front.URL+"/submit", bytes.NewReader(bytes.Repeat([]byte("b"), 129)))
	if err != nil {
		t.Fatal(err)
	}
	resp2, err := testClient.Do(overReq)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized Content-Length: status=%d, want 413", resp2.StatusCode)
	}
	if !resp2.Close {
		t.Fatalf("expected HTTP/1.1 Connection: close on 413 response")
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("oversized request reached upstream: hits=%d, want 1", upstreamHits.Load())
	}

	// 3. Stats and Prometheus metrics record bodyTooLarge without polluting upstream_errors.
	if got := a.stats.bodyTooLarge.Load(); got != 1 {
		t.Fatalf("stats.bodyTooLarge = %d, want 1", got)
	}
	if got := a.stats.upstreamErrors.Load(); got != 0 {
		t.Fatalf("stats.upstreamErrors = %d, want 0", got)
	}
	metrics := a.renderPrometheusMetrics()
	if !strings.Contains(metrics, "concert_request_body_too_large_total 1\n") {
		t.Fatalf("Prometheus metrics missing concert_request_body_too_large_total 1:\n%s", metrics)
	}
}

func TestMaxBodyBytes_RejectsBeforeWaitingRoom(t *testing.T) {
	gate := make(chan struct{})
	started := make(chan struct{}, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-gate
		_, _ = w.Write([]byte("ok"))
	}))
	defer origin.Close()

	cfg := testConfig(origin.URL)
	cfg.capacity = 1
	cfg.maxQueue = 1
	cfg.maxBodyBytes = 64
	a, front := newTestApp(t, cfg, nil)

	// Occupy the single waiting-room slot with a slow GET.
	done := make(chan struct{})
	go func() {
		defer close(done)
		resp, err := testClient.Get(front.URL + "/hold")
		if err == nil {
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}
	}()
	<-started

	// Oversized POST must receive 413 immediately without queuing or consuming a room ticket.
	req, _ := http.NewRequest(http.MethodPost, front.URL+"/upload", bytes.NewReader(bytes.Repeat([]byte("x"), 200)))
	resp, err := testClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status while room saturated = %d, want 413", resp.StatusCode)
	}
	if q := a.room.QueueDepth(); q != 0 {
		t.Fatalf("queue depth = %d after rejected oversized body, want 0", q)
	}

	close(gate)
	<-done
}

func TestMaxBodyBytes_JSONErrorWhenAPIJSONEnabled(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer origin.Close()

	cfg := testConfig(origin.URL)
	cfg.apiJSON = true
	cfg.maxBodyBytes = 32
	_, front := newTestApp(t, cfg, nil)

	req, _ := http.NewRequest(http.MethodPost, front.URL+"/api/v1/items", bytes.NewReader(bytes.Repeat([]byte("z"), 64)))
	req.Header.Set("Accept", "application/json")
	resp, err := testClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var payload struct {
		Error        string `json:"error"`
		MaxBodyBytes int64  `json:"max_body_bytes"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("decode 413 JSON %q: %v", string(raw), err)
	}
	if payload.Error != "payload_too_large" || payload.MaxBodyBytes != 32 {
		t.Fatalf("payload = %+v, want error=payload_too_large max_body_bytes=32", payload)
	}
}

func TestMaxBodyBytes_ChunkedStreamingCutoffAndNoCircuitTrip(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, "chunked=%d", len(b))
	}))
	defer origin.Close()

	cfg := testConfig(origin.URL)
	cfg.maxBodyBytes = 128
	cfg.upstreamCBFailures = 2
	cfg.upstreamCBCooldown = 30 * time.Second
	a, front := newTestApp(t, cfg, nil)

	sendChunked := func(size int) (int, string) {
		t.Helper()
		pr, pw := io.Pipe()
		go func() {
			defer pw.Close()
			rem := size
			chunk := bytes.Repeat([]byte("c"), 32)
			for rem > 0 {
				n := min(rem, len(chunk))
				if _, err := pw.Write(chunk[:n]); err != nil {
					return
				}
				rem -= n
			}
		}()
		req, err := http.NewRequest(http.MethodPost, front.URL+"/chunked", pr)
		if err != nil {
			t.Fatal(err)
		}
		req.ContentLength = -1 // force chunked Transfer-Encoding
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("chunked(%d): %v", size, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b)
	}

	// Exact boundary (128 bytes) chunked upload succeeds.
	if code, body := sendChunked(128); code != http.StatusOK || body != "chunked=128" {
		t.Fatalf("chunked(128) = %d %q, want 200 chunked=128", code, body)
	}

	// Exceeding limit 5 times (> upstreamCBFailures=2) must return 413 every time
	// and MUST NOT trip the upstream circuit breaker or increment upstreamErrors.
	for i := range 5 {
		code, _ := sendChunked(129 + i*64)
		if code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized chunked #%d: status=%d, want 413", i, code)
		}
	}

	if got := a.stats.bodyTooLarge.Load(); got != 5 {
		t.Fatalf("stats.bodyTooLarge = %d, want 5", got)
	}
	if got := a.stats.upstreamErrors.Load(); got != 0 {
		t.Fatalf("stats.upstreamErrors = %d, want 0", got)
	}

	// Upstream circuit breaker is still closed: valid request succeeds immediately.
	if code, body := sendChunked(64); code != http.StatusOK || body != "chunked=64" {
		t.Fatalf("post-413 valid chunked(64) = %d %q, want 200 chunked=64 (circuit breaker tripped?)", code, body)
	}
	// ReverseProxy uses FlushInterval: -1, so wait for the server goroutine's
	// post-flush defer in room.Middleware to release the slot.
	waitRoomOccupancyZero(t, a, 2*time.Second)
}

func TestMaxBodyBytes_ConcertfileHierarchyGlobalSiteRoute(t *testing.T) {
	var hits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, "ok:%s:%d", r.URL.Path, len(b))
	}))
	defer origin.Close()

	cfPath := filepath.Join(t.TempDir(), "Concertfile")
	content := fmt.Sprintf(`
{
    listen 127.0.0.1:0
    max_body_bytes 256B
}

a.example.test {
    upstream %s
    route /upload {
        max_body_bytes 2K
    }
    route /unlimited {
        max_body_bytes off
    }
    route /bypass-tiny {
        bypass on
        max_body_bytes 64B
    }
}

b.example.test {
    upstream %s
    max_body_bytes off
}

c.example.test {
    upstream %s
    max_body_bytes 100B
}
`, origin.URL, origin.URL, origin.URL)
	if err := os.WriteFile(cfPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	base := testConfig(origin.URL)
	base.configFile = cfPath
	vm, err := newVhostManager(base)
	if err != nil {
		t.Fatalf("newVhostManager: %v", err)
	}
	defer vm.Close()

	srv := httptest.NewServer(vm)
	defer srv.Close()

	post := func(host, path string, size int) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, bytes.NewReader(bytes.Repeat([]byte("a"), size)))
		req.Host = host
		resp, err := testClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s%s (%d): %v", host, path, size, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	cases := []struct {
		host string
		path string
		size int
		want int
	}{
		// Site A inherits global 256B.
		{"a.example.test", "/page", 256, http.StatusOK},
		{"a.example.test", "/page", 257, http.StatusRequestEntityTooLarge},
		// Route /upload overrides site with 2K (2048B).
		{"a.example.test", "/upload/file", 2048, http.StatusOK},
		{"a.example.test", "/upload/file", 2049, http.StatusRequestEntityTooLarge},
		// Route /unlimited disables cap with "off".
		{"a.example.test", "/unlimited/big", 8192, http.StatusOK},
		// Route /bypass-tiny enforces 64B even on bypass routes.
		{"a.example.test", "/bypass-tiny/hook", 64, http.StatusOK},
		{"a.example.test", "/bypass-tiny/hook", 65, http.StatusRequestEntityTooLarge},
		// Site B overrides global with "off".
		{"b.example.test", "/any", 8192, http.StatusOK},
		// Site C tightens global 256B down to 100B.
		{"c.example.test", "/any", 100, http.StatusOK},
		{"c.example.test", "/any", 101, http.StatusRequestEntityTooLarge},
	}
	for _, tc := range cases {
		if got := post(tc.host, tc.path, tc.size); got != tc.want {
			t.Errorf("POST %s%s (%d bytes) = %d, want %d", tc.host, tc.path, tc.size, got, tc.want)
		}
	}
}

func TestMaxBodyBytes_StreamPathExempt(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = fmt.Fprintf(w, "stream=%d", len(b))
	}))
	defer origin.Close()

	cfg := testConfig(origin.URL)
	cfg.streamPaths = "/events/*"
	cfg.maxBodyBytes = 32
	_, front := newTestApp(t, cfg, nil)

	// Acquire an admission pass first via GET /.
	admitResp, err := testClient.Get(front.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(admitResp.Body)
	_ = admitResp.Body.Close()
	var admitCk *http.Cookie
	for _, ck := range admitResp.Cookies() {
		if ck.Name == admitCookie {
			admitCk = ck
		}
	}
	if admitCk == nil {
		t.Fatal("missing admission pass cookie")
	}

	req, _ := http.NewRequest(http.MethodPost, front.URL+"/events/push", bytes.NewReader(bytes.Repeat([]byte("s"), 256)))
	req.AddCookie(admitCk)
	resp, err := testClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "stream=256" {
		t.Fatalf("stream path status=%d body=%q, want 200 stream=256", resp.StatusCode, string(body))
	}
}

func TestMaxBodyBytes_HotReloadViaSettings(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = fmt.Fprintf(w, "len=%d", len(b))
	}))
	defer origin.Close()

	cfg := testConfig(origin.URL)
	a, front := newTestApp(t, cfg, nil)

	post := func(n int) int {
		req, _ := http.NewRequest(http.MethodPost, front.URL+"/data", bytes.NewReader(bytes.Repeat([]byte("d"), n)))
		resp, err := testClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// Default (0 = unlimited): 512B succeeds.
	if code := post(512); code != http.StatusOK {
		t.Fatalf("default unlimited status = %d, want 200", code)
	}

	// Tighten live to 128 bytes.
	if err := a.changeSettings(map[string]json.RawMessage{"max_body_bytes": json.RawMessage(`128`)}, nil, netip.Addr{}); err != nil {
		t.Fatalf("changeSettings(128): %v", err)
	}
	if code := post(512); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("after cap=128, 512B status = %d, want 413", code)
	}
	if code := post(128); code != http.StatusOK {
		t.Fatalf("after cap=128, 128B status = %d, want 200", code)
	}

	// Disable live (0).
	if err := a.changeSettings(map[string]json.RawMessage{"max_body_bytes": json.RawMessage(`0`)}, nil, netip.Addr{}); err != nil {
		t.Fatalf("changeSettings(0): %v", err)
	}
	if code := post(512); code != http.StatusOK {
		t.Fatalf("after cap=0, 512B status = %d, want 200", code)
	}
}

func TestMaxBodyBytes_ConcurrentStress(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, "%d", len(b))
	}))
	defer origin.Close()

	cfg := testConfig(origin.URL)
	cfg.capacity = 16
	cfg.maxBodyBytes = 128
	a, front := newTestApp(t, cfg, nil)

	const workers = 12
	var wg sync.WaitGroup
	var expected413 atomic.Int64
	errs := make(chan error, workers*4)

	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			cl := &http.Client{Timeout: 5 * time.Second}

			// 1. Valid fixed-length
			r1, _ := http.NewRequest(http.MethodPost, front.URL+"/ok", bytes.NewReader(bytes.Repeat([]byte("a"), 128)))
			res1, err := cl.Do(r1)
			if err != nil {
				errs <- fmt.Errorf("w%d ok: %w", id, err)
				return
			}
			_, _ = io.ReadAll(res1.Body)
			_ = res1.Body.Close()
			if res1.StatusCode != http.StatusOK {
				errs <- fmt.Errorf("w%d ok status=%d", id, res1.StatusCode)
				return
			}

			// 2. Oversized fixed-length
			expected413.Add(1)
			r2, _ := http.NewRequest(http.MethodPost, front.URL+"/big", bytes.NewReader(bytes.Repeat([]byte("b"), 256)))
			res2, err := cl.Do(r2)
			if err != nil {
				errs <- fmt.Errorf("w%d big: %w", id, err)
				return
			}
			_, _ = io.ReadAll(res2.Body)
			_ = res2.Body.Close()
			if res2.StatusCode != http.StatusRequestEntityTooLarge {
				errs <- fmt.Errorf("w%d big status=%d", id, res2.StatusCode)
				return
			}

			// 3. Oversized chunked
			expected413.Add(1)
			pr, pw := io.Pipe()
			go func() {
				defer pw.Close()
				_, _ = pw.Write(bytes.Repeat([]byte("c"), 256))
			}()
			r3, _ := http.NewRequest(http.MethodPost, front.URL+"/bigchunk", pr)
			r3.ContentLength = -1
			res3, err := cl.Do(r3)
			if err != nil {
				errs <- fmt.Errorf("w%d bigchunk: %w", id, err)
				return
			}
			_, _ = io.ReadAll(res3.Body)
			_ = res3.Body.Close()
			if res3.StatusCode != http.StatusRequestEntityTooLarge {
				errs <- fmt.Errorf("w%d bigchunk status=%d", id, res3.StatusCode)
				return
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if got, want := a.stats.bodyTooLarge.Load(), expected413.Load(); got != want {
		t.Fatalf("stats.bodyTooLarge = %d, want %d", got, want)
	}
	waitRoomOccupancyZero(t, a, 2*time.Second)
}
