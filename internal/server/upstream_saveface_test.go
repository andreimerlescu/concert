package server

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andreimerlescu/concert/internal/configfile"
	"github.com/andreimerlescu/concert/internal/waitingroom"
)

// deadLocalAddr reserves an ephemeral loopback TCP port and immediately closes
// the listener so dials fail deterministically with connection refused.
func deadLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestUpstreamDown_SaveFaceWaitingRoom_HTMLAndProtocolBoundaries(t *testing.T) {
	dead := deadLocalAddr(t)
	cfg := testConfig("http://" + dead)
	cfg.retryAfter = 7
	cfg.assets = "/assets/*"
	cfg.assetPublic = "/pub/*"
	cfg.streamPaths = "/events/*"

	a, front := newTestApp(t, cfg, nil)

	wrCfg := waitingroom.DefaultConfig()
	wrCfg.BrandName = "YAH Software"
	wrCfg.Theme = waitingroom.ThemeSynthwave84
	wrCfg.AccentColor = "#36f9f6"
	if err := a.wr.Save(wrCfg); err != nil {
		t.Fatalf("save waitingroom config: %v", err)
	}
	if _, err := a.wr.UpdateBroadcast("Deploying update — back in 30s", time.Now().UTC()); err != nil {
		t.Fatalf("update waitingroom broadcast: %v", err)
	}
	wantCSP := waitingroom.ContentSecurityPolicy(a.waitingRoomConfig())

	// 1. Browser HTML GET receives branded Save-Face Waiting Room 503.
	htmlResp, htmlBody := get(t, front.URL+"/", map[string]string{
		"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"Accept-Language": "he",
	})
	if htmlResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("HTML GET status = %d, want 503 (body=%q)", htmlResp.StatusCode, htmlBody)
	}
	if got := htmlResp.Header.Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q, want text/html; charset=utf-8", got)
	}
	if got := htmlResp.Header.Get("Retry-After"); got != "7" {
		t.Errorf("Retry-After = %q, want 7", got)
	}
	if got := htmlResp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := htmlResp.Header.Get("Content-Security-Policy"); got != wantCSP {
		t.Errorf("CSP = %q, want %q", got, wantCSP)
	}
	if got := htmlResp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := htmlResp.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy = %q, want no-referrer", got)
	}
	if got := htmlResp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	if got := htmlResp.Header.Get(headerConcertQueue); got != "" {
		t.Errorf("%s = %q, want empty on upstream-down save-face response", headerConcertQueue, got)
	}
	bodyStr := string(htmlBody)
	for _, want := range []string{
		`lang="he"`,
		`dir="rtl"`,
		`data-gd-theme="synthwave84"`,
		`data-accent="#36f9f6"`,
		`data-retry-after="7"`,
		`href="/_concert/waiting.css"`,
		`src="/_concert/busy.js"`,
		"YAH Software",
		"Deploying update — back in 30s",
		`id="retry-now"`,
	} {
		if !strings.Contains(bodyStr, want) {
			t.Errorf("HTML save-face body missing %q", want)
		}
	}
	for _, forbid := range []string{"{{.RetryAfter}}", "{{.NoAutoReloadAttr}}", `data-no-auto-reload="1"`, "<style", "<script>"} {
		if strings.Contains(bodyStr, forbid) {
			t.Errorf("HTML save-face body must not contain %q", forbid)
		}
	}

	// 2. Browser HTML HEAD gets 503 + save-face headers and empty body.
	headResp, headBody := doReq(t, testClient, http.MethodHead, front.URL+"/", map[string]string{
		"Accept": "text/html",
	}, nil)
	if headResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("HTML HEAD status = %d, want 503", headResp.StatusCode)
	}
	if headResp.Header.Get("Content-Type") != "text/html; charset=utf-8" || headResp.Header.Get("Retry-After") != "7" {
		t.Errorf("HTML HEAD headers ct=%q retry=%q", headResp.Header.Get("Content-Type"), headResp.Header.Get("Retry-After"))
	}
	if len(headBody) != 0 {
		t.Errorf("HTML HEAD body length = %d, want 0", len(headBody))
	}

	// 3. Browser HTML POST gets save-face page with data-no-auto-reload="1" (never auto-resubmits forms).
	postResp, postBody := doReq(t, testClient, http.MethodPost, front.URL+"/submit", map[string]string{
		"Accept":       "text/html",
		"Content-Type": "application/x-www-form-urlencoded",
	}, strings.NewReader("a=1"))
	if postResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("HTML POST status = %d, want 503", postResp.StatusCode)
	}
	if !strings.Contains(string(postBody), `data-no-auto-reload="1"`) {
		t.Errorf("HTML POST save-face body missing data-no-auto-reload=\"1\"")
	}

	// 4. Non-HTML clients (API, CSS, curl, empty Accept) keep 502 plain text.
	nonHTMLCases := []struct {
		name   string
		path   string
		accept string
	}{
		{"empty Accept", "/api/repos", ""},
		{"wildcard curl", "/", "*/*"},
		{"JSON API", "/api/repos", "application/json"},
		{"CSS stylesheet", "/themes.css", "text/css,*/*;q=0.1"},
	}
	for _, tc := range nonHTMLCases {
		t.Run(tc.name, func(t *testing.T) {
			var hdr map[string]string
			if tc.accept != "" {
				hdr = map[string]string{"Accept": tc.accept}
			}
			resp, body := get(t, front.URL+tc.path, hdr)
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502 (body=%q)", resp.StatusCode, body)
			}
			if !strings.Contains(string(body), "upstream unavailable") {
				t.Errorf("body = %q, want upstream unavailable", body)
			}
		})
	}

	// 5. Explicit public asset path & WebSocket upgrade keep 502 even with Accept: text/html.
	assetResp, assetBody := get(t, front.URL+"/pub/app.css", map[string]string{"Accept": "text/html"})
	if assetResp.StatusCode != http.StatusBadGateway || !strings.Contains(string(assetBody), "upstream unavailable") {
		t.Fatalf("public asset with Accept: text/html = %d %q, want 502 plain text", assetResp.StatusCode, assetBody)
	}

	pass := a.admit.mint(passID{1, 2, 3}, time.Now())
	privAssetResp, privAssetBody := get(t, front.URL+"/assets/logo.png", withPass(pass, map[string]string{"Accept": "text/html"}))
	if privAssetResp.StatusCode != http.StatusBadGateway || !strings.Contains(string(privAssetBody), "upstream unavailable") {
		t.Fatalf("private asset with Accept: text/html = %d %q, want 502 plain text", privAssetResp.StatusCode, privAssetBody)
	}

	streamResp, streamBody := get(t, front.URL+"/events/live", withPass(pass, map[string]string{"Accept": "text/html"}))
	if streamResp.StatusCode != http.StatusBadGateway || !strings.Contains(string(streamBody), "upstream unavailable") {
		t.Fatalf("stream path with Accept: text/html = %d %q, want 502 plain text", streamResp.StatusCode, streamBody)
	}

	wsResp, wsBody := get(t, front.URL+"/ws", map[string]string{
		"Accept":  "text/html",
		"Upgrade": "websocket",
	})
	if wsResp.StatusCode != http.StatusBadGateway || !strings.Contains(string(wsBody), "upstream unavailable") {
		t.Fatalf("websocket upgrade with Accept: text/html = %d %q, want 502 plain text", wsResp.StatusCode, wsBody)
	}

	// 6. Upstream error counter incremented and zero room slots leaked.
	if got := a.stats.upstreamErrors.Load(); got < 10 {
		t.Errorf("upstreamErrors = %d, want >= 10", got)
	}
	if got := a.room.Len(); got != 0 {
		t.Errorf("room occupancy = %d, want 0 (leaked slot)", got)
	}
}

func TestUpstreamDown_SaveFaceWaitingRoom_CircuitOpenAndRecovery(t *testing.T) {
	// Part A: Open circuit breaker serves save-face HTML to browsers and plain text to non-HTML.
	var failOrigin atomic.Bool
	failOrigin.Store(true)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failOrigin.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte("origin recovered"))
	}))
	defer up.Close()

	cfg := testConfig(up.URL)
	cfg.retryAfter = 4
	cfg.upstreamCBFailures = 1
	cfg.upstreamCBCooldown = 30 * time.Second
	a, front := newTestApp(t, cfg, nil)

	// First request trips circuit breaker via origin 502.
	tripResp, _ := get(t, front.URL+"/trip", nil)
	if tripResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("trip status = %d, want 502", tripResp.StatusCode)
	}

	// Next browser HTML request hits errCircuitOpen -> save-face 503 HTML.
	cbHTMLResp, cbHTMLBody := get(t, front.URL+"/home", map[string]string{"Accept": "text/html"})
	if cbHTMLResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("circuit-open HTML status = %d, want 503", cbHTMLResp.StatusCode)
	}
	if got := cbHTMLResp.Header.Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Errorf("circuit-open HTML Content-Type = %q, want text/html; charset=utf-8", got)
	}
	if got := cbHTMLResp.Header.Get("Retry-After"); got != "4" {
		t.Errorf("circuit-open HTML Retry-After = %q, want 4", got)
	}
	if got := cbHTMLResp.Header.Get(headerConcertQueue); got != "" {
		t.Errorf("circuit-open HTML emitted %s=%q", headerConcertQueue, got)
	}
	if !strings.Contains(string(cbHTMLBody), `data-retry-after="4"`) || !strings.Contains(string(cbHTMLBody), "/_concert/busy.js") {
		t.Errorf("circuit-open HTML body missing save-face markers: %q", cbHTMLBody)
	}

	// Same open circuit breaker for non-HTML client preserves plain-text "upstream circuit open".
	cbRawResp, cbRawBody := get(t, front.URL+"/api/ping", nil)
	if cbRawResp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(cbRawBody), "upstream circuit open") {
		t.Fatalf("circuit-open raw = %d %q, want 503 upstream circuit open", cbRawResp.StatusCode, cbRawBody)
	}
	if got := a.room.Len(); got != 0 {
		t.Errorf("room occupancy = %d, want 0", got)
	}

	// Part B: Recovery from dead port -> live listener on the exact same address.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	cfg2 := testConfig("http://" + addr)
	cfg2.retryAfter = 3
	a2, front2 := newTestApp(t, cfg2, nil)

	downResp, downBody := get(t, front2.URL+"/landing", map[string]string{"Accept": "text/html"})
	if downResp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(downBody), "/_concert/busy.js") {
		t.Fatalf("while down: got %d %q, want 503 save-face HTML", downResp.StatusCode, downBody)
	}

	// Bring origin online on the same address.
	liveLn, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("re-listen %s: %v", addr, err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<h1>live origin</h1>"))
	})}
	go func() { _ = srv.Serve(liveLn) }()
	t.Cleanup(func() { _ = srv.Close() })

	upResp, upBody := get(t, front2.URL+"/landing", map[string]string{"Accept": "text/html"})
	if upResp.StatusCode != http.StatusOK || string(upBody) != "<h1>live origin</h1>" {
		t.Fatalf("after recovery: got %d %q, want 200 live origin", upResp.StatusCode, upBody)
	}
	if got := a2.room.Len(); got != 0 {
		t.Errorf("after recovery room occupancy = %d, want 0", got)
	}
}

func TestUpstreamDown_SaveFaceWaitingRoom_SubRoute(t *testing.T) {
	up := newFakeUpstream(t)
	dead := deadLocalAddr(t)

	cfg := testConfig(up.URL())
	cfg.retryAfter = 6
	cfg.siteRoutes = []configfile.RouteConfig{
		{Path: "/sub", Upstream: "http://" + dead},
	}
	_, front := newTestApp(t, cfg, up)

	// Sub-route HTML browser gets save-face 503.
	htmlResp, htmlBody := get(t, front.URL+"/sub/page", map[string]string{"Accept": "text/html"})
	if htmlResp.StatusCode != http.StatusServiceUnavailable || htmlResp.Header.Get("Retry-After") != "6" ||
		!strings.Contains(string(htmlBody), `data-retry-after="6"`) {
		t.Fatalf("sub-route HTML = %d retry=%q body=%q", htmlResp.StatusCode, htmlResp.Header.Get("Retry-After"), htmlBody)
	}

	// Sub-route non-HTML gets 502 plain text.
	apiResp, apiBody := get(t, front.URL+"/sub/api", map[string]string{"Accept": "application/json"})
	if apiResp.StatusCode != http.StatusBadGateway || !strings.Contains(string(apiBody), "upstream unavailable") {
		t.Fatalf("sub-route JSON = %d %q, want 502 upstream unavailable", apiResp.StatusCode, apiBody)
	}
}
