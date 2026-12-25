package server

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVhost_WildcardDomainRedirectPreservesPathQueryAndMethod(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ORIGIN:" + r.Host + ":" + r.Method + ":" + r.URL.RequestURI()))
	}))
	defer origin.Close()

	cfPath := filepath.Join(t.TempDir(), "Concertfile")
	cf := fmt.Sprintf(`
{
    listen 127.0.0.1:0
}

yah.software {
    upstream %s
    preserve_host on
    bypass /mcp /mcp/* /healthz
    cap 16
}

graphicle.dev, www.graphicle.dev, www.yah.software {
    upstream %s
    redirect /legacy-exact https://yah.software/new-home 301
    redirect /old-docs/* https://yah.software/docs 301
    redirect /* https://yah.software 308
}
`, origin.URL, origin.URL)
	if err := os.WriteFile(cfPath, []byte(cf), 0o600); err != nil {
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

	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	do := func(method, host, path string) (int, string, string) {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(`{"jsonrpc":"2.0"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatalf("%s %s%s: %v", method, host, path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Location"), string(b)
	}

	// Primary domain serves normally through upstream.
	if code, _, body := do(http.MethodPost, "yah.software", "/mcp"); code != http.StatusOK || !strings.Contains(body, "ORIGIN:yah.software:POST:/mcp") {
		t.Fatalf("primary yah.software POST /mcp = (%d, %q)", code, body)
	}

	// Legacy domain redirects every path, query, trailing slash, and POST method cleanly.
	cases := []struct {
		method string
		host   string
		path   string
		status int
		loc    string
	}{
		{http.MethodGet, "graphicle.dev", "/", 308, "https://yah.software/"},
		{http.MethodGet, "graphicle.dev", "/r/andreimerlescu/concert?tab=graph&v=2", 308, "https://yah.software/r/andreimerlescu/concert?tab=graph&v=2"},
		{http.MethodPost, "graphicle.dev", "/mcp", 308, "https://yah.software/mcp"},
		{http.MethodGet, "www.graphicle.dev", "/play/", 308, "https://yah.software/play/"},
		{http.MethodGet, "www.yah.software", "/passes", 308, "https://yah.software/passes"},
		// Longest prefix wildcard beats catch-all /*.
		{http.MethodGet, "graphicle.dev", "/old-docs/guide?lang=en", 301, "https://yah.software/docs/guide?lang=en"},
		// Exact match beats wildcard rules.
		{http.MethodGet, "graphicle.dev", "/legacy-exact", 301, "https://yah.software/new-home"},
		// Open-redirect hardening: double-slash cleaned to single path under yah.software.
		{http.MethodGet, "graphicle.dev", "//evil.example/steal", 308, "https://yah.software/evil.example/steal"},
	}
	for _, tc := range cases {
		code, loc, _ := do(tc.method, tc.host, tc.path)
		if code != tc.status || loc != tc.loc {
			t.Errorf("%s %s%s => (%d, %q), want (%d, %q)", tc.method, tc.host, tc.path, code, loc, tc.status, tc.loc)
		}
	}
}
