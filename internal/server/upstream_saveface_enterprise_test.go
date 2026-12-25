//go:build enterprise

package server

import (
	"net/http"
	"strings"
	"testing"
)

func TestUpstreamDown_SaveFaceWaitingRoom_EnterpriseAgentAndEdgeLeaf(t *testing.T) {
	// 1. Keyed AI agent (Concert-Session) NEVER receives HTML even with Accept: text/html.
	up := newFakeUpstream(t)
	dead := deadLocalAddr(t)
	cfg := agentTestConfig(t, up, false)
	cfg.upstream = "http://" + dead
	cfg.admitSecret = []byte("0123456789abcdef0123456789abcdef")
	cfg.admitSecretGenerated = false
	_, front := newTestApp(t, cfg, nil)

	tok := session(t, front, "203.0.113.42")
	hdr := asAgent("203.0.113.42", tok)
	hdr["Accept"] = "text/html"
	agResp, agBody := get(t, front.URL+"/agent-page", hdr)
	if agResp.StatusCode != http.StatusBadGateway || !strings.Contains(string(agBody), "upstream unavailable") {
		t.Fatalf("keyed agent on down origin = %d %q, want 502 plain text", agResp.StatusCode, agBody)
	}

	// 2. Edge -> Leaf: when a Leaf's origin is down, Leaf must return raw 502
	// to the Edge (NOT save-face HTML), and when all Leaves are unreachable,
	// the Edge itself serves the Save-Face Waiting Room HTML to browsers.
	deadLeaf := deadLocalAddr(t)
	edgeCfg := tierConfig("http://" + deadLeaf)
	edgeCfg.role = roleEdge
	edgeCfg.nodeID = "edge-saveface"
	edgeCfg.retryAfter = 5
	_, edgeSrv := newTestApp(t, edgeCfg, nil)

	edgeResp, edgeBody := get(t, edgeSrv.URL+"/home", map[string]string{"Accept": "text/html"})
	if edgeResp.StatusCode != http.StatusServiceUnavailable ||
		edgeResp.Header.Get("Content-Type") != "text/html; charset=utf-8" ||
		!strings.Contains(string(edgeBody), "/_concert/busy.js") {
		t.Fatalf("edge with unreachable leaves = %d ct=%q body=%q, want 503 save-face HTML",
			edgeResp.StatusCode, edgeResp.Header.Get("Content-Type"), edgeBody)
	}

	// Leaf receiving a signed Concert-Hop request from an Edge while its own
	// origin is down must NOT serve HTML (must return plain-text 502 so Edge
	// can fail over and track silence accurately).
	deadOrigin := deadLocalAddr(t)
	_, leafSrv := newLeaf(t, "http://"+deadOrigin, nil)

	edgeToLeafCfg := tierConfig(leafSrv.URL)
	edgeToLeafCfg.role = roleEdge
	edgeToLeafCfg.nodeID = "edge-to-leaf"
	edgeToLeafCfg.upstreamRetries = 0
	_, edge2Srv := newTestApp(t, edgeToLeafCfg, nil)

	hopResp, hopBody := get(t, edge2Srv.URL+"/from-edge", map[string]string{"Accept": "text/html"})
	if hopResp.StatusCode != http.StatusBadGateway || !strings.Contains(string(hopBody), "upstream unavailable") {
		t.Fatalf("leaf answering edge hop on down origin = %d ct=%q body=%q, want 502 plain text",
			hopResp.StatusCode, hopResp.Header.Get("Content-Type"), hopBody)
	}
}
