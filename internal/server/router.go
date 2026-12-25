package server

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/andreimerlescu/concert/internal/static"
	"github.com/gin-gonic/gin"
)

// buildRouter wires routes in the order that determines what is guarded:
// client identification and ban enforcement first, then ops, bypass, asset
// and stream routes (outside the room), then the priority gate, the agent
// gate and the API interceptor, then room's middleware, then the gated
// proxy catch-all.
// Route conflicts make gin panic; they are returned as errors instead.
func buildRouter(g *generation) (engine *gin.Engine, err error) {
	defer func() {
		if p := recover(); p != nil {
			engine = nil
			err = fmt.Errorf("route registration: %v", p)
		}
	}()

	cfg := g.cfg
	r := gin.New()

	// A proxy must forward paths exactly as received. Gin's defaults would
	// answer "/foo/" with a 301 to "/foo" instead of passing it upstream.
	r.RedirectTrailingSlash = false
	r.RedirectFixedPath = false
	r.HandleMethodNotAllowed = false
	_ = r.SetTrustedProxies(nil) // concert resolves client IPs itself

	r.Use(concertRecovery())
	r.Use(correlateMiddleware)
	if g.a != nil && g.a.tracer != nil {
		r.Use(g.telemetryMiddleware)
	}
	r.Use(g.mainSecurityHeaders)
	r.Use(g.identify) // before the logger: banned requests are never logged
	if cfg.accessLogEnabled {
		out := cfg.accessLog
		if out == nil {
			out = os.Stdout
		}
		if strings.EqualFold(strings.TrimSpace(cfg.logFormat), "json") {
			r.Use(jsonAccessLogger(out, cfg))
		} else {
			r.Use(gin.LoggerWithConfig(gin.LoggerConfig{
				Output: out,
				Skip:   accessLogSkipper(cfg),
			}))
		}
	}

	// ---- A leaf's verified hop requests skip everything below. ----
	if g.a.topo.isLeaf() {
		r.Use(g.hopFastPath)
	}

	// ---- Outside the room. ----
	registerOps(r, g)
	registerHopControl(r, g)
	registerConcertRoutes(r, g)
	if g.guard != nil {
		r.Use(g.guardEarlyMiddleware)
	}
	if g.routes != nil {
		r.Use(g.routeDispatchMiddleware)
	}
	streamRules := parsePaths(cfg.streamPaths)
	r.Use(g.maxBodyEarlyCheck(streamRules))
	registerPaths(r, parsePaths(cfg.bypass), g.serveStaticOrForward(false, classBypass))
	registerPaths(r, parsePaths(cfg.assets), g.assets.private, g.serveStaticOrForward(true, classAsset))
	registerPaths(r, parsePaths(cfg.assetPublic), g.assets.public, g.serveStaticOrForward(true, classAsset))
	registerPaths(r, streamRules, g.streams.handle, g.forwardAs(classStream))

	// ---- Offload remaining mounted/root static files before the waiting room. ----
	if g.static != nil {
		r.Use(g.staticOffload)
	}

	// ---- Serve eligible anonymous GET/HEAD pages from the bounded micro-cache. ----
	if g.microCache != nil {
		r.Use(g.microCacheMiddleware)
	}

	// ---- Run ahead of room's middleware on gated requests only. ----
	// The priority gate comes first, so its lane requests and refused forms
	// are answered before the waiting-room header and API interceptors wrap
	// the writer.
	r.Use(g.priorityGate)
	r.Use(g.agentGate) // keyed places for Concert-Session clients; see agent.go
	if g.guard != nil {
		r.Use(g.guardPreQueueMiddleware)
	}
	r.Use(g.dropMiddleware)
	r.Use(waitingRoomSignalHeaders(g.a, cfg.retryAfter))
	if cfg.apiJSON {
		r.Use(apiQueueResponses(g.a, cfg.retryAfter))
	}
	r.Use(g.waitingRoomStudioMiddleware)
	r.Use(g.queueStatusEnricherMiddleware)

	// ---- Attaches room's middleware and GET /queue/status. ----
	g.a.room.RegisterRoutes(r)

	// ---- Everything else: gated, then proxied. ----
	// Gin rebuilds the NoRoute chain on every Use(), so this catch-all
	// inherits every middleware above plus room's.
	r.NoRoute(g.gated)

	return r, nil
}

func registerPaths(r *gin.Engine, rules []pathRule, handlers ...gin.HandlerFunc) {
	for _, rule := range rules {
		r.Any(rule.pattern(), handlers...)
	}
}

// tryStatic attempts to serve c directly from local static roots/mounts.
// Returns true when the response was written or aborted (200/206/304/404) so
// the caller must not forward upstream.
func (g *generation) tryStatic(c *gin.Context, authoritative bool) bool {
	if g.static == nil {
		return false
	}
	switch g.static.Serve(c.Writer, c.Request, authoritative) {
	case static.ResultServed:
		g.a.stats.staticServed.Add(1)
		c.Set(ctxAdmitted, true)
		return true
	case static.ResultNotFound:
		g.a.stats.staticNotFound.Add(1)
		c.AbortWithStatus(http.StatusNotFound)
		return true
	case static.ResultForbidden:
		c.AbortWithStatus(http.StatusNotFound)
		return true
	default:
		return false
	}
}

func (g *generation) serveStaticOrForward(authoritative bool, class trafficClass) gin.HandlerFunc {
	fwd := g.forwardAs(class)
	return func(c *gin.Context) {
		if g.tryStatic(c, authoritative) {
			return
		}
		fwd(c)
	}
}

// staticOffload serves requests targeting explicit -static-mounts prefixes or
// existing safe static files inside -static-root (plus blocked dotfiles) under
// Concert's global asset cap, before they can consume a waiting-room slot or
// wake up the upstream / php-fpm.
func (g *generation) staticOffload(c *gin.Context) {
	if g.static == nil {
		return
	}
	p := c.Request.URL.Path
	if strings.HasPrefix(p, "/_room") || strings.HasPrefix(p, "/_concert") || p == "/queue/status" || isTicketStatus(p) {
		return
	}
	inMount := g.static.MatchMount(p)
	if !inMount && !g.static.HasRootStaticFile(c.Request) {
		return
	}
	prio := g.assets.priorityForRequest(c.Request, time.Now())
	if !acquirePriority(c.Request.Context(), g.assets.global, prio, g.cfg.assetWait) {
		g.a.stats.assetGlobalThrottled.Add(1)
		c.Header("Retry-After", "1")
		c.AbortWithStatus(http.StatusServiceUnavailable)
		return
	}
	handled := g.tryStatic(c, inMount)
	_ = g.assets.global.Release()
	if handled {
		g.a.stats.assetServed.Add(1)
		c.Abort()
	}
}

// statusRules are room's status routes and concert's health check: polled
// every few seconds by every waiting visitor, so they stay out of the access
// log and the history. /queue/status/{id} is a keyed ticket's public place.
var statusRules = []pathRule{
	{path: "/queue/status"},
	{path: "/queue/status", prefix: true},
	{path: "/_room/healthz"},
	{path: "/_room/readyz"},
	{path: "/_room/metrics"},
}

// isTicketStatus reports whether p is room's GET /queue/status/{id}.
func isTicketStatus(p string) bool {
	return strings.HasPrefix(p, "/queue/status/")
}

// accessLogSkipper keeps asset traffic and pollers out of the access log.
// Assets are the bulk of requests; a log line each would dominate I/O.
func accessLogSkipper(cfg config) func(*gin.Context) bool {
	quiet := append(parsePaths(cfg.assets), parsePaths(cfg.assetPublic)...)
	quiet = append(quiet, statusRules...)
	return func(c *gin.Context) bool {
		p := c.Request.URL.Path
		for _, rule := range quiet {
			if rule.matches(p) {
				return true
			}
		}
		return false
	}
}

// gated handles requests room has admitted, and priority-lane requests:
// issue or refresh the admission pass, then proxy. The pass the visitor
// ends up holding travels with the request, so a Concert-Priority grant
// from the origin is bound to it (see priority.go).
func (g *generation) gated(c *gin.Context) {
	g.a.recordAdmission(time.Now().UTC())
	id, status := g.a.admit.refresh(c.Writer, c.Request, time.Now())
	if status == passForged {
		g.strike(c, strikeForgedPass)
	}
	if id != (passID{}) {
		c.Request = c.Request.WithContext(withPassID(c.Request.Context(), id))
	}
	g.forwardPage(c)
}

// effectiveMaxBodyBytes returns the active inbound request body-size cap in
// bytes for c (0 = unlimited). A declarative route's max_body_bytes (including
// explicit "0"/"off") overrides the site/global/CLI max_body_bytes.
func (g *generation) effectiveMaxBodyBytes(c *gin.Context) int64 {
	if cr := matchedRouteFrom(c); cr != nil && cr.hasMaxBodyBytes {
		return cr.maxBodyBytes
	}
	return g.cfg.maxBodyBytes
}

// maxBodyEarlyCheck rejects requests whose declared Content-Length exceeds the
// effective max_body_bytes cap with 413 Payload Too Large before they can
// acquire waiting-room, priority-lane, or upstream resources. Chunked and
// unknown-length bodies are enforced while streaming in proxyForward.
func (g *generation) maxBodyEarlyCheck(streamRules []pathRule) gin.HandlerFunc {
	return func(c *gin.Context) {
		p := c.Request.URL.Path
		if isGuardExemptPath(p) {
			c.Next()
			return
		}
		for _, rule := range streamRules {
			if rule.matches(p) {
				c.Next()
				return
			}
		}
		limit := g.effectiveMaxBodyBytes(c)
		if limit > 0 && c.Request.ContentLength > limit {
			g.a.stats.bodyTooLarge.Add(1)
			c.Set(ctxSkipWaitingHeaders, true)
			writeBodyTooLarge(c.Writer, c.Request, g.cfg.apiJSON, limit)
			c.Abort()
			return
		}
		c.Next()
	}
}

// proxyForward marks the request as admitted, picks its upstream (honoring
// matched declarative SiteConfig.Routes overrides, strip_prefix, per-route
// concurrency caps, and max_body_bytes), attaches the resolved client IP, body
// read deadlines and size cap (for non-stream requests), and an edge's claim,
// and hands it to the proxy.
func (g *generation) proxyForward(c *gin.Context) {
	isStream := c.GetBool(ctxIsStream)
	var bodyLimit int64
	if !isStream {
		bodyLimit = g.effectiveMaxBodyBytes(c)
		if bodyLimit > 0 && c.Request.ContentLength > bodyLimit {
			g.a.stats.bodyTooLarge.Add(1)
			c.Set(ctxSkipWaitingHeaders, true)
			writeBodyTooLarge(c.Writer, c.Request, g.cfg.apiJSON, bodyLimit)
			c.Abort()
			return
		}
	}

	cr := matchedRouteFrom(c)
	if cr != nil && cr.sem != nil {
		if !cr.sem.TryAcquire() {
			c.Set(ctxSkipWaitingHeaders, true)
			c.Header("Cache-Control", "no-store")
			c.Header("Retry-After", strconvItoa(max(g.cfg.retryAfter, 1)))
			c.AbortWithStatus(http.StatusServiceUnavailable)
			return
		}
		defer func() { _ = cr.sem.Release() }()
	}

	c.Set(ctxAdmitted, true)
	pool := g.upstreams
	proxy := g.proxy
	if cr != nil && cr.pool != nil && cr.proxy != nil {
		pool = cr.pool
		proxy = cr.proxy
	}
	req := c.Request
	if cr != nil && cr.cfg.StripPrefix {
		r2 := req.Clone(req.Context())
		r2.URL.Path = cr.stripRequestPath(req.URL.Path)
		r2.URL.RawPath = ""
		req = r2
	}
	req = selectBackendForRequest(req, pool)
	req = withUpstreamFallback(req, g.upstreamFallbackState(c))
	req = g.edgeClaim(c, req)
	if hopIP, ok := hopInClientIP(req.Context()); ok {
		req = withFastCGIClientIP(req, hopIP.String())
	} else if ip := clientIPFrom(c); ip.IsValid() {
		req = withFastCGIClientIP(req, ip.String())
	}
	if isStream {
		req = withReqIsStream(req)
	} else if req.Body != nil && req.Body != http.NoBody && req.ContentLength != 0 &&
		(g.cfg.bodyReadIdleTimeout > 0 || g.cfg.maxUploadTime > 0 || bodyLimit > 0) {
		db := newDeadlineBody(c.Writer, req.Body, g.cfg.bodyReadIdleTimeout, g.cfg.maxUploadTime, bodyLimit)
		defer db.Finish()
		r2 := req.Clone(req.Context())
		r2.Body = db
		if bodyLimit > 0 {
			r2 = withBodyLimitState(r2, &bodyLimitState{
				limit:    bodyLimit,
				apiJSON:  g.cfg.apiJSON,
				tooLarge: &db.tooLarge,
			})
		}
		req = withFastCGIBodyAbort(r2, db.Abort)
	}
	proxy.ServeHTTP(c.Writer, req)
}

func (g *generation) upstreamFallbackState(c *gin.Context) upstreamFallbackState {
	st := upstreamFallbackState{
		app:        g.a,
		retryAfter: g.cfg.retryAfter,
	}
	if c != nil {
		st.isAgent = c.GetString(ctxAgentKey) != ""
		st.isUpgrade = c.GetBool(ctxIsStream)
		if c.Request != nil {
			if c.Request.Header.Get("Concert-Session") != "" {
				st.isAgent = true
			}
			if strings.EqualFold(c.Request.Header.Get("Upgrade"), "websocket") {
				st.isUpgrade = true
			}
		}
		if v, ok := c.Get(ctxTrafficClass); ok {
			if tc, ok := v.(trafficClass); ok {
				st.trafficClass = tc
			}
		}
	}
	return st
}

// concertRecovery catches unexpected request panics while re-panicking
// http.ErrAbortHandler so net/http (HTTP/1.1, HTTP/2) and quic-go/http3 reset
// the client connection or stream instead of finishing with a silently
// truncated 200 OK when httputil.ReverseProxy aborts a stalled upstream body.
func concertRecovery() gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(http.ErrAbortHandler)
				}
				// Never dump payment authorizations, wallet sessions or cookies.
				log.Printf("request panic on %s", clip(c.Request.URL.Path, 256))
				c.AbortWithStatus(http.StatusInternalServerError)
			}
		}()
		c.Next()
	}
}

func janitorInterval(d time.Duration) time.Duration {
	if iv := d / 2; iv > 10*time.Second {
		return iv
	}
	return 10 * time.Second
}
