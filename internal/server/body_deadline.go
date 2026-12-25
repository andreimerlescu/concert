package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
)

var (
	errUploadTimeExceeded = errors.New("request body upload exceeded max upload time")
	errBodyReadAborted    = errors.New("request body read aborted")
	errBodyTooLarge       = errors.New("request body exceeded max_body_bytes")
)

type bodyTooLargeError struct {
	limit int64
}

func (e *bodyTooLargeError) Error() string {
	return fmt.Sprintf("request body exceeded max_body_bytes (%d bytes)", e.limit)
}

func (e *bodyTooLargeError) Is(target error) bool {
	return target == errBodyTooLarge
}

func (e *bodyTooLargeError) Unwrap() error {
	return &http.MaxBytesError{Limit: e.limit}
}

type ctxBodyLimitKey struct{}

type bodyLimitState struct {
	limit    int64
	apiJSON  bool
	tooLarge *atomic.Bool
}

func withBodyLimitState(req *http.Request, st *bodyLimitState) *http.Request {
	return req.WithContext(context.WithValue(req.Context(), ctxBodyLimitKey{}, st))
}

func bodyLimitStateFrom(ctx context.Context) *bodyLimitState {
	if ctx == nil {
		return nil
	}
	st, _ := ctx.Value(ctxBodyLimitKey{}).(*bodyLimitState)
	return st
}

// isBodyTooLarge reports whether the request body tripped max_body_bytes
// either via the typed error chain or via the request-scoped atomic flag.
func isBodyTooLarge(ctx context.Context, err error) (int64, bool) {
	if st := bodyLimitStateFrom(ctx); st != nil && st.tooLarge != nil && st.tooLarge.Load() {
		return st.limit, true
	}
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return mbe.Limit, true
	}
	if errors.Is(err, errBodyTooLarge) {
		if st := bodyLimitStateFrom(ctx); st != nil {
			return st.limit, true
		}
		return 0, true
	}
	return 0, false
}

// writeBodyTooLarge emits a 413 Payload Too Large response and closes HTTP/1.1
// connections so unread oversized request bytes are never drained on keep-alive.
func writeBodyTooLarge(w http.ResponseWriter, req *http.Request, apiJSON bool, limit int64) {
	w.Header().Set("Cache-Control", "no-store")
	if req != nil && req.ProtoMajor == 1 {
		w.Header().Set("Connection", "close")
	}
	if apiJSON && (req == nil || !wantsHTML(req)) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_, _ = w.Write(mustJSON(gin.H{"error": "payload_too_large", "max_body_bytes": limit}))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusRequestEntityTooLarge)
	_, _ = w.Write([]byte("request body too large\n"))
}

// deadlineBody wraps an inbound HTTP request body with a per-chunk idle
// read-progress deadline, a total wall-clock upload deadline (via Go's
// http.ResponseController.SetReadDeadline), and an optional hard byte cap
// (maxBytes > 0).
//
// Legitimate large uploads within maxBytes that make steady progress succeed up
// to maxTotal, stalled clients fail after idle, 1-byte tricklers fail at
// maxTotal, and bodies exceeding maxBytes fail immediately with errBodyTooLarge.
// Calling Abort expires the read deadline immediately so any goroutine blocked
// in Read (such as FastCGI STDIN streaming) unblocks without hanging or
// leaking, and post-handler keep-alive body draining does not block.
type deadlineBody struct {
	inner        io.ReadCloser
	rc           *http.ResponseController
	idle         time.Duration
	hardDeadline time.Time
	maxBytes     int64
	readBytes    int64

	eof      atomic.Bool
	tooLarge atomic.Bool
	dlMu     sync.Mutex
	aborted  bool
	abortOK  bool
}

func newDeadlineBody(w http.ResponseWriter, body io.ReadCloser, idle, maxTotal time.Duration, maxBytes int64) *deadlineBody {
	db := &deadlineBody{
		inner:    body,
		rc:       http.NewResponseController(w),
		idle:     idle,
		maxBytes: maxBytes,
	}
	if maxTotal > 0 {
		db.hardDeadline = time.Now().Add(maxTotal)
	}
	return db
}

func (b *deadlineBody) tripTooLarge() error {
	b.tooLarge.Store(true)
	b.Abort()
	return &bodyTooLargeError{limit: b.maxBytes}
}

func (b *deadlineBody) Read(p []byte) (int, error) {
	if b.maxBytes > 0 && b.tooLarge.Load() {
		return 0, &bodyTooLargeError{limit: b.maxBytes}
	}
	now := time.Now()
	if !b.hardDeadline.IsZero() && !now.Before(b.hardDeadline) {
		b.Abort()
		return 0, errUploadTimeExceeded
	}
	var dl time.Time
	if b.idle > 0 {
		dl = now.Add(b.idle)
	}
	if !b.hardDeadline.IsZero() && (dl.IsZero() || b.hardDeadline.Before(dl)) {
		dl = b.hardDeadline
	}
	b.dlMu.Lock()
	if b.aborted {
		b.dlMu.Unlock()
		if b.tooLarge.Load() {
			return 0, &bodyTooLargeError{limit: b.maxBytes}
		}
		return 0, errBodyReadAborted
	}
	if !dl.IsZero() {
		_ = b.rc.SetReadDeadline(dl)
	}
	b.dlMu.Unlock()

	dst := p
	var remaining int64
	if b.maxBytes > 0 {
		remaining = b.maxBytes - b.readBytes
		if remaining < 0 {
			return 0, b.tripTooLarge()
		}
		if len(dst) > 0 && remaining < math.MaxInt64 && int64(len(dst)) > remaining+1 {
			dst = p[:remaining+1]
		}
	}

	n, err := b.inner.Read(dst)
	if b.maxBytes > 0 && n > 0 {
		if int64(n) > remaining {
			return 0, b.tripTooLarge()
		}
		b.readBytes += int64(n)
	}
	if errors.Is(err, io.EOF) {
		b.eof.Store(true)
		b.dlMu.Lock()
		if !b.aborted {
			_ = b.rc.SetReadDeadline(time.Time{})
		}
		b.dlMu.Unlock()
	} else if err != nil {
		// On read timeout or connection error, mark aborted so post-handler
		// body draining does not re-block on the stalled peer.
		b.Abort()
	}
	return n, err
}

// Abort forces any blocked Read on the underlying client connection to return
// immediately with a read deadline error. Returns true if the underlying
// ResponseWriter supported SetReadDeadline. Safe to call concurrently.
func (b *deadlineBody) Abort() bool {
	b.dlMu.Lock()
	if !b.aborted {
		b.aborted = true
		b.abortOK = b.rc.SetReadDeadline(time.Now()) == nil
	}
	ok := b.abortOK
	b.dlMu.Unlock()
	return ok
}

func (b *deadlineBody) Close() error {
	if b.eof.Load() {
		b.dlMu.Lock()
		if !b.aborted {
			_ = b.rc.SetReadDeadline(time.Time{})
		}
		b.dlMu.Unlock()
	}
	return b.inner.Close()
}

// Finish restores the connection's read deadline if the request body reached
// EOF cleanly, or keeps it expired (forcing clean connection teardown) if the
// handler returned early while unread body bytes remained.
func (b *deadlineBody) Finish() {
	if b.eof.Load() {
		b.dlMu.Lock()
		if !b.aborted {
			_ = b.rc.SetReadDeadline(time.Time{})
			b.dlMu.Unlock()
			return
		}
		b.dlMu.Unlock()
	}
	b.Abort()
}
