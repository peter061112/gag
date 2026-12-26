package idempotency

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peter061112/gag/pkg/spi"
)

type spyMetrics struct {
	mu       sync.Mutex
	outcomes map[string]int
}

func (s *spyMetrics) IncIdempotencyRequest(outcome string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.outcomes == nil {
		s.outcomes = make(map[string]int)
	}
	s.outcomes[outcome]++
}

type failingStore struct {
	err error
}

func (f failingStore) Begin(context.Context, Scope, string, time.Duration) (Action, *StoredHTTPResponse, error) {
	return 0, nil, f.err
}
func (f failingStore) Complete(context.Context, Scope, StoredHTTPResponse) error { return f.err }
func (f failingStore) Abort(context.Context, Scope) error                        { return f.err }

type errBodyReader struct{}

func (errBodyReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }
func (errBodyReader) Close() error             { return nil }

func TestMemStoreLifecycleAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	store := NewMemStore(func() time.Time { return now })
	scope := Scope{OwnerID: "u1", Method: "post", RoutePattern: "/v1/runs", Key: "k1"}

	// Context cancellation checks
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := store.Begin(cancelled, scope, "fp1", 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled Begin, got %v", err)
	}
	if err := store.Complete(cancelled, scope, StoredHTTPResponse{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled Complete, got %v", err)
	}
	if err := store.Abort(cancelled, scope); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled Abort, got %v", err)
	}

	// Complete on missing scope is a no-op
	if err := store.Complete(context.Background(), scope, StoredHTTPResponse{StatusCode: 200}); err != nil {
		t.Fatalf("unexpected Complete error: %v", err)
	}

	act, resp, err := store.Begin(context.Background(), scope, "fp1", time.Minute)
	if err != nil || act != ActionExecute || resp != nil {
		t.Fatalf("expected Execute, got act=%v resp=%v err=%v", act, resp, err)
	}
	// In-progress check
	act, _, _ = store.Begin(context.Background(), scope, "fp1", time.Minute)
	if act != ActionInProgress {
		t.Fatalf("expected InProgress, got %v", act)
	}
	// Conflict check
	act, _, _ = store.Begin(context.Background(), scope, "fp2", time.Minute)
	if act != ActionConflict {
		t.Fatalf("expected Conflict, got %v", act)
	}
	// Complete & Replay
	hdr := http.Header{"X-Test": []string{"v1"}}
	if err := store.Complete(context.Background(), scope, StoredHTTPResponse{
		StatusCode: http.StatusCreated,
		Header:     hdr,
		Body:       []byte(`{"id":"r1"}`),
	}); err != nil {
		t.Fatalf("Complete failed: %v", err)
	}
	act, resp, err = store.Begin(context.Background(), scope, "fp1", time.Minute)
	if err != nil || act != ActionReplay || resp == nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected Replay 201, got act=%v resp=%v err=%v", act, resp, err)
	}
	// Advance clock past TTL -> fresh execute
	now = now.Add(2 * time.Minute)
	act, _, err = store.Begin(context.Background(), scope, "fp2", time.Minute)
	if err != nil || act != ActionExecute {
		t.Fatalf("expected fresh Execute after expiry, got act=%v err=%v", act, err)
	}
	// Abort releases in-progress lock
	if err := store.Abort(context.Background(), scope); err != nil {
		t.Fatalf("Abort failed: %v", err)
	}
	act, _, _ = store.Begin(context.Background(), scope, "fp2", time.Minute)
	if act != ActionExecute {
		t.Fatalf("expected Execute after Abort, got %v", act)
	}
}

func TestMiddlewareReplayConflictAuthAndErrors(t *testing.T) {
	metrics := &spyMetrics{}
	execCount := 0
	store := NewMemStore(nil)

	mw := NewMiddleware(MiddlewareConfig{
		Store:        store,
		MaxBodyBytes: 256,
		Metrics:      metrics,
		ResourceAuthorizer: func(r *http.Request, ownerID string) error {
			switch r.Header.Get("X-Authz") {
			case "notfound":
				return spi.ErrNotFound
			case "forbid":
				return errors.New("denied")
			default:
				return nil
			}
		},
	})

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		execCount++
		if r.Header.Get("X-Fail") == "500" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("boom"))
			return
		}
		if r.Header.Get("X-Panic") == "1" {
			panic("handler panic")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		w.WriteHeader(http.StatusAccepted) // duplicate WriteHeader ignored
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))

	// 1. GET bypasses middleware
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/v1/sessions", nil))
	if getRec.Code != http.StatusCreated {
		t.Fatalf("expected GET passthrough, got %d", getRec.Code)
	}

	// 2. ResourceAuthorizer 404 & 403
	nfReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
	nfReq.Header.Set("X-Authz", "notfound")
	nfRec := httptest.NewRecorder()
	handler.ServeHTTP(nfRec, nfReq)
	if nfRec.Code != http.StatusNotFound || !strings.Contains(nfRec.Body.String(), ErrCodeNotFound) {
		t.Fatalf("expected 404 anti-enumeration, got %d %s", nfRec.Code, nfRec.Body.String())
	}

	forbReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
	forbReq.Header.Set("X-Authz", "forbid")
	forbRec := httptest.NewRecorder()
	handler.ServeHTTP(forbRec, forbReq)
	if forbRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", forbRec.Code)
	}

	// 3. Bypass when key omitted and RequireKey=false
	noKeyReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{"a":1}`))
	noKeyRec := httptest.NewRecorder()
	handler.ServeHTTP(noKeyRec, noKeyReq)
	if noKeyRec.Code != http.StatusCreated {
		t.Fatalf("expected bypass 201, got %d", noKeyRec.Code)
	}

	// 4. First execution + canonical JSON replay (different key order)
	execBefore := execCount
	p := spi.Principal{Subject: "alice", TenantID: "t1"}
	r1 := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{"b":2,"a":1}`)).WithContext(spi.ContextWithPrincipal(context.Background(), p))
	r1.Header.Set("Content-Type", "application/json")
	r1.Header.Set(KeyHeader, "idem-1")
	w1 := httptest.NewRecorder()
	handler.ServeHTTP(w1, r1)
	if w1.Code != http.StatusCreated || execCount != execBefore+1 {
		t.Fatalf("expected 201 exec, got %d count=%d", w1.Code, execCount)
	}

	r2 := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{ "a": 1, "b": 2 }`)).WithContext(spi.ContextWithPrincipal(context.Background(), p))
	r2.Header.Set("Content-Type", "application/json")
	r2.Header.Set(KeyHeader, "idem-1")
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, r2)
	if w2.Code != http.StatusCreated || w2.Header().Get(ReplayedHeader) != "true" || execCount != execBefore+1 {
		t.Fatalf("expected replay 201 without re-exec, got code=%d replayed=%q count=%d", w2.Code, w2.Header().Get(ReplayedHeader), execCount)
	}

	// 5. Same key + different body -> 409 Conflict
	r3 := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{"a":99}`)).WithContext(spi.ContextWithPrincipal(context.Background(), p))
	r3.Header.Set("Content-Type", "application/json")
	r3.Header.Set(KeyHeader, "idem-1")
	w3 := httptest.NewRecorder()
	handler.ServeHTTP(w3, r3)
	if w3.Code != http.StatusConflict || !strings.Contains(w3.Body.String(), ErrCodeKeyConflict) {
		t.Fatalf("expected 409 conflict, got %d %s", w3.Code, w3.Body.String())
	}

	// 6. 5xx aborted (not cached when Cache5xx=false)
	r500 := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{"x":1}`))
	r500.Header.Set(KeyHeader, "idem-500")
	r500.Header.Set("X-Fail", "500")
	w500 := httptest.NewRecorder()
	handler.ServeHTTP(w500, r500)
	if w500.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", w500.Code)
	}
	r500Retry := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{"x":1}`))
	r500Retry.Header.Set(KeyHeader, "idem-500")
	w500Retry := httptest.NewRecorder()
	handler.ServeHTTP(w500Retry, r500Retry)
	if w500Retry.Code != http.StatusCreated || w500Retry.Header().Get(ReplayedHeader) == "true" {
		t.Fatalf("expected fresh retry 201 after 500 abort, got %d replayed=%q", w500Retry.Code, w500Retry.Header().Get(ReplayedHeader))
	}

	// 7. Oversized body -> 413
	bigReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", bytes.NewReader(bytes.Repeat([]byte("a"), 300)))
	bigReq.Header.Set(KeyHeader, "idem-big")
	bigRec := httptest.NewRecorder()
	handler.ServeHTTP(bigRec, bigReq)
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", bigRec.Code)
	}

	// 8. Panic aborts lock cleanly
	panicReq := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
	panicReq.Header.Set(KeyHeader, "idem-panic")
	panicReq.Header.Set("X-Panic", "1")
	func() {
		defer func() { _ = recover() }()
		handler.ServeHTTP(httptest.NewRecorder(), panicReq)
	}()
	afterPanic := httptest.NewRequest(http.MethodPost, "/v1/sessions", strings.NewReader(`{}`))
	afterPanic.Header.Set(KeyHeader, "idem-panic")
	apRec := httptest.NewRecorder()
	handler.ServeHTTP(apRec, afterPanic)
	if apRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 after panic abort, got %d", apRec.Code)
	}
}

func TestMiddlewareEdgeCases(t *testing.T) {
	// RequireKey=true -> 400
	reqKeyMW := NewMiddleware(MiddlewareConfig{RequireKey: true})
	h := reqKeyMW(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/runs", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 missing key, got %d", rec.Code)
	}

	// Store failure -> 500
	failMW := NewMiddleware(MiddlewareConfig{Store: failingStore{err: errors.New("db down")}})
	fh := failMW(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	fReq := httptest.NewRequest(http.MethodPost, "/v1/runs", strings.NewReader("raw"))
	fReq.Header.Set(KeyHeader, "k")
	fRec := httptest.NewRecorder()
	fh.ServeHTTP(fRec, fReq)
	if fRec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on store error, got %d", fRec.Code)
	}

	// Unreadable body -> 413
	badBodyReq := httptest.NewRequest(http.MethodPost, "/v1/runs", errBodyReader{})
	badBodyReq.Header.Set(KeyHeader, "k")
	badBodyRec := httptest.NewRecorder()
	h.ServeHTTP(badBodyRec, badBodyReq)
	if badBodyRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on read error, got %d", badBodyRec.Code)
	}

	// InProgress with 425 Too Early + nil body + Pattern route + writeStoredResponse(nil)
	s := NewMemStore(nil)
	inProgMW := NewMiddleware(MiddlewareConfig{
		Store:                s,
		InProgressStatusCode: http.StatusTooEarly,
	})
	scope := Scope{Method: http.MethodPost, RoutePattern: "POST /v1/runs", Key: "busy"}
	_, _, _ = s.Begin(context.Background(), scope, CanonicalizeAndHashBody("", nil), time.Minute)
	busyReq := httptest.NewRequest(http.MethodPost, "/v1/runs", nil)
	busyReq.Body = nil
	busyReq.Pattern = "POST /v1/runs"
	busyReq.Header.Set(KeyHeader, "busy")
	busyRec := httptest.NewRecorder()
	inProgMW(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(busyRec, busyReq)
	if busyRec.Code != http.StatusTooEarly {
		t.Fatalf("expected 425 Too Early, got %d", busyRec.Code)
	}

	nilW := httptest.NewRecorder()
	writeStoredResponse(nilW, nil)
	if nilW.Code != http.StatusOK {
		t.Fatalf("expected 200 on nil stored response, got %d", nilW.Code)
	}

	if got := defaultRoutePattern(&http.Request{}); got != "" {
		t.Fatalf("expected empty route pattern, got %q", got)
	}
	if _, err := readAndRestoreBody(&http.Request{Body: io.NopCloser(strings.NewReader("hi"))}, 10); err != nil {
		t.Fatalf("unexpected readAndRestoreBody error: %v", err)
	}
	rcw := &responseCaptureWriter{header: make(http.Header)}
	_, _ = rcw.Write([]byte("implicit-200"))
	if rcw.status != http.StatusOK {
		t.Fatalf("expected implicit 200, got %d", rcw.status)
	}
}
