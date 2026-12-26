package streamhttp_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/stream"
	"github.com/peter061112/gag/pkg/telemetry"
	"github.com/peter061112/gag/sdk/streamhttp"
)

func synthOpenAIKey() string {
	return "sk-proj-" + "SynthHTTP" + "Key01234567" + "89AbCdEf"
}

func synthGitHubToken() string {
	return "ghp_" + "SynthHTTP" + "GH0123456789" + "AbCdEfGh"
}

type parsedSSEEvent struct {
	ID    uint64
	Event string
	Data  string
}

func readSSEEvent(br *bufio.Reader) (parsedSSEEvent, bool, error) {
	var ev parsedSSEEvent
	var dataLines []string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			if errors.Is(err, io.EOF) && ev.Event == "" && len(dataLines) == 0 {
				return parsedSSEEvent{}, false, io.EOF
			}
			return parsedSSEEvent{}, false, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if ev.Event != "" || len(dataLines) > 0 || ev.ID > 0 {
				ev.Data = strings.Join(dataLines, "\n")
				return ev, false, nil
			}
			continue
		}
		if strings.HasPrefix(line, ": keepalive") {
			return parsedSSEEvent{}, true, nil
		}
		if strings.HasPrefix(line, "id: ") {
			v, _ := strconv.ParseUint(strings.TrimPrefix(line, "id: "), 10, 64)
			ev.ID = v
		} else if strings.HasPrefix(line, "event: ") {
			ev.Event = strings.TrimPrefix(line, "event: ")
		} else if strings.HasPrefix(line, "data: ") {
			dataLines = append(dataLines, strings.TrimPrefix(line, "data: "))
		}
	}
}

func waitForSubscribers(t *testing.T, broker *stream.Broker, want int64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if broker.Stats().SubscribersActive == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("SubscribersActive = %d, want %d within %v", broker.Stats().SubscribersActive, want, timeout)
}

type rawRecordingWSWriter struct {
	mu     sync.Mutex
	frames [][]byte
}

func (w *rawRecordingWSWriter) WriteTextFrame(_ context.Context, rawJSON []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	// Store the raw slice pointer directly so tests can prove zero re-encoding / exact byte match.
	w.frames = append(w.frames, rawJSON)
	return nil
}

// TC-GAG-STREAM-002: WriteSSE headers, immediate flush, keepalive comments, ?after_seq= & Last-Event-ID
// replay, and PipeWebSocket / ServeWS byte-exact zero-copy frame forwarding with 0 re-marshaling.
func TestWriteSSEAndPipeWebSocketZeroCopy(t *testing.T) {
	broker := stream.NewBroker(stream.Config{
		SessionID:        "sess-bridge",
		RunID:            "run-bridge",
		DisableRedaction: true,
	})
	defer broker.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		_ = streamhttp.WriteSSE(r.Context(), w, r, broker, streamhttp.SSEOptions{
			KeepaliveInterval: 60 * time.Millisecond,
			WriteTimeout:      2 * time.Second,
			StopOnTerminal:    true,
		})
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		_ = streamhttp.ServeWS(w, r, broker, streamhttp.WSOptions{
			PingInterval:   500 * time.Millisecond,
			PongWait:       500 * time.Millisecond,
			WriteTimeout:   2 * time.Second,
			StopOnTerminal: true,
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// 1. Connect SSE client.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/sse", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET /sse: %v", err)
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	if xab := resp.Header.Get("X-Accel-Buffering"); xab != "no" {
		t.Fatalf("X-Accel-Buffering = %q, want no", xab)
	}

	// 2. Connect WS client.
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	wsConn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("WS Dial: %v", err)
	}
	defer wsConn.CloseNow()

	// 3. Also attach a direct PipeWebSocket writer to verify zero-copy byte slice forwarding.
	recWS := &rawRecordingWSWriter{}
	pipeDone := make(chan error, 1)
	go func() {
		pipeDone <- streamhttp.PipeWebSocket(ctx, recWS, broker, streamhttp.WSOptions{
			StopOnTerminal: true,
		})
	}()

	waitForSubscribers(t, broker, 3, time.Second)

	// Wait for at least one ": keepalive" comment on SSE while idle.
	sseBR := bufio.NewReader(resp.Body)
	_, isKeepalive, err := readSSEEvent(sseBR)
	if err != nil || !isKeepalive {
		t.Fatalf("expected idle keepalive comment, got isKeepalive=%v err=%v", isKeepalive, err)
	}

	// Publish 3 events: run.start, content.delta, run.done.
	f1, _ := broker.Publish(ctx, events.EventRunStart, events.RunStartPayload{
		SessionID:    "sess-bridge",
		Title:        "Bridge Test",
		WorkspaceDir: "/work",
		RunID:        "run-bridge",
	})
	f2, _ := broker.Publish(ctx, events.EventContentDelta, events.ContentDeltaPayload{Delta: "hello zero-copy"})
	f3, _ := broker.Publish(ctx, events.EventRunDone, events.RunDonePayload{
		RunID:      "run-bridge",
		SessionID:  "sess-bridge",
		StopReason: "end_turn",
	})
	expected := []*events.EncodedFrame{f1[0], f2[0], f3[0]}

	// Verify SSE events match frame.RawJSON byte-for-byte.
	for i, want := range expected {
		for {
			ev, ka, rerr := readSSEEvent(sseBR)
			if rerr != nil {
				t.Fatalf("SSE read %d: %v", i, rerr)
			}
			if ka {
				continue
			}
			if ev.ID != want.Seq || ev.Event != string(want.Type) || ev.Data != string(want.RawJSON) {
				t.Fatalf("SSE event %d mismatch: got (%d, %q, %q), want (%d, %q, %q)",
					i, ev.ID, ev.Event, ev.Data, want.Seq, want.Type, want.RawJSON)
			}
			break
		}
	}

	// Verify ServeWS client received exact RawJSON bytes.
	for i, want := range expected {
		msgType, data, rerr := wsConn.Read(ctx)
		if rerr != nil {
			t.Fatalf("WS read %d: %v", i, rerr)
		}
		if msgType != websocket.MessageText {
			t.Fatalf("WS msgType = %v, want MessageText", msgType)
		}
		if !bytes.Equal(data, want.RawJSON) {
			t.Fatalf("WS frame %d mismatch: got %q, want %q", i, data, want.RawJSON)
		}
	}

	// Verify direct PipeWebSocket writer received the EXACT RawJSON backing byte slices (zero copy).
	if perr := <-pipeDone; perr != nil {
		t.Fatalf("PipeWebSocket: %v", perr)
	}
	recWS.mu.Lock()
	if len(recWS.frames) != len(expected) {
		t.Fatalf("PipeWebSocket frames = %d, want %d", len(recWS.frames), len(expected))
	}
	for i, want := range expected {
		if !bytes.Equal(recWS.frames[i], want.RawJSON) || &recWS.frames[i][0] != &want.RawJSON[0] {
			t.Fatalf("PipeWebSocket frame %d was copied or modified", i)
		}
	}
	recWS.mu.Unlock()

	// Verify ?after_seq=1 and Last-Event-ID: 1 replay frames 2 and 3.
	for _, tc := range []struct {
		name   string
		url    string
		header string
	}{
		{name: "query_after_seq", url: srv.URL + "/sse?after_seq=1"},
		{name: "last_event_id_header", url: srv.URL + "/sse", header: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, tc.url, nil)
			if tc.header != "" {
				rReq.Header.Set("Last-Event-ID", tc.header)
			}
			rResp, rerr := srv.Client().Do(rReq)
			if rerr != nil {
				t.Fatalf("replay request: %v", rerr)
			}
			defer rResp.Body.Close()
			br := bufio.NewReader(rResp.Body)
			for _, want := range expected[1:] {
				ev, _, eerr := readSSEEvent(br)
				if eerr != nil {
					t.Fatalf("replay read: %v", eerr)
				}
				if ev.ID != want.Seq || ev.Data != string(want.RawJSON) {
					t.Fatalf("replay mismatch: got (%d, %q), want (%d, %q)", ev.ID, ev.Data, want.Seq, want.RawJSON)
				}
			}
		})
	}
}

// TC-GAG-STREAM-006: Abrupt TCP disconnect & ctx cancellation during SSE & WS streaming
// cleans up subscriber in < 100ms with zero panic, zero goroutine leak, and zero impact on sibling subscribers.
func TestAbruptClientDisconnectCleanup(t *testing.T) {
	broker := stream.NewBroker(stream.Config{
		SessionID:        "sess-disconnect",
		RunID:            "run-disconnect",
		DisableRedaction: true,
	})
	defer broker.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		_ = streamhttp.WriteSSE(r.Context(), w, r, broker, streamhttp.SSEOptions{
			KeepaliveInterval: 40 * time.Millisecond,
			WriteTimeout:      500 * time.Millisecond,
		})
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		_ = streamhttp.ServeWS(w, r, broker, streamhttp.WSOptions{
			PingInterval: 100 * time.Millisecond,
			PongWait:     100 * time.Millisecond,
			WriteTimeout: 500 * time.Millisecond,
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Healthy sibling subscriber that must stay unaffected.
	healthySub, err := broker.SubscribeWithSnapshot(0)
	if err != nil {
		t.Fatalf("healthy sub: %v", err)
	}
	defer healthySub.Cancel()

	baseGoroutines := runtime.NumGoroutine()

	// 1. SSE abrupt TCP close mid-stream.
	sseCtx, sseCancel := context.WithCancel(context.Background())
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, srv.URL+"/sse", nil)
	sseResp, err := srv.Client().Do(sseReq)
	if err != nil {
		t.Fatalf("SSE connect: %v", err)
	}
	waitForSubscribers(t, broker, 2, time.Second)
	_, _ = broker.Publish(context.Background(), events.EventContentDelta, events.ContentDeltaPayload{Delta: "before-drop"})
	<-healthySub.LiveChan

	startDrop := time.Now()
	sseCancel()
	_ = sseResp.Body.Close()
	waitForSubscribers(t, broker, 1, 100*time.Millisecond)
	if elapsed := time.Since(startDrop); elapsed > 100*time.Millisecond {
		t.Fatalf("SSE disconnect cleanup took %v > 100ms", elapsed)
	}

	// 2. WS abrupt TCP close mid-stream.
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	wsConn, _, err := websocket.Dial(context.Background(), wsURL, nil)
	if err != nil {
		t.Fatalf("WS dial: %v", err)
	}
	waitForSubscribers(t, broker, 2, time.Second)
	_, _ = broker.Publish(context.Background(), events.EventContentDelta, events.ContentDeltaPayload{Delta: "ws-before-drop"})
	<-healthySub.LiveChan

	startWSDrop := time.Now()
	_ = wsConn.CloseNow()
	waitForSubscribers(t, broker, 1, 100*time.Millisecond)
	if elapsed := time.Since(startWSDrop); elapsed > 100*time.Millisecond {
		t.Fatalf("WS disconnect cleanup took %v > 100ms", elapsed)
	}

	// Verify sibling subscriber still receives subsequent frames cleanly.
	_, _ = broker.Publish(context.Background(), events.EventNotice, events.NoticePayload{Level: "info", Message: "still-alive"})
	select {
	case f := <-healthySub.LiveChan:
		if f.Type != events.EventNotice {
			t.Fatalf("expected EventNotice on sibling, got %s", f.Type)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("sibling subscriber stopped receiving events")
	}

	healthySub.Cancel()
	waitForSubscribers(t, broker, 0, 100*time.Millisecond)
	// Give net/http server handler goroutines a brief moment to return.
	time.Sleep(30 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > baseGoroutines+12 {
		t.Fatalf("potential goroutine leak: before=%d after=%d", baseGoroutines, after)
	}
}

// TC-GAG-STREAM-007: 8 concurrent sessions x 8 mixed SSE/WS subscribers (64 streams)
// with mid-stream disconnect/reconnect, -race clean, ordered sequences, 100% run.done delivery,
// and all subscriber slots returning to 0.
func TestMultiSessionMixedSSEWSConcurrencyRegression(t *testing.T) {
	const (
		numSessions      = 8
		subsPerSession   = 8 // 4 SSE + 4 WS
		eventsPerSession = 30
	)

	reg := telemetry.NewRegistry()
	metrics, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatalf("NewStandardMetrics: %v", err)
	}

	brokers := make([]*stream.Broker, numSessions)
	mux := http.NewServeMux()
	for s := 0; s < numSessions; s++ {
		idx := s
		b := stream.NewBroker(stream.Config{
			SessionID:         fmt.Sprintf("sess-%d", idx),
			RunID:             fmt.Sprintf("run-%d", idx),
			SubscriberBufSize: 128,
			DisableRedaction:  true,
			Metrics:           metrics,
		})
		brokers[idx] = b
		defer b.Close()

		mux.HandleFunc(fmt.Sprintf("/s/%d/sse", idx), func(w http.ResponseWriter, r *http.Request) {
			_ = streamhttp.WriteSSE(r.Context(), w, r, b, streamhttp.SSEOptions{
				KeepaliveInterval: 500 * time.Millisecond,
				WriteTimeout:      2 * time.Second,
				StopOnTerminal:    true,
			})
		})
		mux.HandleFunc(fmt.Sprintf("/s/%d/ws", idx), func(w http.ResponseWriter, r *http.Request) {
			_ = streamhttp.ServeWS(w, r, b, streamhttp.WSOptions{
				PingInterval:   500 * time.Millisecond,
				PongWait:       500 * time.Millisecond,
				WriteTimeout:   2 * time.Second,
				StopOnTerminal: true,
			})
		})
	}

	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	errCh := make(chan error, numSessions*subsPerSession*2)
	client := &http.Client{
		Transport: &http.Transport{
			MaxIdleConns:        128,
			MaxIdleConnsPerHost: 128,
		},
	}
	defer client.CloseIdleConnections()

	// Start 8x8 mixed SSE/WS clients.
	readyWG := sync.WaitGroup{}
	for s := 0; s < numSessions; s++ {
		for c := 0; c < subsPerSession; c++ {
			readyWG.Add(1)
			wg.Add(1)
			sIdx, cIdx := s, c
			if cIdx%2 == 0 {
				// SSE client (clients with cIdx == 0 perform a mid-stream disconnect & reconnect via ?after_seq=).
				go func() {
					defer wg.Done()
					doReconnect := cIdx == 0
					var lastSeq uint64
					connected := false

					for {
						urlStr := fmt.Sprintf("%s/s/%d/sse", srv.URL, sIdx)
						if lastSeq > 0 {
							urlStr += fmt.Sprintf("?after_seq=%d", lastSeq)
						}
						req, _ := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
						resp, rerr := client.Do(req)
						if !connected {
							connected = true
							readyWG.Done()
						}
						if rerr != nil {
							errCh <- fmt.Errorf("s%d sse%d connect: %w", sIdx, cIdx, rerr)
							return
						}
						br := bufio.NewReader(resp.Body)
						reconnectedMid := false
						for {
							ev, ka, perr := readSSEEvent(br)
							if perr != nil {
								_ = resp.Body.Close()
								errCh <- fmt.Errorf("s%d sse%d read: %w", sIdx, cIdx, perr)
								return
							}
							if ka {
								continue
							}
							if ev.ID != lastSeq+1 {
								_ = resp.Body.Close()
								errCh <- fmt.Errorf("s%d sse%d seq gap/dup: got %d after %d", sIdx, cIdx, ev.ID, lastSeq)
								return
							}
							lastSeq = ev.ID
							if doReconnect && lastSeq == 10 {
								doReconnect = false
								reconnectedMid = true
								_ = resp.Body.Close()
								break
							}
							if ev.Event == string(events.EventRunDone) {
								_ = resp.Body.Close()
								if lastSeq != eventsPerSession {
									errCh <- fmt.Errorf("s%d sse%d final seq=%d want %d", sIdx, cIdx, lastSeq, eventsPerSession)
								}
								return
							}
						}
						if !reconnectedMid {
							return
						}
					}
				}()
			} else {
				// WS client.
				go func() {
					defer wg.Done()
					wsURL := fmt.Sprintf("ws%s/s/%d/ws", strings.TrimPrefix(srv.URL, "http"), sIdx)
					conn, _, derr := websocket.Dial(ctx, wsURL, nil)
					readyWG.Done()
					if derr != nil {
						errCh <- fmt.Errorf("s%d ws%d dial: %w", sIdx, cIdx, derr)
						return
					}
					defer conn.CloseNow()
					count := 0
					for {
						_, data, rerr := conn.Read(ctx)
						if rerr != nil {
							errCh <- fmt.Errorf("s%d ws%d read after %d: %w", sIdx, cIdx, count, rerr)
							return
						}
						count++
						if bytes.Contains(data, []byte(`"stop_reason":"end_turn"`)) {
							if count != eventsPerSession {
								errCh <- fmt.Errorf("s%d ws%d count=%d want %d", sIdx, cIdx, count, eventsPerSession)
							}
							_ = conn.Close(websocket.StatusNormalClosure, "ok")
							return
						}
					}
				}()
			}
		}
	}

	readyWG.Wait()
	for s := 0; s < numSessions; s++ {
		waitForSubscribers(t, brokers[s], subsPerSession, time.Second)
	}

	// Publish events concurrently across all 8 sessions.
	var pubWG sync.WaitGroup
	for s := 0; s < numSessions; s++ {
		pubWG.Add(1)
		b := brokers[s]
		sIdx := s
		go func() {
			defer pubWG.Done()
			_, _ = b.Publish(ctx, events.EventRunStart, events.RunStartPayload{
				SessionID:    fmt.Sprintf("sess-%d", sIdx),
				Title:        fmt.Sprintf("Session %d", sIdx),
				WorkspaceDir: "/work",
			})
			for i := 2; i < eventsPerSession; i++ {
				_, _ = b.Publish(ctx, events.EventContentDelta, events.ContentDeltaPayload{Delta: fmt.Sprintf("s%d-e%d", sIdx, i)})
			}
			_, _ = b.Publish(ctx, events.EventRunDone, events.RunDonePayload{
				RunID:      fmt.Sprintf("run-%d", sIdx),
				SessionID:  fmt.Sprintf("sess-%d", sIdx),
				StopReason: "end_turn",
			})
		}()
	}

	pubWG.Wait()
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	for s := 0; s < numSessions; s++ {
		waitForSubscribers(t, brokers[s], 0, 500*time.Millisecond)
	}
	if got := metrics.StreamSubscribersActive.Value(); got != 0 {
		t.Fatalf("gag_stream_subscribers_active = %v, want 0", got)
	}
}

type blackholeResponseWriter struct {
	header        http.Header
	status        int
	mu            sync.Mutex
	writeDeadline time.Time
	deadlinesSet  atomic.Int64
	blockWrites   atomic.Bool
}

func newBlackholeResponseWriter() *blackholeResponseWriter {
	return &blackholeResponseWriter{header: make(http.Header)}
}

func (w *blackholeResponseWriter) Header() http.Header         { return w.header }
func (w *blackholeResponseWriter) WriteHeader(statusCode int)  { w.status = statusCode }
func (w *blackholeResponseWriter) Flush()                      {}
func (w *blackholeResponseWriter) SetWriteDeadline(t time.Time) error {
	w.mu.Lock()
	w.writeDeadline = t
	w.mu.Unlock()
	w.deadlinesSet.Add(1)
	return nil
}

func (w *blackholeResponseWriter) Write(p []byte) (int, error) {
	if !w.blockWrites.Load() {
		return len(p), nil
	}
	w.mu.Lock()
	dl := w.writeDeadline
	w.mu.Unlock()
	if dl.IsZero() {
		return 0, errors.New("SetWriteDeadline was not called before blackhole write")
	}
	if wait := time.Until(dl); wait > 0 {
		time.Sleep(wait)
	}
	return 0, os.ErrDeadlineExceeded
}

// TC-GAG-STREAM-008: 3-chunk split secret redaction before EncodedFrame, half-open SSE
// SetWriteDeadline cleanup, non-ponging WS PongWait cleanup, CSWSH 403 Origin check,
// >64 KiB inbound WS close status 1009, valid trace_id, and exact match of Broker.Stats()
// with all 7 Prometheus gag_stream_* metrics.
func TestStreamCrossChunkRedactionHalfOpenCleanupCSWSHAndStats(t *testing.T) {
	reg := telemetry.NewRegistry()
	metrics, err := telemetry.NewStandardMetrics(reg)
	if err != nil {
		t.Fatalf("NewStandardMetrics: %v", err)
	}

	r := redactor.New()
	broker := stream.NewBroker(stream.Config{
		SessionID:      "sess-sec",
		RunID:          "run-sec",
		Redactor:       r,
		RedactorWindow: 128,
		Metrics:        metrics,
	})
	defer broker.Close()

	wsOpts := streamhttp.WSOptions{
		AllowedOrigins:       []string{"https://app.example.com"},
		PingInterval:         30 * time.Millisecond,
		PongWait:             60 * time.Millisecond,
		WriteTimeout:         500 * time.Millisecond,
		MaxInboundFrameBytes: 64 * 1024,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/sse", func(w http.ResponseWriter, req *http.Request) {
		_ = streamhttp.WriteSSE(req.Context(), w, req, broker, streamhttp.SSEOptions{
			KeepaliveInterval: 40 * time.Millisecond,
			WriteTimeout:      60 * time.Millisecond,
			StopOnTerminal:    true,
		})
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, req *http.Request) {
		_ = streamhttp.ServeWS(w, req, broker, wsOpts)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// 1. CSWSH Origin protection: disallowed Origin returns HTTP 403 Forbidden.
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws"
	_, badResp, dialErr := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": []string{"https://evil.example.net"}},
	})
	if dialErr == nil || badResp == nil || badResp.StatusCode != http.StatusForbidden {
		status := 0
		if badResp != nil {
			status = badResp.StatusCode
		}
		t.Fatalf("expected HTTP 403 CSWSH rejection, got status=%d err=%v", status, dialErr)
	}

	// 2. >64 KiB inbound WS control frame must close connection with WebSocket status 1009 (Message Too Big).
	goodConn, _, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": []string{"https://app.example.com"}},
	})
	if err != nil {
		t.Fatalf("valid Origin WS dial failed: %v", err)
	}
	oversizedMsg := bytes.Repeat([]byte("A"), 64*1024+128)
	_ = goodConn.Write(context.Background(), websocket.MessageText, oversizedMsg)
	readCtx, readCancel := context.WithTimeout(context.Background(), time.Second)
	_, _, closeErr := goodConn.Read(readCtx)
	readCancel()
	if status := websocket.CloseStatus(closeErr); status != websocket.StatusMessageTooBig {
		t.Fatalf("oversized inbound WS frame close status = %v (err=%v), want 1009 (StatusMessageTooBig)", status, closeErr)
	}
	_ = goodConn.CloseNow()
	waitForSubscribers(t, broker, 0, 500*time.Millisecond)

	// 3. Half-open blackhole SSE client cleaned up via http.NewResponseController.SetWriteDeadline.
	bh := newBlackholeResponseWriter()
	bh.blockWrites.Store(true)
	bhReq := httptest.NewRequest(http.MethodGet, "/sse", nil)
	bhErrCh := make(chan error, 1)
	go func() {
		bhErrCh <- streamhttp.WriteSSE(context.Background(), bh, bhReq, broker, streamhttp.SSEOptions{
			KeepaliveInterval: 20 * time.Millisecond,
			WriteTimeout:      50 * time.Millisecond,
		})
	}()
	select {
	case berr := <-bhErrCh:
		if !errors.Is(berr, os.ErrDeadlineExceeded) {
			t.Fatalf("half-open SSE returned %v, want os.ErrDeadlineExceeded", berr)
		}
	case <-time.After(time.Second):
		t.Fatalf("half-open SSE did not time out via SetWriteDeadline")
	}
	if bh.deadlinesSet.Load() == 0 {
		t.Fatalf("SetWriteDeadline was never called")
	}
	waitForSubscribers(t, broker, 0, 200*time.Millisecond)

	// 4. Non-ponging raw TCP WebSocket client cleaned up via PongWait timeout.
	rawConn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("raw TCP dial: %v", err)
	}
	defer rawConn.Close()
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	wsKey := base64.StdEncoding.EncodeToString(nonce[:])
	upgradeReq := fmt.Sprintf(
		"GET /ws HTTP/1.1\r\nHost: %s\r\nOrigin: https://app.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		srv.Listener.Addr().String(), wsKey,
	)
	if _, err := rawConn.Write([]byte(upgradeReq)); err != nil {
		t.Fatalf("write upgrade req: %v", err)
	}
	rawBR := bufio.NewReader(rawConn)
	statusLine, err := rawBR.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 Switching Protocols, got %q err=%v", statusLine, err)
	}
	for {
		line, rerr := rawBR.ReadString('\n')
		if rerr != nil || line == "\r\n" {
			break
		}
	}
	waitForSubscribers(t, broker, 1, 500*time.Millisecond)
	// Refuse to send Pong; PingInterval (30ms) + PongWait (60ms) must disconnect and unsubscribe cleanly.
	waitForSubscribers(t, broker, 0, 600*time.Millisecond)

	// 5. 3-chunk split secrets across tool.output.delta & content.delta over real SSE + WS streams.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	sseReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/sse", nil)
	sseResp, err := srv.Client().Do(sseReq)
	if err != nil {
		t.Fatalf("SSE dial: %v", err)
	}
	defer sseResp.Body.Close()

	wsStreamConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": []string{"https://app.example.com"}},
	})
	if err != nil {
		t.Fatalf("WS dial: %v", err)
	}
	defer wsStreamConn.CloseNow()

	waitForSubscribers(t, broker, 2, 500*time.Millisecond)

	openAI := synthOpenAIKey()
	gh := synthGitHubToken()
	_, _ = broker.Publish(ctx, events.EventToolOutputDelta, events.ToolOutputDeltaPayload{ToolCallID: "tc-sec", Stream: "stdout", Chunk: "k=" + openAI[:10]})
	_, _ = broker.Publish(ctx, events.EventToolOutputDelta, events.ToolOutputDeltaPayload{ToolCallID: "tc-sec", Stream: "stdout", Chunk: openAI[10:22]})
	_, _ = broker.Publish(ctx, events.EventToolOutputDelta, events.ToolOutputDeltaPayload{ToolCallID: "tc-sec", Stream: "stdout", Chunk: openAI[22:] + "\n", EOF: true})

	_, _ = broker.Publish(ctx, events.EventContentDelta, events.ContentDeltaPayload{Delta: "tok=" + gh[:9]})
	_, _ = broker.Publish(ctx, events.EventContentDelta, events.ContentDeltaPayload{Delta: gh[9:19]})
	_, _ = broker.Publish(ctx, events.EventContentDelta, events.ContentDeltaPayload{Delta: gh[19:] + " end"})

	doneFrames, err := broker.Publish(ctx, events.EventRunDone, events.RunDonePayload{
		RunID:      "run-sec",
		SessionID:  "sess-sec",
		StopReason: "end_turn",
	})
	if err != nil {
		t.Fatalf("run.done: %v", err)
	}
	for _, f := range doneFrames {
		if len(f.TraceID) != 32 {
			t.Fatalf("invalid trace_id on frame: %q", f.TraceID)
		}
	}

	sseBody, err := io.ReadAll(sseResp.Body)
	if err != nil {
		t.Fatalf("read SSE body: %v", err)
	}
	if strings.Contains(string(sseBody), openAI) || strings.Contains(string(sseBody), gh) {
		t.Fatalf("SSE wire output leaked plaintext secret: %s", sseBody)
	}
	if strings.Count(string(sseBody), "[REDACTED:") < 2 {
		t.Fatalf("SSE wire output missing redaction markers: %s", sseBody)
	}

	var wsWire strings.Builder
	for {
		_, data, rerr := wsStreamConn.Read(ctx)
		if rerr != nil {
			break
		}
		wsWire.Write(data)
		wsWire.WriteByte('\n')
		if bytes.Contains(data, []byte(`"stop_reason":"end_turn"`)) {
			break
		}
	}
	if strings.Contains(wsWire.String(), openAI) || strings.Contains(wsWire.String(), gh) {
		t.Fatalf("WS wire output leaked plaintext secret: %s", wsWire.String())
	}
	if strings.Count(wsWire.String(), "[REDACTED:") < 2 {
		t.Fatalf("WS wire output missing redaction markers: %s", wsWire.String())
	}
	_ = wsStreamConn.Close(websocket.StatusNormalClosure, "done")
	waitForSubscribers(t, broker, 0, 500*time.Millisecond)

	// 6. Verify Broker.Stats() matches ALL 7 canonical Prometheus gag_stream_* metrics.
	stats := broker.Stats()
	if stats.FramesPublishedTotal == 0 || stats.RingBytes <= 0 {
		t.Fatalf("unexpected broker stats: %+v", stats)
	}
	if int64(metrics.StreamSubscribersActive.Value()) != stats.SubscribersActive {
		t.Fatalf("subscribers_active mismatch")
	}
	if uint64(metrics.StreamFramesPublishedTotal.Value()) != stats.FramesPublishedTotal {
		t.Fatalf("frames_published_total mismatch")
	}
	if uint64(metrics.StreamFramesCoalescedTotal.Value()) != stats.FramesCoalescedTotal {
		t.Fatalf("frames_coalesced_total mismatch")
	}
	if uint64(metrics.StreamFramesDroppedTotal.Value()) != stats.FramesDroppedTotal {
		t.Fatalf("frames_dropped_total mismatch")
	}
	if uint64(metrics.StreamSubscribersLagged.Value()) != stats.SubscribersLagged {
		t.Fatalf("subscribers_lagged_total mismatch")
	}
	if int64(metrics.StreamRingBytes.Value()) != stats.RingBytes {
		t.Fatalf("ring_bytes mismatch")
	}
	if uint64(metrics.StreamRingOverflowsTotal.Value()) != stats.RingOverflowsTotal {
		t.Fatalf("ring_overflows_total mismatch")
	}

	promText := reg.GatherText()
	for _, metricName := range []string{
		"gag_stream_subscribers_active",
		"gag_stream_frames_published_total",
		"gag_stream_frames_coalesced_total",
		"gag_stream_frames_dropped_total",
		"gag_stream_subscribers_lagged_total",
		"gag_stream_ring_bytes",
		"gag_stream_ring_overflows_total",
	} {
		if !strings.Contains(promText, metricName) {
			t.Fatalf("Prometheus exposition missing %q", metricName)
		}
	}
}

func TestStreamHTTPEdgeCasesOriginsCursorsAndOverflow(t *testing.T) {
	// 1. ParseAfterSeq matrix.
	reqQ := httptest.NewRequest(http.MethodGet, "/sse?after_seq=42", nil)
	reqQ.Header.Set("Last-Event-ID", "10")
	if v, err := streamhttp.ParseAfterSeq(reqQ, 99); err != nil || v != 99 {
		t.Fatalf("explicit cursor: got (%d, %v), want (99, nil)", v, err)
	}
	if v, err := streamhttp.ParseAfterSeq(reqQ, 0); err != nil || v != 42 {
		t.Fatalf("query cursor: got (%d, %v), want (42, nil)", v, err)
	}
	reqH := httptest.NewRequest(http.MethodGet, "/sse", nil)
	reqH.Header.Set("Last-Event-ID", "77")
	if v, err := streamhttp.ParseAfterSeq(reqH, 0); err != nil || v != 77 {
		t.Fatalf("header cursor: got (%d, %v), want (77, nil)", v, err)
	}
	reqBadQ := httptest.NewRequest(http.MethodGet, "/sse?after_seq=abc", nil)
	if _, err := streamhttp.ParseAfterSeq(reqBadQ, 0); !errors.Is(err, streamhttp.ErrInvalidCursor) {
		t.Fatalf("bad query cursor err=%v, want ErrInvalidCursor", err)
	}
	reqBadH := httptest.NewRequest(http.MethodGet, "/sse", nil)
	reqBadH.Header.Set("Last-Event-ID", "-5")
	if _, err := streamhttp.ParseAfterSeq(reqBadH, 0); !errors.Is(err, streamhttp.ErrInvalidCursor) {
		t.Fatalf("bad header cursor err=%v, want ErrInvalidCursor", err)
	}
	if v, err := streamhttp.ParseAfterSeq(nil, 0); err != nil || v != 0 {
		t.Fatalf("nil req cursor: got (%d, %v)", v, err)
	}

	// 2. ValidateOrigin matrix.
	mkOriginReq := func(host, origin string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://"+host+"/ws", nil)
		r.Host = host
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		return r
	}
	if err := streamhttp.ValidateOrigin(nil, nil, false); !errors.Is(err, streamhttp.ErrOriginForbidden) {
		t.Fatalf("nil req should fail origin check")
	}
	if err := streamhttp.ValidateOrigin(mkOriginReq("app.example.com", ""), nil, false); err != nil {
		t.Fatalf("missing origin allowed when requireOrigin=false: %v", err)
	}
	if err := streamhttp.ValidateOrigin(mkOriginReq("app.example.com", ""), nil, true); !errors.Is(err, streamhttp.ErrOriginForbidden) {
		t.Fatalf("missing origin must fail when requireOrigin=true")
	}
	if err := streamhttp.ValidateOrigin(mkOriginReq("app.example.com", "null"), []string{"https://app.example.com"}, false); !errors.Is(err, streamhttp.ErrOriginForbidden) {
		t.Fatalf("null origin must be rejected")
	}
	if err := streamhttp.ValidateOrigin(mkOriginReq("app.example.com", "ftp://app.example.com"), []string{"app.example.com"}, false); !errors.Is(err, streamhttp.ErrOriginForbidden) {
		t.Fatalf("ftp origin must be rejected")
	}
	if err := streamhttp.ValidateOrigin(mkOriginReq("app.example.com", "https://app.example.com"), nil, false); err != nil {
		t.Fatalf("same-host origin should pass when allowlist empty: %v", err)
	}
	if err := streamhttp.ValidateOrigin(mkOriginReq("app.example.com", "https://other.example.com"), nil, false); !errors.Is(err, streamhttp.ErrOriginForbidden) {
		t.Fatalf("cross-host origin must fail when allowlist empty")
	}
	if err := streamhttp.ValidateOrigin(mkOriginReq("api.example.com", "https://ui.sub.example.com"), []string{"https://*.sub.example.com"}, false); err != nil {
		t.Fatalf("wildcard scheme+host pattern should match: %v", err)
	}
	if err := streamhttp.ValidateOrigin(mkOriginReq("api.example.com", "http://ui.sub.example.com"), []string{"https://*.sub.example.com"}, false); !errors.Is(err, streamhttp.ErrOriginForbidden) {
		t.Fatalf("scheme mismatch must be rejected")
	}
	if err := streamhttp.ValidateOrigin(mkOriginReq("api.example.com", "https://ui.example.com"), []string{"ui.example.com"}, false); err != nil {
		t.Fatalf("host-only allowlist entry should match: %v", err)
	}

	// 3. SSE & WS nil guards, bad cursor 400, ring_overflow 410 & snapshot delivery, SendInitialSnapshot, OnClientMessage.
	if err := streamhttp.WriteSSE(context.Background(), nil, nil, nil, streamhttp.SSEOptions{}); !errors.Is(err, streamhttp.ErrNilBroker) {
		t.Fatalf("WriteSSE nil broker = %v", err)
	}
	b := stream.NewBroker(stream.Config{RingMaxFrames: 3, DisableRedaction: true, OverflowPolicy: stream.OverflowPolicyError})
	defer b.Close()
	if err := streamhttp.WriteSSE(context.Background(), nil, nil, b, streamhttp.SSEOptions{}); !errors.Is(err, streamhttp.ErrNilWriter) {
		t.Fatalf("WriteSSE nil writer = %v", err)
	}
	if err := streamhttp.PipeWebSocket(context.Background(), nil, nil, streamhttp.WSOptions{}); !errors.Is(err, streamhttp.ErrNilBroker) {
		t.Fatalf("PipeWebSocket nil broker = %v", err)
	}
	if err := streamhttp.PipeWebSocket(context.Background(), nil, b, streamhttp.WSOptions{}); !errors.Is(err, streamhttp.ErrNilWriter) {
		t.Fatalf("PipeWebSocket nil writer = %v", err)
	}
	if err := streamhttp.ServeWS(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/ws", nil), nil, streamhttp.WSOptions{}); !errors.Is(err, streamhttp.ErrNilBroker) {
		t.Fatalf("ServeWS nil broker = %v", err)
	}

	// Trigger HTTP 400 on bad cursor & HTTP 410 Gone on OverflowPolicyError.
	for i := 0; i < 6; i++ {
		_, _ = b.Publish(context.Background(), events.EventNotice, events.NoticePayload{Level: "info", Message: "m"})
	}
	rec400 := httptest.NewRecorder()
	if err := streamhttp.WriteSSE(context.Background(), rec400, httptest.NewRequest(http.MethodGet, "/sse?after_seq=bad", nil), b, streamhttp.SSEOptions{}); !errors.Is(err, streamhttp.ErrInvalidCursor) || rec400.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 ErrInvalidCursor, got code=%d err=%v", rec400.Code, err)
	}
	rec410 := httptest.NewRecorder()
	if err := streamhttp.WriteSSE(context.Background(), rec410, httptest.NewRequest(http.MethodGet, "/sse?after_seq=1", nil), b, streamhttp.SSEOptions{}); !errors.Is(err, stream.ErrRingOverflow) || rec410.Code != http.StatusGone {
		t.Fatalf("expected 410 ErrRingOverflow, got code=%d err=%v", rec410.Code, err)
	}

	// Snapshot overflow delivery & SendInitialSnapshot on SSE + WS.
	snapBroker := stream.NewBroker(stream.Config{RingMaxFrames: 3, DisableRedaction: true, OverflowPolicy: stream.OverflowPolicySnapshot})
	for i := 0; i < 6; i++ {
		_, _ = snapBroker.Publish(context.Background(), events.EventNotice, events.NoticePayload{Level: "info", Message: fmt.Sprintf("n-%d", i)})
	}

	// SendInitialSnapshot on SSE (cancel shortly after initial snapshot).
	recInit := httptest.NewRecorder()
	ctxInit, cancelInit := context.WithCancel(context.Background())
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancelInit()
	}()
	_ = streamhttp.WriteSSE(ctxInit, recInit, httptest.NewRequest(http.MethodGet, "/sse", nil), snapBroker, streamhttp.SSEOptions{
		SendInitialSnapshot: true,
		KeepaliveInterval:   -1,
	})
	if !strings.Contains(recInit.Body.String(), "event: snapshot") || !strings.Contains(recInit.Body.String(), `"reason":"initial"`) {
		t.Fatalf("expected initial snapshot SSE frame, got: %s", recInit.Body.String())
	}

	// Ring overflow snapshot frame on SSE.
	recOv := httptest.NewRecorder()
	ctxOv, cancelOv := context.WithCancel(context.Background())
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancelOv()
	}()
	_ = streamhttp.WriteSSE(ctxOv, recOv, httptest.NewRequest(http.MethodGet, "/sse?after_seq=1", nil), snapBroker, streamhttp.SSEOptions{
		KeepaliveInterval: -1,
	})
	if !strings.Contains(recOv.Body.String(), `"reason":"ring_overflow"`) {
		t.Fatalf("expected ring_overflow snapshot SSE frame, got: %s", recOv.Body.String())
	}

	// WS OnClientMessage callback + ring_overflow snapshot delivery.
	var receivedClientMsg atomic.Value
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = streamhttp.ServeWS(w, r, snapBroker, streamhttp.WSOptions{
			PingInterval: -1,
			OnClientMessage: func(_ context.Context, _ websocket.MessageType, payload []byte) error {
				receivedClientMsg.Store(string(payload))
				return nil
			},
		})
	}))
	defer wsSrv.Close()

	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http") + "?after_seq=1"
	c, _, err := websocket.Dial(context.Background(), wsURL, nil)
	if err != nil {
		t.Fatalf("WS overflow dial: %v", err)
	}
	_, snapBytes, err := c.Read(context.Background())
	if err != nil {
		t.Fatalf("WS read overflow snapshot: %v", err)
	}
	if !strings.Contains(string(snapBytes), `"reason":"ring_overflow"`) {
		t.Fatalf("expected WS ring_overflow snapshot, got %s", snapBytes)
	}
	if err := c.Write(context.Background(), websocket.MessageText, []byte(`{"cmd":"steer"}`)); err != nil {
		t.Fatalf("WS client write: %v", err)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if v, ok := receivedClientMsg.Load().(string); ok && v == `{"cmd":"steer"}` {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if v, _ := receivedClientMsg.Load().(string); v != `{"cmd":"steer"}` {
		t.Fatalf("OnClientMessage did not receive client frame, got %q", v)
	}
	_ = c.Close(websocket.StatusNormalClosure, "bye")
	_ = snapBroker.Close()

	// Exercise SSEFrameBatch and FrameSSEWriter directly (including nil/empty guards and >16 batch).
	var buf bytes.Buffer
	if n, err := (streamhttp.FrameSSEWriter{}).WriteTo(&buf); err != nil || n != 0 {
		t.Fatalf("nil FrameSSEWriter: n=%d err=%v", n, err)
	}
	if n, err := streamhttp.SSEFrameBatch(nil).WriteTo(&buf); err != nil || n != 0 {
		t.Fatalf("empty SSEFrameBatch: n=%d err=%v", n, err)
	}
	bigBatch := make(streamhttp.SSEFrameBatch, 20)
	f, _ := events.EncodeFrame(1, events.EventNotice, "r", "0123456789abcdef0123456789abcdef", events.NoticePayload{Level: "info", Message: "hi"})
	for i := range bigBatch {
		bigBatch[i] = f
	}
	if n, err := bigBatch.WriteTo(&buf); err != nil || n != int64(20*len(f.RawSSE)) {
		t.Fatalf("big SSEFrameBatch: n=%d err=%v", n, err)
	}
}

type failingSSEWriter struct {
	header      http.Header
	deadlineErr error
	writeErr    error
	flushCalls  int
	failAfter   int
	writes      int
}

func (f *failingSSEWriter) Header() http.Header         { return f.header }
func (f *failingSSEWriter) WriteHeader(int)             {}
func (f *failingSSEWriter) Flush()                      { f.flushCalls++ }
func (f *failingSSEWriter) SetWriteDeadline(time.Time) error { return f.deadlineErr }
func (f *failingSSEWriter) Write(p []byte) (int, error) {
	f.writes++
	if f.writeErr != nil && f.writes > f.failAfter {
		return 0, f.writeErr
	}
	return len(p), nil
}

type minimalUnsupportedWriter struct {
	header http.Header
	buf    bytes.Buffer
}

func (m *minimalUnsupportedWriter) Header() http.Header        { return m.header }
func (m *minimalUnsupportedWriter) WriteHeader(int)            {}
func (m *minimalUnsupportedWriter) Write(p []byte) (int, error) { return m.buf.Write(p) }

type mockFullWSConn struct {
	mu           sync.Mutex
	writes       [][]byte
	writeErr     error
	pingErr      error
	readCh       chan []byte
	readErr      error
	closedCode   websocket.StatusCode
	closedNow    atomic.Bool
}

func (m *mockFullWSConn) WriteTextFrame(_ context.Context, rawJSON []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.writeErr != nil {
		return m.writeErr
	}
	m.writes = append(m.writes, append([]byte(nil), rawJSON...))
	return nil
}

func (m *mockFullWSConn) Ping(_ context.Context) error {
	return m.pingErr
}

func (m *mockFullWSConn) ReadMessage(ctx context.Context) (websocket.MessageType, []byte, error) {
	select {
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	case msg, ok := <-m.readCh:
		if !ok {
			if m.readErr != nil {
				return 0, nil, m.readErr
			}
			return 0, nil, websocket.CloseError{Code: websocket.StatusNormalClosure, Reason: "eof"}
		}
		return websocket.MessageText, msg, nil
	}
}

func (m *mockFullWSConn) Close(code websocket.StatusCode, _ string) error {
	m.mu.Lock()
	m.closedCode = code
	m.mu.Unlock()
	return nil
}

func (m *mockFullWSConn) CloseNow() error {
	m.closedNow.Store(true)
	return nil
}

func TestStreamHTTPDeepCoverageBranches(t *testing.T) {
	// 1. ValidateOrigin malformed URL & empty/invalid allowlist entries.
	badOriginReq := httptest.NewRequest(http.MethodGet, "http://app.example.com/ws", nil)
	badOriginReq.Header.Set("Origin", "://bad-url")
	if err := streamhttp.ValidateOrigin(badOriginReq, []string{"", "://invalid-pat", "https://app.example.com"}, false); !errors.Is(err, streamhttp.ErrOriginForbidden) {
		t.Fatalf("malformed origin should be forbidden, got %v", err)
	}
	okOriginReq := httptest.NewRequest(http.MethodGet, "http://app.example.com/ws", nil)
	okOriginReq.Header.Set("Origin", "https://app.example.com")
	if err := streamhttp.ValidateOrigin(okOriginReq, []string{"", "://invalid-pat", "other.example.com", "https://app.example.com"}, false); err != nil {
		t.Fatalf("expected valid allowlist entry to match: %v", err)
	}

	// 2. WriteSSE: closed broker (503), SetWriteDeadline error, write error on frame/batch/keepalive,
	// minimal writer without Flusher/SetWriteDeadline, nil ctx + nil req, separate ctx/req cancel,
	// StopOnTerminal in MissedFrames, and ErrSubscriberLagged / broker Close during live stream.
	closedBroker := stream.NewBroker(stream.Config{DisableRedaction: true})
	_ = closedBroker.Close()
	rec503 := httptest.NewRecorder()
	if err := streamhttp.WriteSSE(context.Background(), rec503, httptest.NewRequest(http.MethodGet, "/sse", nil), closedBroker, streamhttp.SSEOptions{}); !errors.Is(err, stream.ErrBrokerClosed) || rec503.Code != http.StatusServiceUnavailable {
		t.Fatalf("closed broker SSE: code=%d err=%v", rec503.Code, err)
	}

	b := stream.NewBroker(stream.Config{
		SubscriberBufSize: 4,
		ControlMaxBacklog: 2,
		DisableRedaction:  true,
	})
	defer b.Close()

	// SetWriteDeadline non-ErrUnsupported error stops WriteSSE immediately.
	dlErr := errors.New("deadline failed")
	fw1 := &failingSSEWriter{header: make(http.Header), deadlineErr: dlErr}
	if err := streamhttp.WriteSSE(nil, fw1, nil, b, streamhttp.SSEOptions{WriteTimeout: time.Second}); !errors.Is(err, dlErr) {
		t.Fatalf("SetWriteDeadline error: got %v, want %v", err, dlErr)
	}

	// Write error on initial snapshot frame.
	wrErr := errors.New("write boom")
	fw2 := &failingSSEWriter{header: make(http.Header), writeErr: wrErr}
	if err := streamhttp.WriteSSE(context.Background(), fw2, nil, b, streamhttp.SSEOptions{
		SendInitialSnapshot: true,
		KeepaliveInterval:   -1,
	}); !errors.Is(err, wrErr) {
		t.Fatalf("snapshot write error: got %v, want %v", err, wrErr)
	}

	// minimalUnsupportedWriter (no Flusher, no SetWriteDeadline -> errors.ErrUnsupported ignored gracefully)
	// + broker close exits cleanly with nil + inner batch coalescing!
	bLive := stream.NewBroker(stream.Config{SubscriberBufSize: 32, DisableRedaction: true})
	minW := &minimalUnsupportedWriter{header: make(http.Header)}
	doneMin := make(chan error, 1)
	go func() {
		doneMin <- streamhttp.WriteSSE(context.Background(), minW, nil, bLive, streamhttp.SSEOptions{
			KeepaliveInterval: -1,
			MaxBatchFrames:    4,
		})
	}()
	waitForSubscribers(t, bLive, 1, time.Second)
	for i := 0; i < 6; i++ {
		_, _ = bLive.Publish(context.Background(), events.EventNotice, events.NoticePayload{Level: "info", Message: fmt.Sprintf("m-%d", i)})
	}
	_ = bLive.Close()
	if err := <-doneMin; err != nil {
		t.Fatalf("minimal writer WriteSSE after close: %v", err)
	}
	if !strings.Contains(minW.buf.String(), "event: notice") {
		t.Fatalf("minimal writer missing SSE output: %q", minW.buf.String())
	}

	// mergeRequestContext when r.Context() cancels while parent ctx is still live.
	reqCtx, reqCancel := context.WithCancel(context.Background())
	reqWithCtx := httptest.NewRequest(http.MethodGet, "/sse", nil).WithContext(reqCtx)
	doneMerge := make(chan error, 1)
	go func() {
		doneMerge <- streamhttp.WriteSSE(context.Background(), httptest.NewRecorder(), reqWithCtx, b, streamhttp.SSEOptions{
			KeepaliveInterval: -1,
		})
	}()
	waitForSubscribers(t, b, 1, time.Second)
	reqCancel()
	if err := <-doneMerge; !errors.Is(err, context.Canceled) {
		t.Fatalf("merged req cancel err=%v, want context.Canceled", err)
	}

	// WriteSSE StopOnTerminal inside MissedFrames.
	bTerm := stream.NewBroker(stream.Config{DisableRedaction: true})
	defer bTerm.Close()
	_, _ = bTerm.Publish(context.Background(), events.EventRunStart, events.RunStartPayload{Title: "t"})
	_, _ = bTerm.Publish(context.Background(), events.EventRunDone, events.RunDonePayload{StopReason: "end_turn"})
	recTerm := httptest.NewRecorder()
	if err := streamhttp.WriteSSE(context.Background(), recTerm, httptest.NewRequest(http.MethodGet, "/sse?after_seq=1", nil), bTerm, streamhttp.SSEOptions{
		StopOnTerminal:    true,
		KeepaliveInterval: -1,
	}); err != nil {
		t.Fatalf("WriteSSE MissedFrames terminal: %v", err)
	}
	if !strings.Contains(recTerm.Body.String(), "event: run.done") {
		t.Fatalf("expected run.done in missed replay, got %q", recTerm.Body.String())
	}

	// 3. ServeWS bad cursor 400 & nil request guard.
	if err := streamhttp.ServeWS(httptest.NewRecorder(), nil, b, streamhttp.WSOptions{}); !errors.Is(err, streamhttp.ErrNilWriter) {
		t.Fatalf("ServeWS nil req = %v", err)
	}
	recWS400 := httptest.NewRecorder()
	if err := streamhttp.ServeWS(recWS400, httptest.NewRequest(http.MethodGet, "/ws?after_seq=nope", nil), b, streamhttp.WSOptions{}); !errors.Is(err, streamhttp.ErrInvalidCursor) || recWS400.Code != http.StatusBadRequest {
		t.Fatalf("ServeWS bad cursor: code=%d err=%v", recWS400.Code, err)
	}

	// 4. PipeWebSocket branches with mockFullWSConn:
	// (a) OverflowPolicyError closes with StatusPolicyViolation.
	ovBroker := stream.NewBroker(stream.Config{RingMaxFrames: 2, DisableRedaction: true, OverflowPolicy: stream.OverflowPolicyError})
	defer ovBroker.Close()
	for i := 0; i < 5; i++ {
		_, _ = ovBroker.Publish(context.Background(), events.EventNotice, events.NoticePayload{Level: "info", Message: "x"})
	}
	mcOv := &mockFullWSConn{readCh: make(chan []byte)}
	if err := streamhttp.PipeWebSocket(nil, mcOv, ovBroker, streamhttp.WSOptions{AfterSeq: 1}); !errors.Is(err, stream.ErrRingOverflow) {
		t.Fatalf("PipeWebSocket overflow err=%v, want ErrRingOverflow", err)
	}
	if mcOv.closedCode != websocket.StatusPolicyViolation {
		t.Fatalf("expected StatusPolicyViolation on WS ring overflow, got %v", mcOv.closedCode)
	}

	// (b) Closed broker closes with CloseNow.
	mcClosed := &mockFullWSConn{readCh: make(chan []byte)}
	if err := streamhttp.PipeWebSocket(context.Background(), mcClosed, closedBroker, streamhttp.WSOptions{}); !errors.Is(err, stream.ErrBrokerClosed) || !mcClosed.closedNow.Load() {
		t.Fatalf("PipeWebSocket closed broker: err=%v closedNow=%v", err, mcClosed.closedNow.Load())
	}

	// (c) SendInitialSnapshot + MissedFrames terminal StopOnTerminal.
	mcTerm := &mockFullWSConn{readCh: make(chan []byte)}
	if err := streamhttp.PipeWebSocket(context.Background(), mcTerm, bTerm, streamhttp.WSOptions{
		AfterSeq:       1,
		PingInterval:   -1,
		StopOnTerminal: true,
	}); err != nil {
		t.Fatalf("PipeWebSocket missed terminal: %v", err)
	}
	if len(mcTerm.writes) != 1 || mcTerm.closedCode != websocket.StatusNormalClosure {
		t.Fatalf("expected 1 terminal missed write & normal closure, got writes=%d code=%v", len(mcTerm.writes), mcTerm.closedCode)
	}

	// (d) SendInitialSnapshot + WriteTextFrame failure.
	mcWriteFail := &mockFullWSConn{readCh: make(chan []byte), writeErr: wrErr}
	if err := streamhttp.PipeWebSocket(context.Background(), mcWriteFail, bTerm, streamhttp.WSOptions{
		SendInitialSnapshot: true,
		PingInterval:        -1,
	}); !errors.Is(err, wrErr) {
		t.Fatalf("PipeWebSocket write fail: %v", err)
	}

	// (e) OnClientMessage returning error terminates PipeWebSocket cleanly.
	clientErr := errors.New("bad client command")
	mcClientErr := &mockFullWSConn{readCh: make(chan []byte, 1)}
	mcClientErr.readCh <- []byte(`{"bad":true}`)
	if err := streamhttp.PipeWebSocket(context.Background(), mcClientErr, b, streamhttp.WSOptions{
		PingInterval: -1,
		OnClientMessage: func(_ context.Context, _ websocket.MessageType, _ []byte) error {
			return clientErr
		},
	}); !errors.Is(err, clientErr) {
		t.Fatalf("PipeWebSocket OnClientMessage error: got %v, want %v", err, clientErr)
	}

	// (f) Ping error disconnects cleanly via CloseNow.
	pingErr := errors.New("pong timeout")
	mcPingFail := &mockFullWSConn{readCh: make(chan []byte), pingErr: pingErr}
	if err := streamhttp.PipeWebSocket(context.Background(), mcPingFail, b, streamhttp.WSOptions{
		PingInterval: 10 * time.Millisecond,
		PongWait:     20 * time.Millisecond,
	}); !errors.Is(err, pingErr) || !mcPingFail.closedNow.Load() {
		t.Fatalf("PipeWebSocket ping error: err=%v closedNow=%v", err, mcPingFail.closedNow.Load())
	}

	// (g) Client normal close returns nil cleanly.
	mcNormalEOF := &mockFullWSConn{readCh: make(chan []byte)}
	close(mcNormalEOF.readCh)
	if err := streamhttp.PipeWebSocket(context.Background(), mcNormalEOF, b, streamhttp.WSOptions{
		PingInterval: -1,
	}); err != nil {
		t.Fatalf("PipeWebSocket normal client close: got %v, want nil", err)
	}

	// (h) Broker Close during live PipeWebSocket returns nil cleanly.
	bCloseWS := stream.NewBroker(stream.Config{DisableRedaction: true})
	mcCloseWS := &mockFullWSConn{readCh: make(chan []byte)}
	wsDone := make(chan error, 1)
	go func() {
		wsDone <- streamhttp.PipeWebSocket(context.Background(), mcCloseWS, bCloseWS, streamhttp.WSOptions{
			PingInterval: -1,
		})
	}()
	waitForSubscribers(t, bCloseWS, 1, time.Second)
	_ = bCloseWS.Close()
	if err := <-wsDone; err != nil {
		t.Fatalf("PipeWebSocket after broker.Close: got %v, want nil", err)
	}
}
