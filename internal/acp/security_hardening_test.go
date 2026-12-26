package acp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/coder/acp-go-sdk"
	"github.com/coder/websocket"
)

// Red-Team Regression Tests for L-6: Per-client TokenAuthenticator isolation.

func TestSecurityL6TokenAuthenticatorPerClientIsolationAndConcurrency(t *testing.T) {
	auth := NewTokenAuthenticator("shared-secret-l6")
	authMeta, _ := sdk.NewMeta(map[string]any{"token": "shared-secret-l6"})

	ctxA := WithAuthClientID(context.Background(), "client-A")
	ctxB := WithAuthClientID(context.Background(), "client-B")
	ctxC := WithAuthClientID(context.Background(), "client-C")

	// 1. Authenticating client-A MUST NOT authenticate client-B or client-C!
	if _, err := auth.Authenticate(ctxA, sdk.AuthenticateRequest{MethodId: "bearer_token", Meta: authMeta}); err != nil {
		t.Fatalf("client-A Authenticate: %v", err)
	}
	if !auth.IsAuthenticated(ctxA) {
		t.Fatalf("expected client-A authenticated")
	}
	if auth.IsAuthenticated(ctxB) || auth.IsAuthenticated(ctxC) || auth.IsAuthenticated(context.Background()) {
		t.Fatalf("L-6 VIOLATION: authenticating client-A leaked auth state to other clients")
	}

	// 2. Authenticating client-B and then logging out client-A MUST NOT log out client-B!
	if _, err := auth.Authenticate(ctxB, sdk.AuthenticateRequest{MethodId: "bearer_token", Meta: authMeta}); err != nil {
		t.Fatalf("client-B Authenticate: %v", err)
	}
	if err := auth.Logout(ctxA); err != nil {
		t.Fatalf("client-A Logout: %v", err)
	}
	if auth.IsAuthenticated(ctxA) {
		t.Fatalf("expected client-A logged out")
	}
	if !auth.IsAuthenticated(ctxB) {
		t.Fatalf("L-6 VIOLATION: client-A Logout logged out client-B!")
	}

	// 3. Concurrent multi-client authenticate/check/logout stress test under -race.
	const clients = 32
	var wg sync.WaitGroup
	errs := make(chan error, clients*4)
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cCtx := WithAuthClientID(context.Background(), fmt.Sprintf("concurrent-client-%d", idx))
			if _, err := auth.Authenticate(cCtx, sdk.AuthenticateRequest{MethodId: "bearer_token", Meta: authMeta}); err != nil {
				errs <- fmt.Errorf("client %d authenticate: %w", idx, err)
				return
			}
			if !auth.IsAuthenticated(cCtx) {
				errs <- fmt.Errorf("client %d not authenticated right after Authenticate", idx)
				return
			}
			// Half the clients log out while the other half stay authenticated.
			if idx%2 == 0 {
				if err := auth.Logout(cCtx); err != nil {
					errs <- fmt.Errorf("client %d logout: %w", idx, err)
					return
				}
				if auth.IsAuthenticated(cCtx) {
					errs <- fmt.Errorf("client %d still authenticated after Logout", idx)
				}
			} else {
				// Yield briefly so even-indexed clients finish logging out concurrently.
				time.Sleep(5 * time.Millisecond)
				if !auth.IsAuthenticated(cCtx) {
					errs <- fmt.Errorf("L-6 VIOLATION: odd client %d was logged out by another client", idx)
				}
				_ = auth.Logout(cCtx)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	// Verify client-B remained authenticated through the entire concurrent churn!
	if !auth.IsAuthenticated(ctxB) {
		t.Fatalf("L-6 VIOLATION: client-B lost auth during concurrent logout of other clients")
	}
	auth.forgetSession("")
	auth.forgetSession("client-B")
	if auth.IsAuthenticated(ctxB) {
		t.Fatalf("expected forgetSession to clear client-B")
	}
	// Nil ctx helper fallback safety.
	if cid := authClientIDFromContext(WithAuthClientID(nil, "nil-safe")); cid != "nil-safe" {
		t.Fatalf("expected nil-safe client ID, got %q", cid)
	}
}

func TestSecurityL6MultiClientWebSocketLogoutIsolation(t *testing.T) {
	backend := newMockBackend()
	auth := NewTokenAuthenticator("ws-secret-l6")
	adapter, err := NewAdapter(AdapterConfig{
		Backend:       backend,
		Authenticator: auth,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{
		Adapter:       adapter,
		Authenticator: auth,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/acp/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	dial := func() *websocket.Conn {
		t.Helper()
		c, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": []string{"Bearer ws-secret-l6"}},
		})
		if err != nil {
			t.Fatalf("ws dial: %v", err)
		}
		return c
	}

	rpcCall := func(c *websocket.Conn, id int, method string, params any) wireMessage {
		t.Helper()
		rawParams, _ := json.Marshal(params)
		idRaw := json.RawMessage(fmt.Sprintf("%d", id))
		reqBytes, _ := json.Marshal(wireMessage{
			JSONRPC: "2.0",
			ID:      &idRaw,
			Method:  method,
			Params:  rawParams,
		})
		if err := c.Write(ctx, websocket.MessageText, reqBytes); err != nil {
			t.Fatalf("ws write %s: %v", method, err)
		}
		for {
			_, data, err := c.Read(ctx)
			if err != nil {
				t.Fatalf("ws read %s: %v", method, err)
			}
			var msg wireMessage
			if err := json.Unmarshal(data, &msg); err != nil {
				t.Fatalf("unmarshal %s: %v", method, err)
			}
			if msg.ID != nil {
				return msg
			}
		}
	}

	ws1 := dial()
	defer ws1.CloseNow()
	ws2 := dial()
	defer ws2.CloseNow()

	// Client 1 logs out over WS.
	logoutResp := rpcCall(ws1, 1, sdk.AgentMethodLogout, map[string]any{})
	if logoutResp.Error != nil {
		t.Fatalf("ws1 logout failed: %v", logoutResp.Error)
	}

	// Client 1 calling session/new MUST now fail with AuthRequired (-32000)!
	new1 := rpcCall(ws1, 2, sdk.AgentMethodSessionNew, sdk.NewSessionRequest{Cwd: t.TempDir()})
	if new1.Error == nil || new1.Error.Code != CodeAuthRequired {
		t.Fatalf("ws1 expected AuthRequired after logout, got %+v", new1)
	}

	// Client 2 calling session/new MUST STILL SUCCEED!
	new2 := rpcCall(ws2, 3, sdk.AgentMethodSessionNew, sdk.NewSessionRequest{Cwd: t.TempDir()})
	if new2.Error != nil {
		t.Fatalf("L-6 VIOLATION: ws1 logout broke ws2 session/new: %+v", new2.Error)
	}
}
