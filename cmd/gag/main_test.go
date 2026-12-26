package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/peter061112/gag/internal/buildinfo"
	"github.com/peter061112/gag/internal/cli"
	"github.com/peter061112/gag/internal/uiembed"
)

func reserveFreeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitForHealthz(t *testing.T, addr string) {
	t.Helper()
	client := &http.Client{
		Timeout:   500 * time.Millisecond,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://" + addr + "/healthz")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("server at %s did not become healthy before deadline", addr)
}

func TestMainEntrypoint(t *testing.T) {
	origExit := exitFunc
	origArgs := os.Args
	origIn := defaultStdin
	origOut := defaultStdout
	origErr := defaultStderr
	t.Cleanup(func() {
		exitFunc = origExit
		os.Args = origArgs
		defaultStdin = origIn
		defaultStdout = origOut
		defaultStderr = origErr
	})

	var gotCode int
	var outBuf, errBuf bytes.Buffer
	exitFunc = func(code int) { gotCode = code }
	defaultStdin = strings.NewReader("")
	defaultStdout = &outBuf
	defaultStderr = &errBuf
	os.Args = []string{"gag", "--version"}

	main()

	if gotCode != 0 {
		t.Fatalf("main() exit code = %d, want 0 (stderr=%q)", gotCode, errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "variant="+uiembed.Variant()) {
		t.Fatalf("main() stdout = %q, missing variant=%s", outBuf.String(), uiembed.Variant())
	}
}

func TestVersionAndSleepSubcommands(t *testing.T) {
	t.Run("version json", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := run([]string{"version", "--json"}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("version --json exit = %d, stderr=%q", code, errOut.String())
		}
		var info buildinfo.Info
		if err := json.Unmarshal(out.Bytes(), &info); err != nil {
			t.Fatalf("invalid json %q: %v", out.String(), err)
		}
		if info.Variant != uiembed.Variant() {
			t.Fatalf("variant = %q, want %q", info.Variant, uiembed.Variant())
		}
		if info.GoVersion != runtime.Version() {
			t.Fatalf("go_version = %q, want %q", info.GoVersion, runtime.Version())
		}
	})

	t.Run("sleep valid and invalid", func(t *testing.T) {
		var out, errOut bytes.Buffer
		if code := runWithContext(context.Background(), []string{"sleep", "5ms"}, strings.NewReader(""), &out, &errOut); code != 0 {
			t.Fatalf("sleep 5ms exit = %d, stderr=%q", code, errOut.String())
		}
		if code := runWithContext(context.Background(), []string{"sleep", "-1s"}, strings.NewReader(""), &out, &errOut); code != 2 {
			t.Fatalf("sleep -1s exit = %d, want 2", code)
		}
	})
}

func TestRunServerWiringAndShutdown(t *testing.T) {
	t.Setenv("GAG_ENABLE_PASSWORD_TEST_LOGIN", "1")
	t.Setenv("GAG_TEST_LOGIN_ACCOUNTS", "tester:pass123,invalid-entry,admin2:secret2")

	accounts := parseTestLoginAccounts("tester:pass123,bad,:nopass,user:,admin2:secret2")
	if len(accounts) != 2 || accounts["tester"].Username != "tester" || accounts["admin2"].Username != "admin2" {
		t.Fatalf("unexpected parsed accounts: %+v", accounts)
	}
	wantScopes := []string{"session:read", "session:write", "approval:decide", "tool:mutate", "share:manage"}
	gotScopes := accounts["tester"].Principal.Scopes
	if len(gotScopes) != len(wantScopes) {
		t.Fatalf("tester scopes = %v, want %v", gotScopes, wantScopes)
	}
	for i := range wantScopes {
		if gotScopes[i] != wantScopes[i] {
			t.Fatalf("tester scope[%d] = %q, want %q", i, gotScopes[i], wantScopes[i])
		}
	}

	// Verify --enable-password-test-login CLI flag works even when env var is unset
	// and parsed singular scopes allow creating a session after login.
	t.Setenv("GAG_ENABLE_PASSWORD_TEST_LOGIN", "")
	flagAddr := reserveFreeLoopbackAddr(t)
	ctxFlag, cancelFlag := context.WithCancel(context.Background())
	var outFlag, errFlag bytes.Buffer
	doneFlag := make(chan int, 1)
	go func() {
		doneFlag <- runWithContext(ctxFlag, []string{
			"serve",
			"--listen=" + flagAddr,
			"--metrics-addr=",
			"--drain-timeout=1s",
			"--enable-password-test-login",
		}, strings.NewReader(""), &outFlag, &errFlag)
	}()
	waitForHealthz(t, flagAddr)
	loginClient := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	loginResp, err := loginClient.Post("http://"+flagAddr+"/v1/auth/login", "application/json", strings.NewReader(`{"username":"tester","password":"pass123"}`))
	if err != nil {
		cancelFlag()
		<-doneFlag
		t.Fatalf("POST /v1/auth/login failed: %v", err)
	}
	if loginResp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, loginResp.Body)
		_ = loginResp.Body.Close()
		cancelFlag()
		<-doneFlag
		t.Fatalf("POST /v1/auth/login status = %d, want 200 (stderr=%q)", loginResp.StatusCode, errFlag.String())
	}
	var loginPayload struct {
		User struct {
			Username string `json:"username"`
		} `json:"user"`
		Principal struct {
			Scopes []string `json:"scopes"`
		} `json:"principal"`
	}
	if err := json.NewDecoder(loginResp.Body).Decode(&loginPayload); err != nil {
		_, _ = io.Copy(io.Discard, loginResp.Body)
		_ = loginResp.Body.Close()
		cancelFlag()
		<-doneFlag
		t.Fatalf("decode login response: %v", err)
	}
	_, _ = io.Copy(io.Discard, loginResp.Body)
	_ = loginResp.Body.Close()
	if loginPayload.User.Username != "tester" || len(loginPayload.Principal.Scopes) != len(wantScopes) {
		cancelFlag()
		<-doneFlag
		t.Fatalf("unexpected login payload: %+v", loginPayload)
	}
	cancelFlag()
	if code := <-doneFlag; code != 0 {
		t.Fatalf("serve --enable-password-test-login exit = %d, stderr=%q", code, errFlag.String())
	}

	srvAddr := reserveFreeLoopbackAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	var out, errOut bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- runWithContext(ctx, []string{
			"server",
			"--listen=" + srvAddr,
			"--metrics-addr=127.0.0.1:0",
			"--drain-timeout=1s",
			"--insecure-no-auth",
		}, strings.NewReader(""), &out, &errOut)
	}()

	waitForHealthz(t, srvAddr)
	cancel()

	if code := <-done; code != 0 {
		t.Fatalf("server exit code = %d, want 0 (stderr=%q)", code, errOut.String())
	}

	// Test direct runServer with static token and invalid listen addr error path.
	var sErr bytes.Buffer
	err = runServer(context.Background(), cli.ServeOptions{
		Listen:       "127.0.0.1:-1",
		MetricsAddr:  "",
		DrainTimeout: time.Second,
		AuthToken:    "tok-test-token",
	}, &sErr)
	if err == nil {
		t.Fatal("expected error for invalid listen address")
	}
}
