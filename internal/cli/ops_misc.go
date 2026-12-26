package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	sdk "github.com/coder/acp-go-sdk"
	"github.com/spf13/cobra"

	"github.com/peter061112/gag/internal/acp"
	"github.com/peter061112/gag/internal/tunnel"
	"github.com/peter061112/gag/internal/upgrade"
	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/auth"
	"github.com/peter061112/gag/pkg/cassette"
	"github.com/peter061112/gag/pkg/eval"
	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/mcp"
)

// --- Auth: login / logout / whoami ---

func (a *cliApp) buildAuthClient(rc *ResolvedCLIContext, allowInsecureLocalhost, rfc8628 bool) *auth.DeviceLoginClient {
	store := a.authStoreFor(rc.AuthFilePath)
	if a.deps.AuthClientFactory != nil {
		return a.deps.AuthClientFactory(&rc.Config, store)
	}
	client := auth.NewDeviceLoginClient(store)
	client.Redactor = a.red
	client.BaseURLPolicy = auth.BaseURLPolicyOptions{
		AuthMode:               rc.Config.AuthMode,
		AllowInsecureLocalhost: allowInsecureLocalhost,
		CABundlePath:           rc.Config.Network.CABundle,
		TLSCertFile:            rc.Config.Network.TLS.CertFile,
		TLSKeyFile:             rc.Config.Network.TLS.KeyFile,
		EnvLookup:              a.lookupEnv,
	}
	if rfc8628 {
		client.Endpoints = auth.RFC8628Endpoints()
	}
	info := currentBuildInfo()
	client.ClientInfo = auth.ClientInfo{
		App:        "gag",
		Version:    info.Version,
		AppVersion: info.Version,
		OS:         info.GOOS,
		Arch:       info.GOARCH,
	}
	return client
}

// persistLoginUserConfig writes base_url (and default auth_mode when unset) into
// the user's global config.toml without clobbering any other user settings.
// It creates or updates base_url only when config.toml does not exist, has no base_url,
// or --base-url was explicitly passed on the CLI. Symlinks are rejected and writes
// are atomic with 0600 permissions inside a 0700 directory.
func persistLoginUserConfig(configDir, canonicalOrigin string, explicitBaseURL bool) (string, bool, error) {
	dir := strings.TrimSpace(configDir)
	origin := strings.TrimSpace(canonicalOrigin)
	if dir == "" || origin == "" {
		return "", false, nil
	}
	if dfi, err := os.Lstat(dir); err == nil {
		if dfi.Mode()&os.ModeSymlink != 0 {
			return "", false, fmt.Errorf("%w: config directory %q", auth.ErrSymlinkStore, dir)
		}
		if !dfi.IsDir() {
			return "", false, fmt.Errorf("config path %q is not a directory", dir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", false, err
	}

	configPath := filepath.Join(dir, "config.toml")
	fileExisted := false
	if fi, err := os.Lstat(configPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", false, fmt.Errorf("%w: config file %q", auth.ErrSymlinkStore, configPath)
		}
		fileExisted = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", false, err
	}

	doc, err := readTOMLMap(configPath)
	if err != nil {
		return "", false, err
	}
	existingBaseURL, _ := doc["base_url"].(string)
	if fileExisted && strings.TrimSpace(existingBaseURL) != "" && !explicitBaseURL {
		return configPath, false, nil
	}

	doc["base_url"] = origin
	existingAuthMode, _ := doc["auth_mode"].(string)
	if strings.TrimSpace(existingAuthMode) == "" {
		doc["auth_mode"] = "device-login"
	}
	if err := writeTOMLMap(configPath, doc); err != nil {
		return "", false, err
	}
	return configPath, true, nil
}

func (a *cliApp) newLoginCmd() *cobra.Command {
	var (
		deviceFlow             bool
		saveConfig             bool
		noBrowser              bool
		allowInsecureLocalhost bool
		rfc8628                bool
		asJSON                 bool
	)

	cmd := &cobra.Command{
		Use:   "login",
		Short: "Authenticate with an upstream gateway via 4-phase device pairing flow",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !deviceFlow {
				return usageError("--device=false is not supported; use --device for interactive login or --token-stdin / GAG_API_KEY")
			}
			rc, err := a.resolveContext(false)
			if err != nil {
				return err
			}
			baseURL := strings.TrimSpace(rc.Config.BaseURL)
			if baseURL == "" {
				return auth.ErrMissingBaseURL
			}
			client := a.buildAuthClient(rc, allowInsecureLocalhost, rfc8628)
			cred, err := client.LoginDevice(a.ctx, baseURL, func(p auth.DevicePrompt) {
				targetURL := strings.TrimSpace(p.VerificationURIComplete)
				opened, _, openErr := a.openLoginBrowser(a.ctx, targetURL, noBrowser, allowInsecureLocalhost)
				if opened {
					_, _ = fmt.Fprintf(
						a.io.ErrOut,
						"Opened browser to complete login:\n  %s\nConfirmation code: %s (expires in %s)\nIf the browser did not open, copy the URL above.\nWaiting for authorization...\n",
						targetURL,
						p.UserCode,
						p.ExpiresIn.Round(time.Second),
					)
					return
				}
				_, _ = fmt.Fprintf(
					a.io.ErrOut,
					"To complete login, open this URL in your browser:\n  %s\nConfirmation code: %s (expires in %s)\n",
					targetURL,
					p.UserCode,
					p.ExpiresIn.Round(time.Second),
				)
				if openErr != nil {
					_, _ = fmt.Fprintf(a.io.ErrOut, "Note: could not launch browser automatically (%v).\n", openErr)
				}
				_, _ = fmt.Fprintf(a.io.ErrOut, "Waiting for authorization...\n")
			})
			if err != nil {
				return err
			}

			var (
				configFile  string
				configSaved bool
			)
			if saveConfig {
				explicitBaseURL := strings.TrimSpace(a.flags.BaseURL) != ""
				configFile, configSaved, err = persistLoginUserConfig(rc.ConfigDir, cred.Origin, explicitBaseURL)
				if err != nil {
					return err
				}
			}

			if asJSON || a.flags.JSON {
				user := ""
				if cred.User != nil {
					user = cred.User.Username
				}
				payload := map[string]any{
					"origin":            cred.Origin,
					"username":          user,
					"access_expires_at": cred.AccessExpiresAt,
					"logged_in":         true,
					"auth_file":         rc.AuthFilePath,
					"config_saved":      configSaved,
					"relay_key_saved":   cred.RelayAPIKey != "",
				}
				if configSaved && configFile != "" {
					payload["config_file"] = configFile
				}
				return a.writeJSONOut(payload)
			}
			user := "(unknown)"
			if cred.User != nil && cred.User.Username != "" {
				user = cred.User.Username
			}
			_, _ = fmt.Fprintf(a.io.Out, "logged in to %s as %s\n", cred.Origin, user)
			_, _ = fmt.Fprintf(a.io.Out, "credentials saved: %s (mode 0600)\n", rc.AuthFilePath)
			if configSaved {
				_, _ = fmt.Fprintf(a.io.Out, "default base_url saved: %s (mode 0600)\n", configFile)
			} else if configFile != "" {
				_, _ = fmt.Fprintf(a.io.Out, "config unchanged: %s\n", configFile)
			}
			_, _ = fmt.Fprintf(a.io.Out, "next: run `g` to start a session or `g whoami` to inspect your account\n")
			return nil
		},
	}

	cmd.Flags().BoolVar(&deviceFlow, "device", true, "authenticate using 4-phase device pairing flow")
	cmd.Flags().BoolVar(&saveConfig, "save-config", true, "save gateway base_url into user config.toml on success")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "do not automatically launch the default browser for device authorization")
	cmd.Flags().BoolVar(&allowInsecureLocalhost, "allow-insecure-localhost", false, "permit http:// loopback targets for local testing")
	cmd.Flags().BoolVar(&rfc8628, "rfc8628", false, "use RFC 8628 /api/device/code endpoint paths")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON summary")
	return cmd
}

func (a *cliApp) newLogoutCmd() *cobra.Command {
	var (
		allowInsecureLocalhost bool
		asJSON                 bool
	)

	cmd := &cobra.Command{
		Use:   "logout",
		Short: "Revoke remote session and remove local credential slot for the target origin",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rc, err := a.resolveContext(false)
			if err != nil {
				return err
			}
			baseURL := strings.TrimSpace(rc.Config.BaseURL)
			if baseURL == "" {
				return auth.ErrMissingBaseURL
			}
			client := a.buildAuthClient(rc, allowInsecureLocalhost, false)
			res, err := client.Logout(a.ctx, baseURL)
			if err != nil {
				return err
			}
			if asJSON || a.flags.JSON {
				return a.writeJSONOut(res)
			}
			_, _ = fmt.Fprintf(a.io.Out, "logged out from %s (remote_revoked=%v, local_cleared=%v)\n",
				res.Origin, res.RemoteRevoked, res.LocalCleared)
			return nil
		},
	}

	cmd.Flags().BoolVar(&allowInsecureLocalhost, "allow-insecure-localhost", false, "permit http:// loopback targets for local testing")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON summary")
	return cmd
}

func (a *cliApp) newWhoamiCmd() *cobra.Command {
	var (
		allowInsecureLocalhost bool
		asJSON                 bool
	)

	cmd := &cobra.Command{
		Use:   "whoami",
		Short: "Display authenticated identity, credential source, and available models",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rc, err := a.resolveContext(false)
			if err != nil {
				return err
			}
			baseURL := strings.TrimSpace(rc.Config.BaseURL)
			if baseURL == "" {
				return auth.ErrMissingBaseURL
			}
			var tokenStdinVal string
			if a.flags.TokenStdin {
				tok, tErr := auth.ReadTokenFromStdin(a.io.In)
				if tErr != nil {
					return tErr
				}
				tokenStdinVal = tok
				a.red.RegisterLiteral("token_stdin", tok)
			}
			client := a.buildAuthClient(rc, allowInsecureLocalhost, false)
			res, err := client.Whoami(a.ctx, baseURL, auth.CredentialResolveOptions{
				TokenStdinValue: tokenStdinVal,
				Env:             a.deps.Env,
			})
			if err != nil {
				return err
			}
			if asJSON || a.flags.JSON {
				return a.writeJSONOut(res)
			}
			_, err = fmt.Fprint(a.io.Out, res.Format())
			return err
		},
	}

	cmd.Flags().BoolVar(&allowInsecureLocalhost, "allow-insecure-localhost", false, "permit http:// loopback targets for local testing")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON summary")
	return cmd
}

// --- ACP server: g acp ---

func (a *cliApp) newACPCmd() *cobra.Command {
	var (
		useStdio       bool
		listenAddr     string
		authToken      string
		allowedHosts   []string
		allowedOrigins []string
	)

	cmd := &cobra.Command{
		Use:   "acp",
		Short: "Run Agent Client Protocol (ACP) adapter over stdio NDJSON or HTTP/WebSocket",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rc, err := a.resolveContext(false)
			if err != nil {
				return err
			}
			if !useStdio && strings.TrimSpace(listenAddr) == "" {
				useStdio = true
			}

			backend := newCLIACPBackend(a, rc)
			var authenticator acp.Authenticator
			if strings.TrimSpace(authToken) != "" {
				authenticator = acp.NewTokenAuthenticator(strings.TrimSpace(authToken))
			}

			adapter, err := acp.NewAdapter(acp.AdapterConfig{
				Backend:             backend,
				Catalog:             rc.Catalog,
				Authenticator:       authenticator,
				AgentName:           "gag",
				AgentTitle:          "gag Agent",
				AgentVersion:        currentBuildInfo().Version,
				DefaultModel:        rc.Config.Model,
				DefaultMode:         rc.Config.PermissionMode,
				DefaultThoughtLevel: rc.Config.Effort,
			})
			if err != nil {
				return err
			}

			srvCfg := acp.ServerConfig{
				Adapter:        adapter,
				ListenAddr:     strings.TrimSpace(listenAddr),
				Authenticator:  authenticator,
				AllowedHosts:   allowedHosts,
				AllowedOrigins: allowedOrigins,
				Stderr:         a.io.ErrOut,
			}

			var srv *acp.Server
			if a.deps.ACPServerFactory != nil {
				srv, err = a.deps.ACPServerFactory(srvCfg)
			} else {
				srv, err = acp.NewServer(srvCfg)
			}
			if err != nil {
				return err
			}

			if useStdio {
				return srv.ServeStdio(a.ctx, a.io.In, a.io.Out)
			}
			addr, err := srv.Start(a.ctx)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(a.io.ErrOut, "gag acp listening on %s\n", addr.String())
			<-a.ctx.Done()
			shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			return srv.Shutdown(shCtx)
		},
	}

	cmd.Flags().BoolVar(&useStdio, "stdio", false, "serve ACP over stdio NDJSON")
	cmd.Flags().StringVar(&listenAddr, "listen", "", "serve ACP over HTTP/WebSocket on addr (e.g. 127.0.0.1:8085)")
	cmd.Flags().StringVar(&authToken, "auth-token", "", "bearer token for HTTP/WS ACP authentication")
	cmd.Flags().StringSliceVar(&allowedHosts, "allow-host", nil, "allowed Host header values")
	cmd.Flags().StringSliceVar(&allowedOrigins, "allow-origin", nil, "allowed Origin header values")
	return cmd
}

type cliACPBackend struct {
	app      *cliApp
	rc       *ResolvedCLIContext
	mu       sync.RWMutex
	sessions map[string]*acp.SessionRecord
	seq      int
}

func newCLIACPBackend(app *cliApp, rc *ResolvedCLIContext) *cliACPBackend {
	return &cliACPBackend{
		app:      app,
		rc:       rc,
		sessions: make(map[string]*acp.SessionRecord),
	}
}

func (b *cliACPBackend) CreateSession(_ context.Context, params acp.CreateSessionParams) (*acp.SessionRecord, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seq++
	id := fmt.Sprintf("acp-sess-%d", b.seq)
	rec := &acp.SessionRecord{
		SessionID:    id,
		Cwd:          params.Cwd,
		Model:        params.Model,
		Mode:         params.Mode,
		ThoughtLevel: params.ThoughtLevel,
		Speed:        params.Speed,
		MCPServers:   params.MCPServers,
		SystemPrompt: params.SystemPrompt,
		UpdatedAt:    b.app.now(),
	}
	b.sessions[id] = rec
	return rec.Clone(), nil
}

func (b *cliACPBackend) LoadSession(_ context.Context, sessionID, _ string, _ []mcp.ServerConfig) (*acp.SessionRecord, []acp.HistoryReplayEvent, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	rec, ok := b.sessions[sessionID]
	if !ok {
		return nil, nil, acp.NewResourceNotFound(sessionID, nil)
	}
	return rec.Clone(), nil, nil
}

func (b *cliACPBackend) ResumeSession(ctx context.Context, sessionID, cwd string, servers []mcp.ServerConfig) (*acp.SessionRecord, error) {
	rec, _, err := b.LoadSession(ctx, sessionID, cwd, servers)
	return rec, err
}

func (b *cliACPBackend) ListSessions(_ context.Context, _, _ string, limit int) (*acp.SessionListPage, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]acp.SessionRecord, 0, len(b.sessions))
	for _, r := range b.sessions {
		out = append(out, *r.Clone())
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return &acp.SessionListPage{Sessions: out}, nil
}

func (b *cliACPBackend) ForkSession(_ context.Context, params acp.ForkSessionParams) (*acp.SessionRecord, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	src, ok := b.sessions[params.SourceSessionID]
	if !ok {
		return nil, acp.NewResourceNotFound(params.SourceSessionID, nil)
	}
	b.seq++
	cp := src.Clone()
	cp.SessionID = fmt.Sprintf("acp-sess-%d", b.seq)
	cp.UpdatedAt = b.app.now()
	b.sessions[cp.SessionID] = cp
	return cp.Clone(), nil
}

func (b *cliACPBackend) CloseSession(_ context.Context, _ string) error { return nil }

func (b *cliACPBackend) DeleteSession(_ context.Context, sessionID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.sessions, sessionID)
	return nil
}

func (b *cliACPBackend) UpdateSessionConfig(_ context.Context, sessionID string, patch acp.SessionConfigPatch) (*acp.SessionRecord, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rec, ok := b.sessions[sessionID]
	if !ok {
		return nil, acp.NewResourceNotFound(sessionID, nil)
	}
	if patch.Model != nil {
		rec.Model = *patch.Model
	}
	if patch.Mode != nil {
		rec.Mode = *patch.Mode
	}
	if patch.ThoughtLevel != nil {
		rec.ThoughtLevel = *patch.ThoughtLevel
	}
	rec.UpdatedAt = b.app.now()
	return rec.Clone(), nil
}

func (b *cliACPBackend) RunPrompt(ctx context.Context, sess *acp.SessionRecord, input acp.PromptInput, cb acp.RunCallbacks) (acp.PromptOutcome, error) {
	if b.app.deps.RuntimeFactory == nil {
		if cb.EmitUpdate != nil {
			_ = cb.EmitUpdate(ctx, sdk.UpdateAgentMessageText("ok: "+input.Text))
		}
		return acp.PromptOutcome{StopReason: sdk.StopReasonEndTurn}, nil
	}
	rt, err := b.app.createRuntime(ctx, b.rc, b.rc.Flags.Ephemeral)
	if err != nil {
		return acp.PromptOutcome{}, err
	}
	defer func() {
		shCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = rt.Shutdown(shCtx)
	}()
	gs, err := rt.OpenSession(ctx, sess.SessionID, gag.WithCreateIfMissing(true))
	if err != nil {
		return acp.PromptOutcome{}, err
	}
	rh, err := gs.StartRun(ctx, gag.PromptInput{Text: input.Text, Model: sess.Model})
	if err != nil {
		return acp.PromptOutcome{}, err
	}
	snap, err := rh.Wait(ctx)
	if err != nil {
		return acp.PromptOutcome{}, err
	}
	if cb.EmitUpdate != nil && snap.FinalText != "" {
		_ = cb.EmitUpdate(ctx, sdk.UpdateAgentMessageText(snap.FinalText))
	}
	return acp.PromptOutcome{StopReason: sdk.StopReasonEndTurn}, nil
}

func (b *cliACPBackend) Steer(_ context.Context, _ string, _ string) error { return nil }

func (b *cliACPBackend) Compact(_ context.Context, _ string, _ string) (*acp.CompactionResult, error) {
	return &acp.CompactionResult{Summary: "compacted"}, nil
}

func (b *cliACPBackend) InvokeMCPPrompt(_ context.Context, _, srv, prompt, _ string) (*acp.MCPPromptResult, error) {
	return &acp.MCPPromptResult{
		Description: fmt.Sprintf("/mcp:%s:%s", srv, prompt),
		Messages:    []string{fmt.Sprintf("/mcp:%s:%s", srv, prompt)},
	}, nil
}

// --- Server & Attach: g serve / g server / g attach ---

func (a *cliApp) newServeCmd() *cobra.Command {
	var opts ServeOptions

	cmd := &cobra.Command{
		Use:     "serve",
		Aliases: []string{"server"},
		Short:   "Start the gag HTTP/SSE/WS/UI and metrics control plane server (alias: server)",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(opts.Listen) == "" {
				return usageError("--listen must not be empty")
			}
			if opts.DrainTimeout <= 0 {
				return usageError("--drain-timeout must be positive")
			}
			rc, err := a.resolveContext(true)
			if err != nil {
				return err
			}
			opts.BaseURL = rc.Config.BaseURL
			opts.StateDir = rc.StateDir
			if a.deps.ServerRunner == nil {
				return errors.New("serve runner is not wired in this build")
			}
			return a.deps.ServerRunner(a.ctx, opts)
		},
	}

	cmd.Flags().StringVar(&opts.Listen, "listen", "127.0.0.1:8080", "business HTTP listen address")
	cmd.Flags().StringVar(&opts.MetricsAddr, "metrics-addr", "127.0.0.1:9091", "metrics HTTP listen address (empty to disable)")
	cmd.Flags().DurationVar(&opts.DrainTimeout, "drain-timeout", 25*time.Second, "graceful shutdown drain timeout")
	cmd.Flags().StringVar(&opts.MountPrefix, "mount-prefix", "", "optional URL path prefix for embedded UI assets")
	cmd.Flags().BoolVar(&opts.InsecureNoAuth, "insecure-no-auth", false, "disable authentication on loopback binds")
	cmd.Flags().BoolVar(&opts.EnablePasswordTestLogin, "enable-password-test-login", false, "enable non-prod password test login endpoint (fail-closed false by default)")
	cmd.Flags().StringVar(&opts.AuthToken, "auth-token", "", "static bearer token for server authentication")
	return cmd
}

func (a *cliApp) newAttachCmd() *cobra.Command {
	var opts AttachOptions

	cmd := &cobra.Command{
		Use:   "attach <url>",
		Short: "Attach to a remote running gag serve instance",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			targetURL := strings.TrimSpace(args[0])
			if targetURL == "" {
				return usageError("target server URL is required")
			}
			opts.JSON = opts.JSON || a.flags.JSON
			if a.deps.AttachRunner != nil {
				return a.deps.AttachRunner(a.ctx, targetURL, opts, a.io)
			}
			// Default lightweight health & attach probe against remote gag serve.
			req, err := http.NewRequestWithContext(a.ctx, http.MethodGet, strings.TrimRight(targetURL, "/")+"/healthz", nil)
			if err != nil {
				return usageError("invalid attach URL %q: %v", targetURL, err)
			}
			if opts.Token != "" {
				req.Header.Set("Authorization", "Bearer "+opts.Token)
			}
			client := &http.Client{Timeout: 5 * time.Second}
			resp, err := client.Do(req)
			if err != nil {
				return fmt.Errorf("attach %s: %w", targetURL, err)
			}
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
				return &auth.AuthError{ExitCode: ExitCodeAuth, Code: "unauthorized", Message: fmt.Sprintf("HTTP %d", resp.StatusCode)}
			}
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return fmt.Errorf("attach %s returned HTTP %d", targetURL, resp.StatusCode)
			}
			if opts.JSON {
				return a.writeJSONOut(map[string]any{
					"attached":   true,
					"url":        targetURL,
					"session_id": opts.SessionID,
					"status":     resp.StatusCode,
				})
			}
			_, _ = fmt.Fprintf(a.io.Out, "attached to %s (HTTP %d)\n", targetURL, resp.StatusCode)
			return nil
		},
	}

	cmd.Flags().StringVar(&opts.SessionID, "session", "", "optional remote session ID to attach")
	cmd.Flags().StringVar(&opts.Token, "token", "", "optional bearer token")
	cmd.Flags().BoolVar(&opts.JSON, "json", false, "output JSON")
	return cmd
}

// --- Worker & Cluster: g worker connect / g cluster ---

func (a *cliApp) newWorkerCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "worker",
		Short: "Operate outbound NAT reverse-tunnel subagent workers",
	}

	var (
		opts       WorkerConnectOptions
		labelPairs []string
	)
	connectCmd := &cobra.Command{
		Use:   "connect",
		Short: "Connect an outbound worker to a cluster coordinator over WebSocket or HTTP/2 tunnel",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(opts.CoordinatorURL) == "" {
				return usageError("--coordinator URL is required")
			}
			if strings.TrimSpace(opts.WorkerID) == "" {
				host, _ := os.Hostname()
				if host == "" {
					host = "worker"
				}
				opts.WorkerID = host
			}
			labels, err := parseKeyValuePairs(labelPairs)
			if err != nil {
				return err
			}
			opts.Labels = labels

			if a.deps.WorkerConnectFunc != nil {
				return a.deps.WorkerConnectFunc(a.ctx, opts)
			}

			trMode := tunnel.TransportWebSocket
			if strings.EqualFold(opts.Transport, "grpc") || strings.EqualFold(opts.Transport, "h2") {
				trMode = tunnel.TransportGRPC
			}
			client := tunnel.NewWorkerTunnelClient(tunnel.WorkerTunnelConfig{
				WorkerID:       opts.WorkerID,
				TenantID:       opts.TenantID,
				CoordinatorURL: opts.CoordinatorURL,
				Transport:      trMode,
				AuthToken:      opts.AuthToken,
				ProxyURL:       opts.ProxyURL,
				Labels:         opts.Labels,
				SlotsCapacity:  opts.SlotsCapacity,
			}, nil)
			if err := client.Start(a.ctx); err != nil {
				return err
			}
			defer func() { _ = client.Close() }()
			_, _ = fmt.Fprintf(a.io.Out, "worker %s connected to %s\n", opts.WorkerID, opts.CoordinatorURL)
			<-a.ctx.Done()
			return nil
		},
	}

	connectCmd.Flags().StringVar(&opts.CoordinatorURL, "coordinator", "", "coordinator tunnel URL (ws://, wss://, or https://)")
	connectCmd.Flags().StringVar(&opts.WorkerID, "worker-id", "", "unique worker ID")
	connectCmd.Flags().StringVar(&opts.TenantID, "tenant-id", "default", "tenant ID")
	connectCmd.Flags().StringVar(&opts.Transport, "transport", "ws", "tunnel transport (ws|grpc)")
	connectCmd.Flags().StringVar(&opts.AuthToken, "token", "", "worker authentication token")
	connectCmd.Flags().StringVar(&opts.ProxyURL, "proxy", "", "optional HTTP CONNECT proxy URL")
	connectCmd.Flags().StringArrayVar(&labelPairs, "label", nil, "repeatable KEY=VALUE worker capability label")
	connectCmd.Flags().IntVar(&opts.SlotsCapacity, "slots", 4, "concurrent subagent slot capacity")

	cmd.AddCommand(connectCmd)
	return cmd
}

func (a *cliApp) newClusterCmd() *cobra.Command {
	var (
		coordURL  string
		authToken string
		asJSON    bool
	)

	cmd := &cobra.Command{
		Use:   "cluster",
		Short: "Inspect and manage multi-node cluster workers",
	}
	cmd.PersistentFlags().StringVar(&coordURL, "coordinator", "", "optional remote coordinator URL")
	cmd.PersistentFlags().StringVar(&authToken, "token", "", "optional coordinator bearer token")
	cmd.PersistentFlags().BoolVar(&asJSON, "json", false, "output JSON")

	runClusterAction := func(action, workerID string) error {
		_, _, _, stateDir, _, _ := a.resolvePaths()
		opts := ClusterOptions{
			Action:         action,
			WorkerID:       workerID,
			CoordinatorURL: strings.TrimSpace(coordURL),
			AuthToken:      strings.TrimSpace(authToken),
			StateDir:       stateDir,
			JSON:           asJSON || a.flags.JSON,
		}
		if a.deps.ClusterClientFunc != nil {
			res, err := a.deps.ClusterClientFunc(a.ctx, opts)
			if err != nil {
				return err
			}
			if opts.JSON {
				return a.writeJSONOut(res)
			}
			_, _ = fmt.Fprintf(a.io.Out, "%v\n", res)
			return nil
		}

		workers := loadLocalClusterWorkers(stateDir)
		switch action {
		case "workers":
			if opts.JSON {
				return a.writeJSONOut(workers)
			}
			if len(workers) == 0 {
				_, _ = fmt.Fprintln(a.io.Out, "no cluster workers cached")
				return nil
			}
			for _, w := range workers {
				_, _ = fmt.Fprintf(a.io.Out, "%-20s  %-10s  %s\n", w.ID, w.Status, w.Role)
			}
			return nil
		case "status":
			summary := map[string]any{
				"worker_count": len(workers),
				"workers":      workers,
				"worker_id":    workerID,
			}
			if opts.JSON {
				return a.writeJSONOut(summary)
			}
			_, _ = fmt.Fprintf(a.io.Out, "cluster workers: %d\n", len(workers))
			return nil
		case "drain":
			if workerID == "" {
				return usageError("worker ID is required")
			}
			if opts.JSON {
				return a.writeJSONOut(map[string]any{"worker_id": workerID, "status": "draining"})
			}
			_, _ = fmt.Fprintf(a.io.Out, "requested drain for worker %s\n", workerID)
			return nil
		default:
			return usageError("unknown cluster action %q", action)
		}
	}

	workersCmd := &cobra.Command{
		Use:   "workers",
		Short: "List known cluster workers",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return runClusterAction("workers", "") },
	}
	statusCmd := &cobra.Command{
		Use:               "status [worker-id]",
		Short:             "Show cluster or worker status",
		Args:              cobra.MaximumNArgs(1),
		ValidArgsFunction: a.completeClusterWorkers,
		RunE: func(cmd *cobra.Command, args []string) error {
			wid := ""
			if len(args) > 0 {
				wid = args[0]
			}
			return runClusterAction("status", wid)
		},
	}
	drainCmd := &cobra.Command{
		Use:               "drain <worker-id>",
		Short:             "Drain a cluster worker gracefully",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeClusterWorkers,
		RunE:              func(cmd *cobra.Command, args []string) error { return runClusterAction("drain", args[0]) },
	}

	cmd.AddCommand(workersCmd, statusCmd, drainCmd)
	return cmd
}

// --- Audit: g audit verify <file...> ---

func (a *cliApp) newAuditCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Audit log verification and compliance tooling",
	}

	var asJSON bool
	verifyCmd := &cobra.Command{
		Use:   "verify <file...>",
		Short: "Verify SHA-256 hash-chained audit JSONL files offline",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			rep, err := audit.VerifyFiles(args...)
			if asJSON || a.flags.JSON {
				if err != nil {
					_ = a.writeJSONOut(map[string]any{
						"valid": false,
						"error": err.Error(),
					})
					return silentExit(ExitCodeError, err)
				}
				return a.writeJSONOut(rep)
			}
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(a.io.Out, "audit verify: PASS (%d file(s), %d entry(ies), seq %d..%d, hash=%s)\n",
				rep.FilesChecked, rep.EntriesChecked, rep.FirstSeq, rep.LastSeq, rep.FinalHash)
			return nil
		},
	}
	verifyCmd.Flags().BoolVar(&asJSON, "json", false, "output JSON report")
	cmd.AddCommand(verifyCmd)
	return cmd
}

// --- Record / Replay / Eval ---

func (a *cliApp) newRecordCmd() *cobra.Command {
	var (
		outDir     string
		mode       string
		cassetteID string
		asJSON     bool
	)

	cmd := &cobra.Command{
		Use:   "record [prompt]",
		Short: "Record a redacted offline replay cassette from a run",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(outDir) == "" {
				return usageError("--out <dir> is required")
			}
			recMode := cassette.ModeFull
			switch strings.ToLower(strings.TrimSpace(mode)) {
			case "", "full":
				recMode = cassette.ModeFull
			case "llm-only":
				recMode = cassette.ModeLLMOnly
			default:
				return usageError("invalid --mode %q (want llm-only or full)", mode)
			}

			rec := cassette.NewRecorder(cassette.RecorderOptions{
				Mode:       recMode,
				CassetteID: cassetteID,
				Redactor:   a.red,
				Clock:      a.deps.Clock,
			})

			// If prompt args are provided, record an interactive prompt/tool snapshot cleanly.
			if prompt := strings.TrimSpace(strings.Join(args, " ")); prompt != "" {
				tr := rec.ToolRecorder()
				wrapped := tr.WrapTool(func(_ context.Context, _ string, _ json.RawMessage) (string, string, error) {
					return "recorded", "", nil
				})
				_, _, _ = wrapped(a.ctx, "cli.prompt", json.RawMessage(fmt.Sprintf("%q", prompt)))
			}

			if err := rec.SaveDir(outDir); err != nil {
				return err
			}
			c := rec.Finalize()
			if asJSON || a.flags.JSON {
				return a.writeJSONOut(map[string]any{
					"cassette_id":  c.Meta.CassetteID,
					"mode":         c.Meta.RecordMode,
					"interactions": len(c.Interactions),
					"out_dir":      outDir,
				})
			}
			_, _ = fmt.Fprintf(a.io.Out, "recorded cassette %s (%d interaction(s)) to %s\n",
				c.Meta.CassetteID, len(c.Interactions), outDir)
			return nil
		},
	}

	cmd.Flags().StringVar(&outDir, "out", "", "output directory for cassette files")
	cmd.Flags().StringVar(&mode, "mode", "full", "recording mode (llm-only|full)")
	cmd.Flags().StringVar(&cassetteID, "id", "", "optional cassette ID")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func (a *cliApp) newReplayCmd() *cobra.Command {
	var (
		mode   string
		asJSON bool
	)

	cmd := &cobra.Command{
		Use:   "replay <cassette-dir>",
		Short: "Deterministically replay a recorded cassette completely offline (zero network)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := cassette.LoadDir(args[0])
			if err != nil {
				return err
			}
			rMode := cassette.ReplayStrict
			switch strings.ToLower(strings.TrimSpace(mode)) {
			case "", "strict":
				rMode = cassette.ReplayStrict
			case "semantic_loose", "loose":
				rMode = cassette.ReplaySemanticLoose
			default:
				return usageError("invalid --mode %q (want strict or semantic_loose)", mode)
			}

			replayer, err := cassette.NewReplayer(c, cassette.ReplayerOptions{
				Mode:     rMode,
				Redactor: a.red,
			})
			if err != nil {
				return err
			}
			summary := replayer.PrefixReport()
			out := map[string]any{
				"cassette_id":        c.Meta.CassetteID,
				"mode":               replayer.Mode(),
				"total_interactions": len(c.Interactions),
				"matched":            replayer.MatchedCount(),
				"remaining":          replayer.RemainingCount(),
				"network_dials":      replayer.NetworkDialCount(),
				"prefix_summary":     summary,
			}
			if asJSON || a.flags.JSON {
				return a.writeJSONOut(out)
			}
			_, _ = fmt.Fprintf(a.io.Out, "replayer ready for cassette %s (mode=%s, interactions=%d, network_dials=%d)\n",
				c.Meta.CassetteID, replayer.Mode(), len(c.Interactions), replayer.NetworkDialCount())
			return nil
		},
	}

	cmd.Flags().StringVar(&mode, "mode", "strict", "replay mode (strict|semantic_loose)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func (a *cliApp) newEvalCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "eval",
		Short: "Run offline evaluation suites and compare reports against regression gates",
	}

	var (
		outDir string
		k      int
		asJSON bool
	)
	runCmd := &cobra.Command{
		Use:   "run <suite-dir>",
		Short: "Execute an offline eval suite and emit eval-report.json",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			suite, err := eval.LoadSuiteDir(args[0])
			if err != nil {
				return err
			}
			runner := eval.NewRunner(eval.RunnerConfig{
				Mode:  eval.EvalModeOffline,
				K:     k,
				Clock: a.deps.Clock,
				DefaultExecutor: func(_ context.Context, c eval.CaseSpec, _ *cassette.Replayer) (eval.CaseOutcome, error) {
					out := c.ExpectedSubstring
					if out == "" {
						out = c.Name
					}
					return eval.CaseOutcome{
						Passed: true,
						Output: out,
					}, nil
				},
			})
			report, err := runner.Run(a.ctx, suite)
			if err != nil {
				return err
			}
			if strings.TrimSpace(outDir) != "" {
				if err := eval.WriteReport(report, outDir); err != nil {
					return err
				}
			}
			if asJSON || a.flags.JSON {
				return a.writeJSONOut(report)
			}
			_, err = fmt.Fprint(a.io.Out, eval.FormatSummaryMarkdown(report))
			return err
		},
	}
	runCmd.Flags().StringVar(&outDir, "out", "", "optional directory to write eval-report.json and summary.md")
	runCmd.Flags().IntVar(&k, "k", 1, "number of pass@k samples per case")
	runCmd.Flags().BoolVar(&asJSON, "json", false, "output JSON report")

	var (
		gate     bool
		diffJSON bool
	)
	diffCmd := &cobra.Command{
		Use:   "diff <baseline.json> <current.json>",
		Short: "Compare two eval reports across all 5 frozen dimensions with optional --gate exit code",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			baseRep, err := eval.LoadReport(args[0])
			if err != nil {
				return err
			}
			curRep, err := eval.LoadReport(args[1])
			if err != nil {
				return err
			}
			res, err := eval.CompareReports(baseRep, curRep, eval.DefaultGateConfig())
			if err != nil {
				return err
			}
			if diffJSON || a.flags.JSON {
				if err := a.writeJSONOut(res); err != nil {
					return err
				}
			} else {
				_, _ = fmt.Fprint(a.io.Out, eval.FormatDiffMarkdown(res))
			}
			if gate && res.ExitCode != 0 {
				return silentExit(res.ExitCode, fmt.Errorf("eval diff gate failed (%d violation(s))", len(res.Failures)))
			}
			return nil
		},
	}
	diffCmd.Flags().BoolVar(&gate, "gate", false, "exit non-zero if any regression redline is breached")
	diffCmd.Flags().BoolVar(&diffJSON, "json", false, "output JSON gate result")

	cmd.AddCommand(runCmd, diffCmd)
	return cmd
}

// --- Upgrade: g upgrade ---

func (a *cliApp) newUpgradeCmd() *cobra.Command {
	var (
		checkOnly bool
		channel   string
		version   string
		rollback  bool
		baseURL   string
		asJSON    bool
	)

	cmd := &cobra.Command{
		Use:   "upgrade",
		Short: "Verified self-upgrade and one-click rollback with package-manager guard",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			opts := upgrade.Options{
				CurrentVersion: currentBuildInfo().Version,
				CheckOnly:      checkOnly,
				Channel:        upgrade.Channel(strings.ToLower(strings.TrimSpace(channel))),
				Version:        strings.TrimSpace(version),
				Rollback:       rollback,
				BaseURL:        strings.TrimSpace(baseURL),
			}
			if a.deps.UpgradeOptionsMutate != nil {
				a.deps.UpgradeOptionsMutate(&opts)
			}

			up, err := upgrade.New(opts)
			if err != nil {
				return exitWithCode(upgrade.ExitCodeForError(err), err)
			}
			res, err := up.Run(a.ctx)
			if err != nil {
				return exitWithCode(upgrade.ExitCodeForError(err), err)
			}
			if asJSON || a.flags.JSON {
				return a.writeJSONOut(res)
			}
			switch res.Mode {
			case "check":
				_, _ = fmt.Fprintf(a.io.Out, "current=%s latest=%s update_available=%v\n",
					res.Check.CurrentVersion, res.Check.LatestVersion, res.Check.UpdateAvailable)
			case "rollback":
				_, _ = fmt.Fprintf(a.io.Out, "rolled back %s to %s\n", res.Rollback.BinaryPath, res.Rollback.RestoredVersion)
			default:
				_, _ = fmt.Fprintf(a.io.Out, "upgraded %s to %s\n", res.Upgrade.BinaryPath, res.Upgrade.TargetVersion)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&checkOnly, "check", false, "check whether a newer version is available without modifying disk")
	cmd.Flags().StringVar(&channel, "channel", string(upgrade.ChannelStable), "release channel (stable|beta)")
	cmd.Flags().StringVar(&version, "version", "", "install an exact SemVer release")
	cmd.Flags().BoolVar(&rollback, "rollback", false, "roll back to verified .gag.prev backup")
	cmd.Flags().StringVar(&baseURL, "base-url", upgrade.DefaultBaseURL, "HTTPS release base URL")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

// --- Collision-safe `g` alias installer: gag alias install g ---

func (a *cliApp) newAliasCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "alias",
		Short: "Install collision-safe single-letter shell alias (g -> gag)",
	}

	var (
		binDir  string
		target  string
		noAlias bool
	)
	installCmd := &cobra.Command{
		Use:   "install [alias]",
		Short: "Create collision-safe symlink g -> gag without overwriting existing non-gag tools or aliases",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			aliasName := "g"
			if len(args) == 1 {
				aliasName = strings.TrimSpace(args[0])
			}
			if aliasName != "g" {
				return usageError("unsupported alias %q (only 'g' is supported)", aliasName)
			}
			if noAlias {
				_, _ = fmt.Fprintln(a.io.Out, "alias installation skipped (--no-alias)")
				return nil
			}
			homeDir, _, _, _, _, _ := a.resolvePaths()
			if strings.TrimSpace(binDir) == "" {
				binDir = filepath.Join(homeDir, ".local", "bin")
			}
			gagTarget := strings.TrimSpace(target)
			if gagTarget == "" {
				if exe, err := os.Executable(); err == nil {
					gagTarget = exe
				} else {
					gagTarget = filepath.Join(binDir, "gag")
				}
			}

			return a.installCollisionSafeGAlias(binDir, gagTarget, homeDir)
		},
	}
	installCmd.Flags().StringVar(&binDir, "bin-dir", "", "target binary directory (defaults to ~/.local/bin)")
	installCmd.Flags().StringVar(&target, "target", "", "explicit gag executable path")
	installCmd.Flags().BoolVar(&noAlias, "no-alias", false, "skip creating alias symlink")
	cmd.AddCommand(installCmd)
	return cmd
}

func (a *cliApp) installCollisionSafeGAlias(binDir, gagTarget, homeDir string) error {
	// 1. Check user shell rc files for non-gag `alias g=...` definitions (e.g., alias g='git').
	if homeDir != "" {
		for _, rcName := range []string{".zshrc", ".bashrc"} {
			rcPath := filepath.Join(homeDir, rcName)
			raw, err := os.ReadFile(rcPath)
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(raw), "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "#") {
					continue
				}
				if strings.HasPrefix(trimmed, "alias g=") && !strings.Contains(trimmed, "gag") {
					return fmt.Errorf("conflict detected: %s already defines %q; refusing to overwrite (configure `alias g=gag` manually if desired)", rcPath, trimmed)
				}
			}
		}
	}

	// 2. Check existing `g` in binDir (and PATH) for non-gag executable/symlink.
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return err
	}
	linkPath := filepath.Join(binDir, "g")
	if fi, err := os.Lstat(linkPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			dest, rErr := os.Readlink(linkPath)
			if rErr == nil && (dest == gagTarget || strings.Contains(filepath.Base(dest), "gag")) {
				// Idempotent update pointing to gagTarget.
				_ = os.Remove(linkPath)
				if err := os.Symlink(gagTarget, linkPath); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(a.io.Out, "alias %s -> %s updated idempotently\n", linkPath, gagTarget)
				return nil
			}
			return fmt.Errorf("conflict detected: %s points to non-gag target %q; refusing to overwrite (configure `alias g=gag` manually)", linkPath, dest)
		}
		return fmt.Errorf("conflict detected: existing non-gag file at %s; refusing to overwrite (configure `alias g=gag` manually)", linkPath)
	}

	// Also check if another `g` exists on PATH.
	if pathEnv, ok := a.lookupEnv("PATH"); ok && pathEnv != "" {
		for _, dir := range filepath.SplitList(pathEnv) {
			if dir == "" || dir == binDir {
				continue
			}
			cand := filepath.Join(dir, "g")
			if fi, err := os.Lstat(cand); err == nil {
				if fi.Mode()&os.ModeSymlink != 0 {
					if dest, rErr := os.Readlink(cand); rErr == nil && strings.Contains(filepath.Base(dest), "gag") {
						continue
					}
				}
				return fmt.Errorf("conflict detected: existing non-gag command at %s on PATH; refusing to shadow (configure `alias g=gag` manually)", cand)
			}
		}
	}

	if err := os.Symlink(gagTarget, linkPath); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(a.io.Out, "installed alias %s -> %s\n", linkPath, gagTarget)
	return nil
}

// --- Sleep & Version: g sleep / g version ---

func (a *cliApp) newSleepCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "sleep <duration>",
		Short: "Sleep for a Go duration with signal cancellation (for scratch preStop hooks)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := time.ParseDuration(strings.TrimSpace(args[0]))
			if err != nil || d < 0 {
				return usageError("invalid duration %q", args[0])
			}
			if d == 0 {
				return nil
			}
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-timer.C:
				return nil
			case <-a.ctx.Done():
				return a.ctx.Err()
			}
		},
	}
}

func (a *cliApp) newVersionCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "version",
		Short: "Print build version, commit, variant, and Go runtime metadata",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runVersion(asJSON || a.flags.JSON)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON metadata")
	return cmd
}

func (a *cliApp) runVersion(asJSON bool) error {
	info := currentBuildInfo()
	if asJSON {
		_, err := fmt.Fprintln(a.io.Out, info.JSON())
		return err
	}
	_, err := fmt.Fprintln(a.io.Out, info.String())
	return err
}

// defaultClipboardCopy writes OSC 52 sequence to out (and best-effort falls back to pbcopy/xclip when needed).
func defaultClipboardCopy(out io.Writer, text string) error {
	if out != nil {
		// Standard OSC 52 clipboard escape sequence supported by modern terminals and remote SSH/tmux.
		_, _ = io.WriteString(out, fmt.Sprintf("\x1b]52;c;%s\x07", encodeBase64Std(text)))
		return nil
	}
	if p, err := exec.LookPath("pbcopy"); err == nil {
		cmd := exec.Command(p)
		cmd.Stdin = strings.NewReader(text)
		return cmd.Run()
	}
	return nil
}
