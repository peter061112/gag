package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/peter061112/gag/pkg/config"
	"github.com/peter061112/gag/pkg/mcp"
	"github.com/peter061112/gag/pkg/spi"
)

func (a *cliApp) newMCPCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Manage, probe, authenticate (OAuth 2.1 PKCE), and serve MCP servers",
	}

	cmd.AddCommand(
		a.newMCPListCmd(),
		a.newMCPAddCmd(),
		a.newMCPRemoveCmd(),
		a.newMCPGetCmd(),
		a.newMCPTestCmd(),
		a.newMCPLoginCmd(),
		a.newMCPLogoutCmd(),
		a.newMCPEnableCmd(),
		a.newMCPDisableCmd(),
		a.newMCPServeCmd(),
	)
	return cmd
}

func (a *cliApp) mcpTokenStore() (mcp.TokenStore, string, error) {
	_, _, configDir, stateDir, _, _ := a.resolvePaths()
	base := configDir
	if base == "" {
		base = stateDir
	}
	path := filepath.Join(base, "mcp-tokens.json")
	store, err := mcp.NewFileTokenStore(path)
	return store, path, err
}

func (a *cliApp) newMCPListCmd() *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List configured MCP servers across merged configuration layers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rc, err := a.resolveContext(false)
			if err != nil {
				return err
			}
			names := make([]string, 0, len(rc.Config.MCP.Servers))
			for name := range rc.Config.MCP.Servers {
				names = append(names, name)
			}
			slices.Sort(names)

			type row struct {
				Name      string `json:"name"`
				Transport string `json:"transport"`
				Target    string `json:"target"`
				Enabled   bool   `json:"enabled"`
			}
			rows := make([]row, 0, len(names))
			for _, name := range names {
				srv := rc.Config.MCP.Servers[name]
				enabled := srv.Enabled == nil || *srv.Enabled
				tr := srv.Transport
				target := srv.Command
				if srv.URL != "" {
					if tr == "" {
						tr = "http"
					}
					target = srv.URL
				} else if tr == "" {
					tr = "stdio"
				}
				rows = append(rows, row{Name: name, Transport: tr, Target: target, Enabled: enabled})
			}

			if asJSON || a.flags.JSON {
				return a.writeJSONOut(rows)
			}
			if len(rows) == 0 {
				_, _ = fmt.Fprintln(a.io.Out, "no MCP servers configured")
				return nil
			}
			for _, r := range rows {
				state := "enabled"
				if !r.Enabled {
					state = "disabled"
				}
				_, _ = fmt.Fprintf(a.io.Out, "%-20s  %-8s  %-8s  %s\n", r.Name, r.Transport, state, r.Target)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func (a *cliApp) newMCPAddCmd() *cobra.Command {
	var (
		transport string
		command   string
		cmdArgs   []string
		urlStr    string
		envPairs  []string
		hdrPairs  []string
		scope     string
	)

	cmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Add or update an MCP server in user, project, or local config scope",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			if name == "" {
				return usageError("MCP server name must not be empty")
			}

			tr := strings.ToLower(strings.TrimSpace(transport))
			if tr == "" {
				if strings.TrimSpace(urlStr) != "" {
					tr = "http"
				} else {
					tr = "stdio"
				}
			}
			if tr == "stdio" && strings.TrimSpace(command) == "" {
				return usageError("stdio MCP server requires --command")
			}
			if (tr == "http" || tr == "sse" || tr == "streamable_http") && strings.TrimSpace(urlStr) == "" {
				return usageError("%s MCP server requires --url", tr)
			}

			envMap, err := parseKeyValuePairs(envPairs)
			if err != nil {
				return err
			}
			hdrMap, err := parseKeyValuePairs(hdrPairs)
			if err != nil {
				return err
			}

			// Enforce zero plaintext secret writes into config.toml!
			for k, v := range envMap {
				if err := config.RejectPlaintextSecretWrite("mcp.servers."+name+".env."+k, v); err != nil {
					return err
				}
			}
			for k, v := range hdrMap {
				if err := config.RejectPlaintextSecretWrite("mcp.servers."+name+".headers."+k, v); err != nil {
					return err
				}
			}

			targetPath, err := a.resolveConfigScopePath(scope)
			if err != nil {
				return err
			}
			doc, err := readTOMLMap(targetPath)
			if err != nil {
				return err
			}

			mcpSection, ok := doc["mcp"].(map[string]any)
			if !ok {
				mcpSection = make(map[string]any)
				doc["mcp"] = mcpSection
			}
			servers, ok := mcpSection["servers"].(map[string]any)
			if !ok {
				servers = make(map[string]any)
				mcpSection["servers"] = servers
			}

			entry := map[string]any{
				"transport": tr,
				"enabled":   true,
			}
			if strings.TrimSpace(command) != "" {
				entry["command"] = strings.TrimSpace(command)
			}
			if len(cmdArgs) > 0 {
				entry["args"] = cmdArgs
			}
			if strings.TrimSpace(urlStr) != "" {
				entry["url"] = strings.TrimSpace(urlStr)
			}
			if len(envMap) > 0 {
				entry["env"] = envMap
			}
			if len(hdrMap) > 0 {
				entry["headers"] = hdrMap
			}
			servers[name] = entry

			if err := writeTOMLMap(targetPath, doc); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(a.io.Out, "added MCP server %q (%s) in %s\n", name, tr, targetPath)
			return nil
		},
	}

	cmd.Flags().StringVar(&transport, "transport", "", "transport type (stdio|http|sse)")
	cmd.Flags().StringVar(&command, "command", "", "executable command for stdio transport")
	cmd.Flags().StringArrayVar(&cmdArgs, "arg", nil, "repeatable command argument for stdio transport")
	cmd.Flags().StringVar(&urlStr, "url", "", "endpoint URL for http/sse transport")
	cmd.Flags().StringArrayVar(&envPairs, "env", nil, "repeatable KEY=VALUE environment pair (use {env:VAR} for secrets)")
	cmd.Flags().StringArrayVar(&hdrPairs, "header", nil, "repeatable KEY=VALUE HTTP header (use {env:VAR} for secrets)")
	cmd.Flags().StringVar(&scope, "scope", "project", "config scope (user|project|local)")
	return cmd
}

func (a *cliApp) newMCPRemoveCmd() *cobra.Command {
	var scope string

	cmd := &cobra.Command{
		Use:               "remove <name>",
		Short:             "Remove an MCP server from user, project, or local config scope",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeMCPServers,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			targetPath, err := a.resolveConfigScopePath(scope)
			if err != nil {
				return err
			}
			doc, err := readTOMLMap(targetPath)
			if err != nil {
				return err
			}
			mcpSection, ok := doc["mcp"].(map[string]any)
			if !ok {
				return fmt.Errorf("MCP server %q not found in %s", name, targetPath)
			}
			servers, ok := mcpSection["servers"].(map[string]any)
			if !ok {
				return fmt.Errorf("MCP server %q not found in %s", name, targetPath)
			}
			if _, exists := servers[name]; !exists {
				return fmt.Errorf("MCP server %q not found in %s", name, targetPath)
			}
			delete(servers, name)
			if err := writeTOMLMap(targetPath, doc); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(a.io.Out, "removed MCP server %q from %s\n", name, targetPath)
			return nil
		},
	}

	cmd.Flags().StringVar(&scope, "scope", "project", "config scope (user|project|local)")
	return cmd
}

func (a *cliApp) newMCPGetCmd() *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:               "get <name>",
		Aliases:           []string{"inspect"},
		Short:             "Inspect an MCP server configuration (alias: inspect)",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeMCPServers,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			rc, err := a.resolveContext(false)
			if err != nil {
				return err
			}
			srv, ok := rc.Config.MCP.Servers[name]
			if !ok {
				return fmt.Errorf("MCP server %q not found", name)
			}
			if asJSON || a.flags.JSON {
				return a.writeJSONOut(map[string]any{
					"name":   name,
					"config": srv,
				})
			}
			enabled := srv.Enabled == nil || *srv.Enabled
			_, _ = fmt.Fprintf(a.io.Out, "Name:      %s\n", name)
			_, _ = fmt.Fprintf(a.io.Out, "Transport: %s\n", srv.Transport)
			_, _ = fmt.Fprintf(a.io.Out, "Enabled:   %v\n", enabled)
			if srv.Command != "" {
				_, _ = fmt.Fprintf(a.io.Out, "Command:   %s %s\n", srv.Command, strings.Join(srv.Args, " "))
			}
			if srv.URL != "" {
				_, _ = fmt.Fprintf(a.io.Out, "URL:       %s\n", srv.URL)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func (a *cliApp) newMCPTestCmd() *cobra.Command {
	var (
		timeout time.Duration
		asJSON  bool
	)

	cmd := &cobra.Command{
		Use:               "test <name>",
		Short:             "Execute initialize handshake and tools/list probe against an MCP server",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeMCPServers,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			rc, err := a.resolveContext(false)
			if err != nil {
				return err
			}
			srv, ok := rc.Config.MCP.Servers[name]
			if !ok {
				return fmt.Errorf("MCP server %q not found", name)
			}
			probeCtx, cancel := context.WithTimeout(a.ctx, timeout)
			defer cancel()

			var res MCPTestResult
			if a.deps.MCPTestFunc != nil {
				res, err = a.deps.MCPTestFunc(probeCtx, name, srv)
			} else {
				res, err = a.probeMCPServer(probeCtx, name, srv)
			}

			if asJSON || a.flags.JSON {
				if err != nil && res.Error == "" {
					res.Error = err.Error()
				}
				if wErr := a.writeJSONOut(res); wErr != nil {
					return wErr
				}
				return err
			}
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(a.io.Out, "MCP server %q: OK (protocol=%s, tools=%d, latency=%dms)\n",
				res.Name, res.ProtocolVersion, res.ToolCount, res.LatencyMS)
			return nil
		},
	}

	cmd.Flags().DurationVar(&timeout, "timeout", 5*time.Second, "handshake probe timeout")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func (a *cliApp) probeMCPServer(ctx context.Context, name string, srv config.MCPServerConfig) (MCPTestResult, error) {
	tr := srv.Transport
	if tr == "" {
		if srv.URL != "" {
			tr = "http"
		} else {
			tr = "stdio"
		}
	}
	res := MCPTestResult{Name: name, Transport: tr}
	start := time.Now()

	mgr := mcp.NewClientManager(mcp.ClientManagerConfig{
		Redactor: a.red,
		Headless: true,
	})
	defer func() { _ = mgr.Close() }()

	mc, err := mgr.Connect(ctx, mcp.ServerConfig{
		Name:      name,
		Transport: tr,
		Command:   srv.Command,
		Args:      srv.Args,
		URL:       srv.URL,
		Env:       srv.Env,
		Headers:   srv.Headers,
		Timeout:   3 * time.Second,
	})
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		return res, err
	}
	res.Connected = true
	res.ProtocolVersion = mc.ProtocolVersion()
	res.ToolCount = len(mc.ToolSpecs())
	return res, nil
}

func (a *cliApp) newMCPLoginCmd() *cobra.Command {
	var (
		resource    string
		clientID    string
		scopes      []string
		redirectURI string
		asJSON      bool
	)

	cmd := &cobra.Command{
		Use:               "login <name>",
		Aliases:           []string{"auth"},
		Short:             "Authenticate against a remote MCP server via OAuth 2.1 + PKCE S256 (alias: auth)",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeMCPServers,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			rc, err := a.resolveContext(false)
			if err != nil {
				return err
			}
			srv, ok := rc.Config.MCP.Servers[name]
			if !ok {
				return fmt.Errorf("MCP server %q not found", name)
			}
			store, storePath, err := a.mcpTokenStore()
			if err != nil {
				return err
			}

			var tok mcp.OAuthToken
			if a.deps.MCPOAuthFunc != nil {
				tok, err = a.deps.MCPOAuthFunc(a.ctx, name, srv, store)
				if err != nil {
					return err
				}
				if saveErr := store.Save(name, tok); saveErr != nil {
					return saveErr
				}
			} else {
				if strings.TrimSpace(srv.URL) == "" {
					return usageError("MCP server %q has no remote URL for OAuth 2.1 login", name)
				}
				resURI := strings.TrimSpace(resource)
				if resURI == "" {
					resURI = srv.URL
				}
				pol := mcp.BuildNetguardPolicy(name, nil, nil)
				oauthClient, oErr := mcp.NewOAuthClient(name, srv.URL, mcp.OAuthConfig{
					Resource:    resURI,
					ClientID:    clientID,
					Scopes:      scopes,
					RedirectURI: redirectURI,
					TokenStore:  store,
				}, pol, nil)
				if oErr != nil {
					return oErr
				}
				tok, err = oauthClient.AcquireTokenPKCE(a.ctx, nil)
				if err != nil {
					return err
				}
			}

			if tok.AccessToken != "" {
				a.red.RegisterLiteral("mcp_oauth_access_token", tok.AccessToken)
			}
			if tok.RefreshToken != "" {
				a.red.RegisterLiteral("mcp_oauth_refresh_token", tok.RefreshToken)
			}

			if asJSON || a.flags.JSON {
				return a.writeJSONOut(map[string]any{
					"server":      name,
					"resource":    tok.Resource,
					"scope":       tok.Scope,
					"expires_at":  tok.ExpiresAt,
					"token_store": storePath,
					"stored":      true,
				})
			}
			_, _ = fmt.Fprintf(a.io.Out, "authenticated MCP server %q (token stored in 0600 %s)\n", name, storePath)
			return nil
		},
	}

	cmd.Flags().StringVar(&resource, "resource", "", "RFC 8707 protected resource URI override")
	cmd.Flags().StringVar(&clientID, "client-id", "", "OAuth 2.1 client_id")
	cmd.Flags().StringSliceVar(&scopes, "oauth-scope", nil, "requested OAuth scopes")
	cmd.Flags().StringVar(&redirectURI, "redirect-uri", "", "OAuth redirect URI")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON summary (redacted)")
	return cmd
}

func (a *cliApp) newMCPLogoutCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:               "logout <name>",
		Short:             "Remove stored OAuth 2.1 tokens for an MCP server",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeMCPServers,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			store, _, err := a.mcpTokenStore()
			if err != nil {
				return err
			}
			if err := store.Delete(name); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(a.io.Out, "logged out MCP server %q\n", name)
			return nil
		},
	}
	return cmd
}

func (a *cliApp) newMCPEnableCmd() *cobra.Command {
	return a.newMCPSetEnabledCmd("enable", true)
}

func (a *cliApp) newMCPDisableCmd() *cobra.Command {
	return a.newMCPSetEnabledCmd("disable", false)
}

func (a *cliApp) newMCPSetEnabledCmd(verb string, enabled bool) *cobra.Command {
	var scope string

	cmd := &cobra.Command{
		Use:               verb + " <name>",
		Short:             fmt.Sprintf("%s a configured MCP server in target scope", strings.ToUpper(verb[:1])+verb[1:]),
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeMCPServers,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			targetPath, err := a.resolveConfigScopePath(scope)
			if err != nil {
				return err
			}
			doc, err := readTOMLMap(targetPath)
			if err != nil {
				return err
			}
			mcpSection, ok := doc["mcp"].(map[string]any)
			if !ok {
				return fmt.Errorf("MCP server %q not found in %s", name, targetPath)
			}
			servers, ok := mcpSection["servers"].(map[string]any)
			if !ok {
				return fmt.Errorf("MCP server %q not found in %s", name, targetPath)
			}
			entry, ok := servers[name].(map[string]any)
			if !ok {
				return fmt.Errorf("MCP server %q not found in %s", name, targetPath)
			}
			entry["enabled"] = enabled
			if err := writeTOMLMap(targetPath, doc); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(a.io.Out, "%sd MCP server %q in %s\n", verb, name, targetPath)
			return nil
		},
	}

	cmd.Flags().StringVar(&scope, "scope", "project", "config scope (user|project|local)")
	return cmd
}

func (a *cliApp) newMCPServeCmd() *cobra.Command {
	var (
		useStdio       bool
		httpAddr       string
		insecureNoAuth bool
		authToken      string
	)

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Expose gag as an MCP server over stdio or Streamable HTTP",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if useStdio && strings.TrimSpace(httpAddr) != "" {
				return usageError("--stdio and --http are mutually exclusive")
			}
			if !useStdio && strings.TrimSpace(httpAddr) == "" {
				useStdio = true
			}

			opts := mcp.ServerOptions{
				ListenAddr:     strings.TrimSpace(httpAddr),
				InsecureNoAuth: insecureNoAuth,
				Orchestrator:   mcp.NewMemOrchestrationBackend(!insecureNoAuth),
				Artifacts:      mcp.NewMemArtifactProvider(),
				Redactor:       a.red,
			}
			if strings.TrimSpace(authToken) != "" {
				expected := strings.TrimSpace(authToken)
				opts.Authenticator = func(r *http.Request) (spi.Principal, error) {
					got := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
					if got != expected {
						return spi.Principal{}, errors.New("unauthorized")
					}
					return spi.Principal{Subject: "mcp-client", Roles: []spi.Role{spi.RoleUser}}, nil
				}
			}

			var srv *mcp.Server
			var err error
			if a.deps.MCPServerFactory != nil {
				srv, err = a.deps.MCPServerFactory(opts)
			} else {
				srv, err = mcp.NewServer(opts)
			}
			if err != nil {
				return err
			}
			defer func() { _ = srv.Close() }()

			if useStdio {
				return srv.ServeStdio(a.ctx)
			}
			return srv.ListenAndServeHTTP(a.ctx, strings.TrimSpace(httpAddr))
		},
	}

	cmd.Flags().BoolVar(&useStdio, "stdio", false, "serve MCP over stdio JSON-RPC")
	cmd.Flags().StringVar(&httpAddr, "http", "", "serve Streamable HTTP MCP on listen address (e.g. 127.0.0.1:8090)")
	cmd.Flags().BoolVar(&insecureNoAuth, "insecure-no-auth", false, "allow unauthenticated requests on loopback only")
	cmd.Flags().StringVar(&authToken, "auth-token", "", "bearer token required for HTTP MCP clients")
	return cmd
}

func parseKeyValuePairs(pairs []string) (map[string]string, error) {
	if len(pairs) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(pairs))
	for _, p := range pairs {
		k, v, ok := strings.Cut(p, "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			return nil, usageError("invalid KEY=VALUE pair %q", p)
		}
		out[k] = v
	}
	return out, nil
}
