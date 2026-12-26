package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/peter061112/gag/internal/cli"
	"github.com/peter061112/gag/internal/server"
	"github.com/peter061112/gag/pkg/spi"
)

var (
	exitFunc                  = os.Exit
	defaultStdin    io.Reader = os.Stdin
	defaultStdout   io.Writer = os.Stdout
	defaultStderr   io.Writer = os.Stderr
	notifySignalCtx           = signal.NotifyContext
)

func main() {
	exitFunc(run(os.Args[1:], defaultStdin, defaultStdout, defaultStderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, stop := notifySignalCtx(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runWithContext(ctx, args, stdin, stdout, stderr)
}

func runWithContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	deps := cli.Dependencies{
		ServerRunner: func(runCtx context.Context, opts cli.ServeOptions) error {
			return runServer(runCtx, opts, stderr)
		},
	}
	return cli.Execute(ctx, args, cli.IOStreams{
		In:     stdin,
		Out:    stdout,
		ErrOut: stderr,
	}, deps)
}

func runServer(ctx context.Context, opts cli.ServeOptions, stderr io.Writer) error {
	authCfg := server.AuthConfig{
		AllowAnonymous: opts.InsecureNoAuth,
	}
	if strings.TrimSpace(opts.AuthToken) != "" {
		authCfg.StaticTokens = map[string]spi.Principal{
			opts.AuthToken: {
				Subject:  "admin",
				TenantID: "default",
				Roles:    []spi.Role{spi.RoleGlobalAdmin},
				Scopes:   []string{"*"},
				AuthType: spi.AuthTypeService,
			},
		}
	}
	if opts.EnablePasswordTestLogin ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("GAG_ENABLE_PASSWORD_TEST_LOGIN")), "true") ||
		strings.TrimSpace(os.Getenv("GAG_ENABLE_PASSWORD_TEST_LOGIN")) == "1" {
		authCfg.EnablePasswordTestLogin = true
		if raw := strings.TrimSpace(os.Getenv("GAG_TEST_LOGIN_ACCOUNTS")); raw != "" {
			authCfg.TestLoginUsers = parseTestLoginAccounts(raw)
		}
	}

	srv, err := server.New(server.Config{
		Listen:       opts.Listen,
		MetricsAddr:  opts.MetricsAddr,
		DrainTimeout: opts.DrainTimeout,
		MountPrefix:  opts.MountPrefix,
		DataDir:      opts.StateDir,
		Auth:         authCfg,
	})
	if err != nil {
		return err
	}
	if stderr != nil {
		_, _ = fmt.Fprintf(stderr, "gag serve starting listen=%s metrics=%s\n", opts.Listen, opts.MetricsAddr)
	}
	return srv.Run(ctx)
}

// parseTestLoginAccounts parses "user:pass[,user2:pass2]" for non-prod test login entry.
func parseTestLoginAccounts(raw string) map[string]server.TestLoginAccount {
	out := make(map[string]server.TestLoginAccount)
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		user, pass, ok := strings.Cut(item, ":")
		if !ok || strings.TrimSpace(user) == "" || pass == "" {
			continue
		}
		u := strings.TrimSpace(user)
		out[u] = server.TestLoginAccount{
			Username: u,
			Password: pass,
			Principal: spi.Principal{
				Subject:  u,
				TenantID: "default",
				Roles:    []spi.Role{spi.RoleUser},
				Scopes:   []string{"session:read", "session:write", "approval:decide", "tool:mutate", "share:manage"},
				AuthType: spi.AuthTypeCookie,
			},
		}
	}
	return out
}
