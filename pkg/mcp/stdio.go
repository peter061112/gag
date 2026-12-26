package mcp

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/peter061112/gag/pkg/security/redactor"
)

const (
	defaultStdioTerminateTimeout = 200 * time.Millisecond
	defaultStderrRingBytes       = 64 * 1024
)

// safeHostEnvKeys defines the minimal non-secret baseline environment keys inherited by
// stdio MCP child processes. All other host environment variables (including API keys,
// tokens, cloud credentials, and passwords) are stripped unless explicitly allowlisted.
var safeHostEnvKeys = map[string]struct{}{
	"PATH":   {},
	"HOME":   {},
	"USER":   {},
	"LANG":   {},
	"LC_ALL": {},
	"TERM":   {},
	"TMPDIR": {},
	"TZ":     {},
}

// SanitizeSubprocessEnv builds a deterministic, secret-stripped environment slice for a
// stdio MCP child process. Host variables outside safeHostEnvKeys are dropped unless
// explicitly listed in allowlist. Explicit overrides are always applied last.
func SanitizeSubprocessEnv(hostEnv []string, allowlist []string, overrides map[string]string) []string {
	allowed := make(map[string]struct{}, len(safeHostEnvKeys)+len(allowlist))
	for k := range safeHostEnvKeys {
		allowed[k] = struct{}{}
	}
	for _, k := range allowlist {
		if trimmed := strings.TrimSpace(k); trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}

	merged := make(map[string]string, len(allowed)+len(overrides))
	for _, entry := range hostEnv {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			continue
		}
		if _, permit := allowed[k]; permit {
			merged[k] = v
		}
	}
	for k, v := range overrides {
		if trimmed := strings.TrimSpace(k); trimmed != "" {
			merged[trimmed] = v
		}
	}

	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+merged[k])
	}
	return out
}

// StderrBuffer is a thread-safe bounded diagnostic ring buffer capturing stdio child stderr
// after mandatory secret redaction.
type StderrBuffer struct {
	mu       sync.Mutex
	maxBytes int
	buf      []byte
	redactor *redactor.Redactor
	onLine   func(line string)
	partial  bytes.Buffer
}

// NewStderrBuffer creates a bounded StderrBuffer.
func NewStderrBuffer(maxBytes int, red *redactor.Redactor, onLine func(string)) *StderrBuffer {
	if maxBytes <= 0 {
		maxBytes = defaultStderrRingBytes
	}
	if red == nil {
		red = redactor.New()
	}
	return &StderrBuffer{
		maxBytes: maxBytes,
		redactor: red,
		onLine:   onLine,
	}
}

// Write redacts p, appends it to the bounded ring buffer, and emits complete lines to onLine.
func (b *StderrBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	redacted, _ := b.redactor.RedactString(string(p))
	raw := []byte(redacted)

	var lines []string
	b.mu.Lock()
	b.buf = append(b.buf, raw...)
	if len(b.buf) > b.maxBytes {
		b.buf = b.buf[len(b.buf)-b.maxBytes:]
	}
	if b.onLine != nil {
		b.partial.Write(raw)
		for {
			data := b.partial.Bytes()
			idx := bytes.IndexByte(data, '\n')
			if idx < 0 {
				break
			}
			line := strings.TrimRight(string(data[:idx]), "\r")
			lines = append(lines, line)
			rest := append([]byte(nil), data[idx+1:]...)
			b.partial.Reset()
			b.partial.Write(rest)
		}
	}
	b.mu.Unlock()

	for _, ln := range lines {
		b.onLine(ln)
	}
	return len(p), nil
}

// String returns the currently retained redacted stderr diagnostics.
func (b *StderrBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// ProcessGroupCommandTransport wraps the official sdkmcp.CommandTransport to enforce:
//   - SysProcAttr{Setpgid: true} process-group isolation,
//   - secret-stripped environment hygiene,
//   - bounded redacted stderr capture,
//   - negative -pgid SIGTERM -> SIGKILL teardown preventing orphan grandchild processes.
type ProcessGroupCommandTransport struct {
	Command          string
	Args             []string
	WorkDir          string
	Env              map[string]string
	EnvAllowlist     []string
	TerminateTimeout time.Duration
	Stderr           *StderrBuffer

	mu   sync.Mutex
	pgid int
	conn *pgidConnection
}

// Connect starts the isolated MCP stdio subprocess via sdkmcp.CommandTransport.
func (t *ProcessGroupCommandTransport) Connect(ctx context.Context) (sdkmcp.Connection, error) {
	if strings.TrimSpace(t.Command) == "" {
		return nil, fmt.Errorf("mcp: stdio command must not be empty")
	}
	cmd := exec.Command(t.Command, t.Args...)
	cmd.Dir = t.WorkDir
	cmd.Env = SanitizeSubprocessEnv(os.Environ(), t.EnvAllowlist, t.Env)
	setProcessGroup(cmd)

	stderrBuf := t.Stderr
	if stderrBuf == nil {
		stderrBuf = NewStderrBuffer(defaultStderrRingBytes, nil, nil)
	}
	cmd.Stderr = stderrBuf

	termTimeout := t.TerminateTimeout
	if termTimeout <= 0 {
		termTimeout = defaultStdioTerminateTimeout
	}

	inner := &sdkmcp.CommandTransport{
		Command:           cmd,
		TerminateDuration: termTimeout,
	}
	conn, err := inner.Connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("mcp: start stdio command %q: %w", t.Command, err)
	}

	pgid := 0
	if cmd.Process != nil {
		pgid = cmd.Process.Pid
	}

	wrapped := &pgidConnection{
		Connection:       conn,
		pgid:             pgid,
		terminateTimeout: termTimeout,
	}
	t.mu.Lock()
	t.pgid = pgid
	t.conn = wrapped
	t.mu.Unlock()
	return wrapped, nil
}

// PGID returns the isolated child process group ID once connected.
func (t *ProcessGroupCommandTransport) PGID() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.pgid
}

// ForceKillProcessGroup immediately sends SIGTERM then SIGKILL to -pgid to break
// hung subprocesses and reap any grandchildren without waiting for stdin EOF.
func (t *ProcessGroupCommandTransport) ForceKillProcessGroup() {
	t.mu.Lock()
	pgid := t.pgid
	conn := t.conn
	t.mu.Unlock()
	if pgid > 0 {
		killProcessGroup(pgid, 50*time.Millisecond)
	}
	if conn != nil {
		_ = conn.Close()
	}
}

type pgidConnection struct {
	sdkmcp.Connection
	pgid             int
	terminateTimeout time.Duration
	closeOnce        sync.Once
	closeErr         error
}

// Close closes the underlying SDK command connection and guarantees full process-group
// cleanup via negative -pgid signaling so zero orphan grandchildren remain.
func (c *pgidConnection) Close() error {
	c.closeOnce.Do(func() {
		done := make(chan error, 1)
		go func() {
			done <- c.Connection.Close()
		}()

		grace := c.terminateTimeout * 2
		if grace < 150*time.Millisecond {
			grace = 150 * time.Millisecond
		}
		select {
		case err := <-done:
			c.closeErr = err
		case <-time.After(grace):
			if c.pgid > 0 {
				killProcessGroup(c.pgid, 50*time.Millisecond)
			}
			select {
			case err := <-done:
				c.closeErr = err
			case <-time.After(250 * time.Millisecond):
			}
		}

		// Always sweep the entire process group (-pgid) so detached grandchildren cannot outlive the leader.
		if c.pgid > 0 {
			killProcessGroup(c.pgid, 30*time.Millisecond)
		}
	})
	return c.closeErr
}
