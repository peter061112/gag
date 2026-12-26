package auth

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
)

// CredentialSource identifies where an active credential came from.
type CredentialSource string

const (
	SourceTokenStdin      CredentialSource = "token-stdin"
	SourceEnvGAGAPIKey    CredentialSource = "env:GAG_API_KEY"
	SourceEnvOpenAIKey    CredentialSource = "env:OPENAI_API_KEY"
	SourceEnvAnthropicKey CredentialSource = "env:ANTHROPIC_API_KEY"
	SourceDeviceLogin     CredentialSource = "device-login"
	SourceNone            CredentialSource = "none"
)

// CredentialResolveOptions configures non-interactive token override resolution.
type CredentialResolveOptions struct {
	TokenStdin      io.Reader         // reads single line from stdin when non-nil
	TokenStdinValue string            // pre-read stdin token value (alternative to TokenStdin)
	Env             map[string]string // optional env map override (defaults to os.LookupEnv)
	Store           CredentialStore   // fallback multi-origin auth.json store
	ForInference    bool              // true prefers RelayAPIKey; false prefers AccessToken
}

// ResolvedCredential holds the effective token and its source without mutating stored auth.json.
type ResolvedCredential struct {
	Token            string
	Source           CredentialSource
	Origin           string
	ReadOnlyOverride bool
}

// ReadTokenFromStdin reads a single line token from r and trims trailing CR/LF.
func ReadTokenFromStdin(r io.Reader) (string, error) {
	if r == nil {
		return "", errors.New("auth: nil stdin reader")
	}
	reader := bufio.NewReader(r)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read token from stdin: %w", err)
	}
	tok := strings.TrimSpace(strings.TrimRight(line, "\r\n"))
	if tok == "" {
		return "", fmt.Errorf("%w: empty token from stdin", ErrNoCredential)
	}
	return tok, nil
}

// ResolveCredential resolves the active credential strictly following FUN-104 §2.2(4) precedence:
// --token-stdin > GAG_API_KEY > OPENAI_API_KEY > ANTHROPIC_API_KEY > stored auth.json origin slot.
// Non-interactive overrides NEVER mutate stored auth.json.
func ResolveCredential(baseURL string, opts CredentialResolveOptions) (ResolvedCredential, error) {
	origin := ""
	if strings.TrimSpace(baseURL) != "" {
		var err error
		origin, err = CanonicalOrigin(baseURL)
		if err != nil {
			return ResolvedCredential{}, err
		}
	}

	// 1. --token-stdin (highest precedence, never mutates auth.json).
	if strings.TrimSpace(opts.TokenStdinValue) != "" {
		return ResolvedCredential{
			Token:            strings.TrimSpace(opts.TokenStdinValue),
			Source:           SourceTokenStdin,
			Origin:           origin,
			ReadOnlyOverride: true,
		}, nil
	}
	if opts.TokenStdin != nil {
		tok, err := ReadTokenFromStdin(opts.TokenStdin)
		if err != nil {
			return ResolvedCredential{}, err
		}
		return ResolvedCredential{
			Token:            tok,
			Source:           SourceTokenStdin,
			Origin:           origin,
			ReadOnlyOverride: true,
		}, nil
	}

	lookup := os.LookupEnv
	if opts.Env != nil {
		lookup = func(k string) (string, bool) {
			v, ok := opts.Env[k]
			return v, ok
		}
	}

	// 2. GAG_API_KEY > OPENAI_API_KEY > ANTHROPIC_API_KEY.
	envOrder := []struct {
		key string
		src CredentialSource
	}{
		{"GAG_API_KEY", SourceEnvGAGAPIKey},
		{"OPENAI_API_KEY", SourceEnvOpenAIKey},
		{"ANTHROPIC_API_KEY", SourceEnvAnthropicKey},
	}
	for _, item := range envOrder {
		if v, ok := lookup(item.key); ok && strings.TrimSpace(v) != "" {
			return ResolvedCredential{
				Token:            strings.TrimSpace(v),
				Source:           item.src,
				Origin:           origin,
				ReadOnlyOverride: true,
			}, nil
		}
	}

	// 3. Stored multi-origin auth.json slot.
	if opts.Store != nil && origin != "" {
		cred, err := opts.Store.Get(origin)
		if err != nil {
			return ResolvedCredential{}, err
		}
		if cred != nil {
			tok := cred.AccessToken
			if opts.ForInference {
				if cred.RelayAPIKey != "" {
					tok = cred.RelayAPIKey
				}
			} else if tok == "" {
				tok = cred.RelayAPIKey
			}
			if tok != "" {
				return ResolvedCredential{
					Token:            tok,
					Source:           SourceDeviceLogin,
					Origin:           origin,
					ReadOnlyOverride: false,
				}, nil
			}
		}
	}

	return ResolvedCredential{Source: SourceNone, Origin: origin}, ErrNoCredential
}

// NeedsRefresh reports whether cred's access_token is within the clock-skew refresh buffer (default 30s).
func (c *DeviceLoginClient) NeedsRefresh(cred *OriginCredential) bool {
	if cred == nil || cred.AccessExpiresAt.IsZero() {
		return false
	}
	buf := c.RefreshBuffer
	if buf <= 0 {
		buf = defaultRefreshBuffer
	}
	return !c.now().Add(buf).Before(cred.AccessExpiresAt)
}

// RefreshSession silently refreshes the stored session for baseURL using its refresh cookie
// and exact Origin header. Concurrent calls for the same origin are deduplicated into a
// singleflight HTTP request. Rotates RefreshCookie when Set-Cookie is returned and strictly
// preserves existing RelayAPIKey.
func (c *DeviceLoginClient) RefreshSession(ctx context.Context, baseURL string) (*OriginCredential, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	origin, httpClient, err := c.prepareClient(baseURL)
	if err != nil {
		return nil, err
	}
	if c.Store == nil {
		return nil, ErrNoCredential
	}

	// Per-origin singleflight deduplication.
	c.refreshMu.Lock()
	if c.refreshFlights == nil {
		c.refreshFlights = make(map[string]*refreshFlight)
	}
	if existing, inFlight := c.refreshFlights[origin]; inFlight {
		c.refreshMu.Unlock()
		select {
		case <-existing.done:
			if existing.err != nil {
				return nil, existing.err
			}
			return existing.cred.Clone(), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	flight := &refreshFlight{done: make(chan struct{})}
	c.refreshFlights[origin] = flight
	c.refreshMu.Unlock()

	cred, refreshErr := c.executeRefresh(ctx, origin, httpClient)

	flight.cred = cred
	flight.err = refreshErr
	close(flight.done)

	c.refreshMu.Lock()
	delete(c.refreshFlights, origin)
	c.refreshMu.Unlock()

	if refreshErr != nil {
		return nil, refreshErr
	}
	return cred.Clone(), nil
}

func (c *DeviceLoginClient) executeRefresh(ctx context.Context, origin string, httpClient *http.Client) (*OriginCredential, error) {
	stored, err := c.Store.Get(origin)
	if err != nil {
		return nil, err
	}
	if stored == nil || strings.TrimSpace(stored.RefreshCookie) == "" {
		return nil, &AuthError{
			ExitCode: ExitCodeAuthFailed,
			Code:     "missing_refresh_cookie",
			Message:  "no refresh cookie stored for origin; please re-run login",
			Err:      ErrRefreshFailed,
		}
	}
	c.redactor().RegisterLiteral("refresh_cookie", stored.RefreshCookie)
	if stored.AccessToken != "" {
		c.redactor().RegisterLiteral("access_token", stored.AccessToken)
	}
	if stored.RelayAPIKey != "" {
		c.redactor().RegisterLiteral("relay_api_key", stored.RelayAPIKey)
	}

	ctx, span := c.startTrace(ctx, "auth.refresh")
	defer span.End()

	ep := c.Endpoints.withDefaults()
	refreshURL := origin + ep.Refresh
	hdrs := http.Header{
		"Cookie": []string{stored.RefreshCookie},
		"Origin": []string{origin},
	}

	body, resp, err := c.doRequest(ctx, span, httpClient, http.MethodPost, refreshURL, []byte("{}"), hdrs)
	if err != nil {
		attr := ClassifyAndRecord(ctx, UpstreamErrorInput{Err: err, TargetURL: refreshURL}, c.Metrics, c.AuditSink, c.redactor())
		c.recordAudit(ctx, "auth.refresh.failed", fmt.Sprintf("origin=%s layer=%s", origin, attr.Layer), ExitCodeAuthFailed, false)
		return nil, &AuthError{
			ExitCode:    ExitCodeAuthFailed,
			Code:        "refresh_failed",
			Message:     attr.Summary,
			Attribution: &attr,
			Err:         fmt.Errorf("%w: %v", ErrRefreshFailed, err),
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		attr := ClassifyAndRecord(ctx, UpstreamErrorInput{
			StatusCode: resp.StatusCode,
			Headers:    resp.Header,
			Body:       body,
			TargetURL:  refreshURL,
		}, c.Metrics, c.AuditSink, c.redactor())
		c.recordAudit(ctx, "auth.refresh.failed", fmt.Sprintf("origin=%s status=%d layer=%s", origin, resp.StatusCode, attr.Layer), ExitCodeAuthFailed, false)
		return nil, &AuthError{
			ExitCode:    ExitCodeAuthFailed,
			Code:        "refresh_failed",
			Message:     attr.Summary,
			Attribution: &attr,
			Err:         ErrRefreshFailed,
		}
	}

	parsed, err := decodeDeviceTokenResponse(body)
	if err != nil {
		return nil, fmt.Errorf("%w: decode refresh response: %v", ErrRefreshFailed, err)
	}
	if parsed.Success != nil && !*parsed.Success {
		msg := firstNonEmpty(parsed.Message, parsed.ErrorDescription, parsed.ErrorCode, parsed.Error, "gateway rejected session refresh")
		return nil, &AuthError{
			ExitCode: ExitCodeAuthFailed,
			Code:     firstNonEmpty(parsed.ErrorCode, parsed.Error, "refresh_failed"),
			Message:  msg,
			Err:      ErrRefreshFailed,
		}
	}
	if strings.TrimSpace(parsed.AccessToken) == "" {
		return nil, fmt.Errorf("%w: empty access_token in refresh response", ErrRefreshFailed)
	}
	c.redactor().RegisterLiteral("access_token", parsed.AccessToken)

	updated := stored.Clone()
	updated.AccessToken = parsed.AccessToken
	if ts := parseAccessExpiresAt(parsed.AccessExpiresAt, parsed.ExpiresIn, c.now()); !ts.IsZero() {
		updated.AccessExpiresAt = ts
	}
	if parsed.User != nil {
		updated.User = parsed.User
	}
	// Atomically rotate refresh cookie if gateway issued a new Set-Cookie.
	if rotatedCookie := extractRefreshCookie(resp.Header); rotatedCookie != "" {
		c.redactor().RegisterLiteral("refresh_cookie", rotatedCookie)
		updated.RefreshCookie = rotatedCookie
	}
	// Invariant: NEVER modify or invalidate existing RelayAPIKey during session refresh.
	updated.RelayAPIKey = stored.RelayAPIKey
	updated.UpdatedAt = c.now()

	if err := c.Store.Set(origin, updated); err != nil {
		return nil, fmt.Errorf("persist refreshed credential: %w", err)
	}
	c.recordAudit(ctx, "auth.refresh.success", fmt.Sprintf("origin=%s", origin), 0, false)
	return updated, nil
}

// EnsureAccessToken returns an active stored credential for baseURL, silently refreshing
// when within the 30s clock-skew buffer.
func (c *DeviceLoginClient) EnsureAccessToken(ctx context.Context, baseURL string) (*OriginCredential, bool, error) {
	origin, err := CanonicalOrigin(baseURL)
	if err != nil {
		return nil, false, err
	}
	if c.Store == nil {
		return nil, false, ErrNoCredential
	}
	cred, err := c.Store.Get(origin)
	if err != nil {
		return nil, false, err
	}
	if cred == nil {
		return nil, false, ErrNoCredential
	}
	if c.NeedsRefresh(cred) && strings.TrimSpace(cred.RefreshCookie) != "" {
		refreshed, err := c.RefreshSession(ctx, origin)
		if err != nil {
			return nil, false, err
		}
		return refreshed, true, nil
	}
	return cred, false, nil
}

// WhoamiResult summarizes authenticated identity and available models without exposing plaintext tokens.
type WhoamiResult struct {
	Origin           string           `json:"origin"`
	User             *UserInfo        `json:"user,omitempty"`
	CredentialSource CredentialSource `json:"credential_source"`
	TokenExpiresAt   time.Time        `json:"token_expires_at,omitempty"`
	TokenRemaining   time.Duration    `json:"token_remaining,omitempty"`
	AvailableModels  []string         `json:"available_models,omitempty"`
	Refreshed        bool             `json:"refreshed,omitempty"`
}

// Format renders a human-readable summary guaranteed to never contain plaintext tokens.
func (w WhoamiResult) Format() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Origin: %s\n", w.Origin)
	if w.User != nil && w.User.Username != "" {
		fmt.Fprintf(&b, "User: %s\n", w.User.Username)
	}
	fmt.Fprintf(&b, "Credential Source: %s\n", w.CredentialSource)
	if !w.TokenExpiresAt.IsZero() {
		fmt.Fprintf(&b, "Token Remaining: %s\n", w.TokenRemaining.Truncate(time.Second))
	}
	fmt.Fprintf(&b, "Available Models: %d\n", len(w.AvailableModels))
	return b.String()
}

// Whoami inspects current identity via GET /api/user/self and GET /api/user/self/available-models,
// automatically refreshing expiring or 401-rejected device sessions.
func (c *DeviceLoginClient) Whoami(ctx context.Context, baseURL string, overrideOpts CredentialResolveOptions) (*WhoamiResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	origin, httpClient, err := c.prepareClient(baseURL)
	if err != nil {
		return nil, err
	}

	ctx, span := c.startTrace(ctx, "auth.whoami")
	defer span.End()

	overrideOpts.Store = nil
	resCred, overrideErr := ResolveCredential(origin, overrideOpts)

	var (
		bearerToken string
		credSource  CredentialSource
		expiresAt   time.Time
		refreshed   bool
		canRefresh  bool
	)
	if overrideErr == nil && resCred.Token != "" {
		bearerToken = resCred.Token
		credSource = resCred.Source
		c.redactor().RegisterLiteral("api_key", bearerToken)
	} else {
		cred, didRefresh, err := c.EnsureAccessToken(ctx, origin)
		if err != nil {
			return nil, err
		}
		bearerToken = cred.AccessToken
		if bearerToken == "" {
			bearerToken = cred.RelayAPIKey
		}
		credSource = SourceDeviceLogin
		expiresAt = cred.AccessExpiresAt
		refreshed = didRefresh
		canRefresh = strings.TrimSpace(cred.RefreshCookie) != ""
		if bearerToken != "" {
			c.redactor().RegisterLiteral("access_token", bearerToken)
		}
	}

	ep := c.Endpoints.withDefaults()
	selfURL := origin + ep.UserSelf

	fetchSelf := func(tok string) ([]byte, *http.Response, error) {
		hdr := http.Header{"Authorization": []string{"Bearer " + tok}}
		return c.doRequest(ctx, span, httpClient, http.MethodGet, selfURL, nil, hdr)
	}

	selfBody, selfResp, err := fetchSelf(bearerToken)
	if err != nil {
		attr := ClassifyAndRecord(ctx, UpstreamErrorInput{Err: err, TargetURL: selfURL}, c.Metrics, c.AuditSink, c.redactor())
		return nil, &AuthError{
			ExitCode:    ExitCodeAuthFailed,
			Code:        "whoami_failed",
			Message:     attr.Summary,
			Attribution: &attr,
			Err:         err,
		}
	}
	if selfResp.StatusCode == http.StatusUnauthorized && canRefresh && !refreshed {
		newCred, refErr := c.RefreshSession(ctx, origin)
		if refErr != nil {
			return nil, refErr
		}
		bearerToken = newCred.AccessToken
		expiresAt = newCred.AccessExpiresAt
		refreshed = true
		selfBody, selfResp, err = fetchSelf(bearerToken)
		if err != nil {
			attr := ClassifyAndRecord(ctx, UpstreamErrorInput{Err: err, TargetURL: selfURL}, c.Metrics, c.AuditSink, c.redactor())
			return nil, &AuthError{
				ExitCode:    ExitCodeAuthFailed,
				Code:        "whoami_failed",
				Message:     attr.Summary,
				Attribution: &attr,
				Err:         err,
			}
		}
	}
	if selfResp.StatusCode < 200 || selfResp.StatusCode >= 300 {
		attr := ClassifyAndRecord(ctx, UpstreamErrorInput{
			StatusCode: selfResp.StatusCode,
			Headers:    selfResp.Header,
			Body:       selfBody,
			TargetURL:  selfURL,
		}, c.Metrics, c.AuditSink, c.redactor())
		return nil, &AuthError{
			ExitCode:    ExitCodeAuthFailed,
			Code:        "whoami_failed",
			Message:     attr.Summary,
			Attribution: &attr,
			Err:         ErrUnauthorized,
		}
	}

	user := parseUserSelf(selfBody)

	// Fetch available models list.
	modelsURL := origin + ep.AvailableModels
	modelsBody, modelsResp, err := c.doRequest(ctx, span, httpClient, http.MethodGet, modelsURL, nil, http.Header{
		"Authorization": []string{"Bearer " + bearerToken},
	})
	var models []string
	if err == nil && modelsResp.StatusCode >= 200 && modelsResp.StatusCode < 300 {
		models = parseAvailableModels(modelsBody)
	}

	var remaining time.Duration
	if !expiresAt.IsZero() {
		remaining = expiresAt.Sub(c.now())
		if remaining < 0 {
			remaining = 0
		}
	}

	return &WhoamiResult{
		Origin:           origin,
		User:             user,
		CredentialSource: credSource,
		TokenExpiresAt:   expiresAt,
		TokenRemaining:   remaining,
		AvailableModels:  models,
		Refreshed:        refreshed,
	}, nil
}

// LogoutResult reports remote revocation status and local slot removal.
type LogoutResult struct {
	Origin        string `json:"origin"`
	RemoteRevoked bool   `json:"remote_revoked"`
	RemoteError   string `json:"remote_error,omitempty"`
	LocalCleared  bool   `json:"local_cleared"`
}

// Logout attempts best-effort remote session revocation (POST /api/user/auth/logout) and
// unconditionally clears ONLY the targeted origin slot from the local 0600 credential store.
func (c *DeviceLoginClient) Logout(ctx context.Context, baseURL string) (*LogoutResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	origin, httpClient, err := c.prepareClient(baseURL)
	if err != nil {
		return nil, err
	}

	ctx, span := c.startTrace(ctx, "auth.logout")
	defer span.End()

	res := &LogoutResult{Origin: origin}
	var stored *OriginCredential
	if c.Store != nil {
		stored, _ = c.Store.Get(origin)
	}

	// Best-effort remote session revocation.
	if stored != nil && (stored.AccessToken != "" || stored.RefreshCookie != "") {
		if stored.AccessToken != "" {
			c.redactor().RegisterLiteral("access_token", stored.AccessToken)
		}
		if stored.RefreshCookie != "" {
			c.redactor().RegisterLiteral("refresh_cookie", stored.RefreshCookie)
		}
		ep := c.Endpoints.withDefaults()
		logoutURL := origin + ep.Logout
		hdrs := http.Header{"Origin": []string{origin}}
		if stored.AccessToken != "" {
			hdrs.Set("Authorization", "Bearer "+stored.AccessToken)
		}
		if stored.RefreshCookie != "" {
			hdrs.Set("Cookie", stored.RefreshCookie)
		}
		_, resp, reqErr := c.doRequest(ctx, span, httpClient, http.MethodPost, logoutURL, []byte("{}"), hdrs)
		if reqErr != nil {
			res.RemoteError = redactErrText(c.redactor(), reqErr.Error())
		} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			res.RemoteRevoked = true
		} else {
			res.RemoteError = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
	}

	// Unconditionally delete ONLY the targeted origin locally.
	if c.Store != nil {
		if delErr := c.Store.Delete(origin); delErr != nil {
			return res, fmt.Errorf("clear local credential slot: %w", delErr)
		}
		res.LocalCleared = true
	}

	c.recordAudit(ctx, "auth.logout", fmt.Sprintf("origin=%s remote_revoked=%t local_cleared=%t", origin, res.RemoteRevoked, res.LocalCleared), 0, true)
	return res, nil
}

func parseUserSelf(body []byte) *UserInfo {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil {
		return nil
	}
	src := root
	if data, ok := root["data"].(map[string]any); ok {
		src = data
	} else if u, ok := root["user"].(map[string]any); ok {
		src = u
	}
	info := &UserInfo{}
	if v, ok := src["id"].(string); ok {
		info.ID = v
	} else if f, ok := src["id"].(float64); ok {
		info.ID = fmt.Sprintf("%.0f", f)
	}
	if v, ok := src["username"].(string); ok {
		info.Username = v
	}
	if v, ok := src["display_name"].(string); ok {
		info.DisplayName = v
	}
	if v, ok := src["email"].(string); ok {
		info.Email = v
	}
	if v, ok := src["role"].(string); ok {
		info.Role = v
	} else if f, ok := src["role"].(float64); ok {
		info.Role = fmt.Sprintf("%.0f", f)
	}
	return info
}

func parseAvailableModels(body []byte) []string {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil {
		return nil
	}
	var models []string
	var extractList func(raw any)
	extractList = func(raw any) {
		switch items := raw.(type) {
		case []any:
			for _, it := range items {
				switch v := it.(type) {
				case string:
					if s := strings.TrimSpace(v); s != "" {
						models = append(models, s)
					}
				case map[string]any:
					for _, key := range []string{"model", "id", "name"} {
						if val, ok := v[key].(string); ok && strings.TrimSpace(val) != "" {
							models = append(models, strings.TrimSpace(val))
							break
						}
					}
				}
			}
		case map[string]any:
			if nested, ok := items["items"]; ok {
				extractList(nested)
			} else if nested, ok := items["models"]; ok {
				extractList(nested)
			}
		}
	}
	if d, ok := root["data"]; ok {
		extractList(d)
	}
	if m, ok := root["models"]; ok && len(models) == 0 {
		extractList(m)
	}
	slices.Sort(models)
	return slices.Compact(models)
}
