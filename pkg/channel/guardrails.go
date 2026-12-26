package channel

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
)

// SecurityPolicy governs inbound allowlists, anti-loop filters, 24h binding card validation,
// visibility redaction, outbound test fences (DryRun / Allowlist), and netguard SSRF protection.
type SecurityPolicy struct {
	// AllowFrom is the explicit inbound sender/chat allowlist.
	// Empty or containing "*" fails closed and rejects ALL inbound events.
	AllowFrom []string

	// BotID identifies this bot's own sender ID so self-originated messages are dropped.
	BotID string

	// NotificationChats enumerates one-way notification chat IDs blocked from triggering loops.
	NotificationChats []string

	// BindingCardSecret signs and verifies 24h thread-binding confirmation cards.
	BindingCardSecret string

	// BindingCardTTL sets the maximum lifetime for binding cards (default 24h).
	BindingCardTTL time.Duration

	// DryRun prevents all real outbound network/adapter calls and records scrubbed payloads instead.
	DryRun bool

	// OutboundAllowlist is the explicit outbound target/host allowlist.
	// Empty or containing "*" fails closed and blocks ALL outbound deliveries (unless DryRun is true).
	OutboundAllowlist []string

	// RestrictedSummary overrides the default safe placeholder text for VisibilityRestricted sessions.
	RestrictedSummary string

	// Netguard governs outbound callback URL validation and Dial-level SSRF protection.
	Netguard netguard.Policy

	// Redactor scrubs secrets from all outbound payloads, dry-run logs, checkpoints, and reports.
	Redactor *redactor.Redactor

	// Clock overrides time.Now for deterministic testing.
	Clock func() time.Time
}

func (p SecurityPolicy) now() time.Time {
	if p.Clock != nil {
		return p.Clock().UTC()
	}
	return time.Now().UTC()
}

func (p SecurityPolicy) effectiveRedactor() *redactor.Redactor {
	if p.Redactor != nil {
		return p.Redactor
	}
	return redactor.New()
}

func (p SecurityPolicy) effectiveCardTTL() time.Duration {
	if p.BindingCardTTL > 0 {
		return p.BindingCardTTL
	}
	return DefaultBindingCardTTL
}

func (p SecurityPolicy) effectiveRestrictedSummary() string {
	if s := strings.TrimSpace(p.RestrictedSummary); s != "" {
		return s
	}
	return DefaultRestrictedSummary
}

func hasWildcardOrEmpty(list []string) bool {
	if len(list) == 0 {
		return true
	}
	validCount := 0
	for _, entry := range list {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "*" {
			return true
		}
		if trimmed != "" {
			validCount++
		}
	}
	return validCount == 0
}

func matchesExplicitList(candidates []string, list []string) bool {
	for _, entry := range list {
		normEntry := strings.TrimSpace(entry)
		if normEntry == "" || normEntry == "*" {
			continue
		}
		for _, cand := range candidates {
			if strings.TrimSpace(cand) != "" && strings.EqualFold(strings.TrimSpace(cand), normEntry) {
				return true
			}
		}
	}
	return false
}

// ValidateInbound enforces fail-closed allow_from, anti-loop (self-bot & notification chats),
// and 24h binding card expiration checks.
func (p SecurityPolicy) ValidateInbound(ev InboundEvent) error {
	// 1. Fail-closed allow_from check (empty or wildcard "*" rejects everything).
	if hasWildcardOrEmpty(p.AllowFrom) {
		return ErrAllowlistFailClosed
	}

	// 2. Anti-loop: self-bot or bot sender type.
	if strings.EqualFold(strings.TrimSpace(ev.SenderType), "bot") {
		return ErrSelfBotLoop
	}
	if p.BotID != "" && strings.TrimSpace(ev.SenderID) == strings.TrimSpace(p.BotID) {
		return ErrSelfBotLoop
	}

	// 3. Anti-loop: notification-only chat.
	if ev.IsNotificationGroup {
		return ErrNotificationGroupBlocked
	}
	if ev.ChatID != "" && matchesExplicitList([]string{ev.ChatID}, p.NotificationChats) {
		return ErrNotificationGroupBlocked
	}

	// 4. Explicit sender/chat allowlist match.
	if !matchesExplicitList([]string{ev.SenderID, ev.ChatID}, p.AllowFrom) {
		return fmt.Errorf("%w: sender=%q chat=%q", ErrSenderNotAllowed, ev.SenderID, ev.ChatID)
	}

	// 5. Optional 24h binding card validation.
	if ev.BindingCard != nil {
		if err := p.VerifyBindingCard(*ev.BindingCard); err != nil {
			return err
		}
	}

	return nil
}

// IssueBindingCard mints an HMAC-signed thread-binding confirmation card valid for BindingCardTTL (default 24h).
func (p SecurityPolicy) IssueBindingCard(cardID, channel, chatID, threadID, repoPath string) BindingCard {
	now := p.now()
	ttl := p.effectiveCardTTL()
	card := BindingCard{
		CardID:    strings.TrimSpace(cardID),
		Channel:   strings.TrimSpace(channel),
		ChatID:    strings.TrimSpace(chatID),
		ThreadID:  strings.TrimSpace(threadID),
		RepoPath:  strings.TrimSpace(repoPath),
		IssuedAt:  now,
		ExpiresAt: now.Add(ttl),
	}
	card.Signature = computeBindingCardMAC(p.BindingCardSecret, card)
	return card
}

// VerifyBindingCard checks signature (when BindingCardSecret is set) and enforces the 24h TTL window.
func (p SecurityPolicy) VerifyBindingCard(card BindingCard) error {
	now := p.now()
	ttl := p.effectiveCardTTL()
	if card.IssuedAt.IsZero() || card.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: missing card timestamps", ErrBindingCardExpired)
	}
	if card.ExpiresAt.Before(card.IssuedAt) {
		return fmt.Errorf("%w: expires_at precedes issued_at", ErrBindingCardExpired)
	}
	if card.ExpiresAt.Sub(card.IssuedAt) > ttl {
		return fmt.Errorf("%w: card lifetime exceeds maximum %s", ErrBindingCardExpired, ttl)
	}
	if now.After(card.ExpiresAt) || now.Sub(card.IssuedAt) > ttl {
		return fmt.Errorf("%w: card expired at %s", ErrBindingCardExpired, card.ExpiresAt.Format(time.RFC3339))
	}
	if p.BindingCardSecret != "" {
		expected := computeBindingCardMAC(p.BindingCardSecret, card)
		if subtle.ConstantTimeCompare([]byte(expected), []byte(card.Signature)) != 1 {
			return fmt.Errorf("%w: invalid card signature", ErrBindingCardExpired)
		}
	}
	return nil
}

func computeBindingCardMAC(secret string, card BindingCard) string {
	if secret == "" {
		return ""
	}
	mac := hmac.New(sha256.New, []byte(secret))
	payload := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%d",
		card.CardID, card.Channel, card.ChatID, card.ThreadID, card.RepoPath,
		card.IssuedAt.UTC().Unix(), card.ExpiresAt.UTC().Unix(),
	)
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

// PrepareOutbound applies VisibilityRestricted placeholder enforcement and pkg/security/redactor scrubbing.
func (p SecurityPolicy) PrepareOutbound(msg OutboundMessage) OutboundMessage {
	out := msg
	if msg.Headers != nil {
		out.Headers = make(map[string]string, len(msg.Headers))
		for k, v := range msg.Headers {
			out.Headers[k] = v
		}
	}
	if msg.Metadata != nil {
		out.Metadata = make(map[string]string, len(msg.Metadata))
		for k, v := range msg.Metadata {
			out.Metadata[k] = v
		}
	}

	if out.Visibility == spi.VisibilityRestricted {
		out.Text = p.effectiveRestrictedSummary()
		if out.Metadata != nil {
			// Strip potentially sensitive freeform metadata while preserving safe structural tags.
			clean := make(map[string]string, 2)
			if sid, ok := out.Metadata["session_id"]; ok {
				clean["session_id"] = sid
			}
			clean["visibility"] = string(spi.VisibilityRestricted)
			out.Metadata = clean
		}
		return out
	}

	red := p.effectiveRedactor()
	out.Text, _ = red.RedactString(out.Text)
	for k, v := range out.Metadata {
		out.Metadata[k], _ = red.RedactString(v)
	}
	return out
}

// ValidateOutbound checks explicit outbound allowlist (fail-closed on empty/wildcard) and netguard URL policy.
func (p SecurityPolicy) ValidateOutbound(msg OutboundMessage) error {
	if hasWildcardOrEmpty(p.OutboundAllowlist) {
		return ErrOutboundAllowlistEmpty
	}

	var candidates []string
	if strings.TrimSpace(msg.Target) != "" {
		candidates = append(candidates, msg.Target)
	}
	if strings.TrimSpace(msg.CallbackURL) != "" {
		if err := p.Netguard.ValidateURL(msg.CallbackURL); err != nil {
			return err
		}
		if u, err := url.Parse(msg.CallbackURL); err == nil && u.Hostname() != "" {
			candidates = append(candidates, u.Hostname(), u.Host)
		}
	}

	if !matchesExplicitList(candidates, p.OutboundAllowlist) {
		return fmt.Errorf("%w: target=%q callback=%q", ErrOutboundTargetNotAllowed, msg.Target, redactor.SanitizeURL(msg.CallbackURL))
	}
	return nil
}

// SignWebhook computes a canonical HMAC-SHA256 signature header ("sha256=<hex>") and Unix timestamp
// header string over "<unix_ts>.<body>".
func SignWebhook(secret string, ts time.Time, body []byte) (sigHeader string, tsHeader string) {
	tsStr := strconv.FormatInt(ts.UTC().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsStr))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil)), tsStr
}

// VerifyWebhookSignature validates an HMAC-SHA256 webhook signature using constant-time comparison
// and enforces the timestamp replay window when replayWindow > 0 or timestampHeader is non-empty.
func VerifyWebhookSignature(secret string, body []byte, sigHeader, tsHeader string, now time.Time, replayWindow time.Duration) error {
	if secret == "" {
		return ErrMissingSecret
	}
	sig := strings.TrimSpace(sigHeader)
	if sig == "" {
		return ErrInvalidSignature
	}
	sigHex := strings.TrimPrefix(strings.ToLower(sig), "sha256=")
	providedMAC, err := hex.DecodeString(sigHex)
	if err != nil || len(providedMAC) != sha256.Size {
		return ErrInvalidSignature
	}

	tsRaw := strings.TrimSpace(tsHeader)
	if replayWindow > 0 && tsRaw == "" {
		return ErrReplayWindowExceeded
	}

	var expectedMAC []byte
	if tsRaw != "" {
		ts, parseErr := parseWebhookTimestamp(tsRaw)
		if parseErr != nil {
			return ErrReplayWindowExceeded
		}
		if now.IsZero() {
			now = time.Now().UTC()
		}
		if replayWindow > 0 {
			delta := now.Sub(ts)
			if delta < 0 {
				delta = -delta
			}
			if delta > replayWindow {
				return ErrReplayWindowExceeded
			}
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(tsRaw))
		mac.Write([]byte("."))
		mac.Write(body)
		expectedMAC = mac.Sum(nil)
	} else {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		expectedMAC = mac.Sum(nil)
	}

	if subtle.ConstantTimeCompare(expectedMAC, providedMAC) != 1 {
		return ErrInvalidSignature
	}
	return nil
}

func parseWebhookTimestamp(raw string) (time.Time, error) {
	if unixSec, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return time.Unix(unixSec, 0).UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, errors.New("invalid timestamp format")
}

// DryRunRecord captures a scrubbed outbound message suppressed by DryRun mode.
type DryRunRecord struct {
	RecordedAt time.Time       `json:"recorded_at"`
	Message    OutboundMessage `json:"message"`
}

// GuardedHTTPOutboundSender delivers outbound callback messages via a netguard-protected http.Client,
// applying SecurityPolicy (VisibilityRestricted, Redactor, DryRun, OutboundAllowlist, SSRF guard).
type GuardedHTTPOutboundSender struct {
	Policy   SecurityPolicy
	Client   *http.Client
	Fallback OutboundSender

	mu      sync.Mutex
	dryRuns []DryRunRecord
}

// NewGuardedHTTPOutboundSender constructs an OutboundSender backed by netguard.NewHTTPClient.
func NewGuardedHTTPOutboundSender(policy SecurityPolicy, timeout time.Duration, fallback OutboundSender) *GuardedHTTPOutboundSender {
	if policy.Netguard.Consumer == "" {
		policy.Netguard.Consumer = "channel_outbound"
	}
	return &GuardedHTTPOutboundSender{
		Policy:   policy,
		Client:   netguard.NewHTTPClient(policy.Netguard, timeout),
		Fallback: fallback,
	}
}

// DryRunRecords returns a defensive snapshot of messages intercepted while Policy.DryRun is true.
func (s *GuardedHTTPOutboundSender) DryRunRecords() []DryRunRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]DryRunRecord, len(s.dryRuns))
	copy(out, s.dryRuns)
	return out
}

// Deliver enforces scrubbing, visibility restriction, DryRun fence, outbound allowlist, and netguard SSRF.
func (s *GuardedHTTPOutboundSender) Deliver(ctx context.Context, msg OutboundMessage) error {
	prepared := s.Policy.PrepareOutbound(msg)

	if s.Policy.DryRun {
		// Still validate callback SSRF even in DryRun so misconfigured internal targets surface cleanly if callback URL is malicious.
		if strings.TrimSpace(prepared.CallbackURL) != "" {
			if err := s.Policy.Netguard.ValidateURL(prepared.CallbackURL); err != nil {
				return err
			}
		}
		s.mu.Lock()
		s.dryRuns = append(s.dryRuns, DryRunRecord{
			RecordedAt: s.Policy.now(),
			Message:    prepared,
		})
		s.mu.Unlock()
		return nil
	}

	if err := s.Policy.ValidateOutbound(prepared); err != nil {
		return err
	}

	if strings.TrimSpace(prepared.CallbackURL) != "" {
		payload, err := json.Marshal(prepared)
		if err != nil {
			return fmt.Errorf("channel: marshal outbound callback: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, prepared.CallbackURL, bytes.NewReader(payload))
		if err != nil {
			return fmt.Errorf("channel: build outbound request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range prepared.Headers {
			req.Header.Set(k, v)
		}
		resp, err := s.Client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("channel: outbound webhook returned HTTP %d", resp.StatusCode)
		}
		return nil
	}

	if s.Fallback != nil {
		return s.Fallback.Deliver(ctx, prepared)
	}
	return nil
}

// IsPermanentOutboundError reports whether an outbound delivery error is a security/policy denial
// that must NOT be retried and should immediately transition to DLQ.
func IsPermanentOutboundError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, netguard.ErrSSRFBlocked) ||
		errors.Is(err, ErrOutboundTargetNotAllowed) ||
		errors.Is(err, ErrOutboundAllowlistEmpty)
}
