package agmem

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/peter061112/gag/pkg/audit"
	"github.com/peter061112/gag/pkg/security/netguard"
	"github.com/peter061112/gag/pkg/spi"
)

// TruncateRunes truncates s safely on UTF-8 rune boundaries so the result has at most maxRunes runes.
func TruncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || s == "" {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes])
}

// SplitIntoRuneSegments partitions text into ordered UTF-8 safe segments where every
// segment contains strictly <= maxRunes Unicode runes while preserving all content.
func SplitIntoRuneSegments(text string, maxRunes int) []string {
	if maxRunes <= 0 {
		maxRunes = DefaultMaxClosureSegmentRunes
	}
	if text == "" {
		return nil
	}
	runes := []rune(text)
	if len(runes) <= maxRunes {
		return []string{text}
	}

	var segments []string
	start := 0
	for start < len(runes) {
		remaining := len(runes) - start
		if remaining <= maxRunes {
			segments = append(segments, string(runes[start:]))
			break
		}

		// Prefer splitting on a newline within the last 15% of the window when available,
		// without inflating the segment count above ceil(len(runes)/maxRunes).
		end := start + maxRunes
		minTailSegments := (len(runes) - end + maxRunes - 1) / maxRunes
		searchFloor := end - maxRunes/7
		if searchFloor < start+1 {
			searchFloor = start + 1
		}
		splitAt := end
		for i := end - 1; i >= searchFloor; i-- {
			if runes[i] == '\n' {
				remAfter := len(runes) - (i + 1)
				segsAfter := (remAfter + maxRunes - 1) / maxRunes
				if segsAfter <= minTailSegments {
					splitAt = i + 1
					break
				}
			}
		}
		segments = append(segments, string(runes[start:splitAt]))
		start = splitAt
	}
	return segments
}

// DistillAfterAnswer runs non-blocking post-answer knowledge distillation under an independently
// derived 30s context after run.done so main SSE completion is never blocked.
// Unconditionally blocked under VisibilityRestricted or OutcomeCancelled (0 HTTP calls).
func (c *Client) DistillAfterAnswer(ctx context.Context, input DistillInput) <-chan DistillResult {
	ch := make(chan DistillResult, 1)
	if ctx == nil {
		ctx = context.Background()
	}
	if c == nil || !c.Enabled() || !c.cfg.EnableAsyncDistill || c.closed.Load() {
		ch <- DistillResult{Skipped: true}
		close(ch)
		return ch
	}

	// Hard write block BEFORE spawning any background goroutine or HTTP request.
	if blocked, reason, blockErr := IsWriteBlocked(ctx, input.Visibility, input.Outcome); blocked {
		c.cfg.Metrics.recordBlockedWrite(reason)
		c.cfg.Metrics.recordDistill("post_answer", "blocked")
		ch <- DistillResult{Blocked: true, BlockReason: reason, Err: blockErr}
		close(ch)
		return ch
	}

	if c.IsReadOnly(ctx) {
		c.cfg.Metrics.recordBlockedWrite("readonly")
		c.cfg.Metrics.recordDistill("post_answer", "blocked")
		ch <- DistillResult{Blocked: true, BlockReason: "readonly", Err: ErrReadOnlyMode}
		close(ch)
		return ch
	}

	// Detach from caller's turn cancellation so SSE completion / turn ctx cancel does not abort distillation,
	// while preserving Principal and W3C TraceContext values.
	detachedBase := context.WithoutCancel(ctx)

	c.bgWG.Add(1)
	go func() {
		defer c.bgWG.Done()
		defer close(ch)

		bgCtx, cancel := context.WithTimeout(detachedBase, c.asyncDistillTimeout)
		defer cancel()
		stopBridge := context.AfterFunc(c.bgCtx, cancel)
		defer stopBridge()

		res := c.runPostAnswerDistill(bgCtx, input)
		ch <- res
	}()
	return ch
}

func (c *Client) runPostAnswerDistill(ctx context.Context, input DistillInput) DistillResult {
	var summary string
	if c.cfg.Distiller != nil {
		out, err := c.cfg.Distiller.Distill(ctx, input)
		if err != nil {
			c.cfg.Metrics.recordDistill("post_answer", "error")
			return DistillResult{Err: err}
		}
		summary = strings.TrimSpace(out)
	} else {
		summary = strings.TrimSpace(input.Answer)
	}
	if summary == "" {
		c.cfg.Metrics.recordDistill("post_answer", "skipped")
		return DistillResult{Skipped: true}
	}

	// Enforce concise <= 150-rune reusable conclusion limit.
	summary = TruncateRunes(summary, c.asyncDistillMaxRunes)
	if utf8.RuneCountInString(summary) < c.minPushRunes {
		c.cfg.Metrics.recordDistill("post_answer", "skipped")
		return DistillResult{Summary: summary, Skipped: true}
	}

	turnID := firstNonEmpty(input.TurnID)
	if turnID == "" {
		turnID = "distill-" + firstNonEmpty(input.RunID, input.SessionID, "async")
	}

	pushRes, err := c.Push(ctx, PushRequest{
		KB:         firstNonEmpty(input.KB, c.cfg.DefaultKB),
		Dir:        firstNonEmpty(input.Dir, c.cfg.DefaultDir),
		Title:      TruncateRunes(firstNonEmpty(input.Question, "distilled conclusion"), 80),
		Content:    summary,
		TurnID:     turnID,
		Visibility: input.Visibility,
		Outcome:    input.Outcome,
		Metadata: map[string]any{
			"session_id": input.SessionID,
			"run_id":     input.RunID,
			"source":     "post_answer_distill",
		},
	})
	if err != nil {
		status := "error"
		if errors.Is(err, ErrWriteBlockedRestricted) || errors.Is(err, ErrWriteBlockedCancelled) || errors.Is(err, ErrDeniedSecretContent) {
			status = "blocked"
		}
		c.cfg.Metrics.recordDistill("post_answer", status)
		return DistillResult{Summary: summary, Err: err}
	}

	c.cfg.Metrics.recordDistill("post_answer", "ok")
	return DistillResult{
		ItemID:  pushRes.ItemID,
		Summary: summary,
		Written: true,
		Merged:  pushRes.Merged,
	}
}

type lookupItemsResponse struct {
	Items []SearchHit `json:"items,omitempty"`
}

// PushDocument performs SHA-256 idempotent 5-turn rolling document synchronization.
// It resolves the shard index from TurnNumber (rolling every RollingSyncInterval turns, default 5),
// queries existing items by task/session shard metadata, skips writes when SHA-256 is unchanged,
// and hard-blocks under VisibilityRestricted or OutcomeCancelled (0 HTTP calls).
func (c *Client) PushDocument(ctx context.Context, req PushDocumentRequest) (PushDocumentResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c == nil || !c.Enabled() {
		return PushDocumentResult{}, ErrNotConfigured
	}
	if c.closed.Load() {
		return PushDocumentResult{}, ErrClosed
	}

	// 1. Hard write block (VisibilityRestricted / OutcomeCancelled) BEFORE any network call.
	if blocked, reason, blockErr := IsWriteBlocked(ctx, req.Visibility, req.Outcome); blocked {
		c.cfg.Metrics.recordBlockedWrite(reason)
		c.cfg.Metrics.recordDistill("rolling_sync", "blocked")
		return PushDocumentResult{Blocked: true, BlockReason: reason}, blockErr
	}

	principal, err := c.resolvePrincipal(ctx)
	if err != nil {
		return PushDocumentResult{}, err
	}

	// 2. Read-only mode enforcement BEFORE any network call.
	if c.IsReadOnly(ctx) {
		c.cfg.Metrics.recordBlockedWrite("readonly")
		c.cfg.Metrics.recordDistill("rolling_sync", "blocked")
		return PushDocumentResult{Blocked: true, BlockReason: "readonly"}, ErrReadOnlyMode
	}

	kb := c.resolveKB(req.KB)
	if kb == "" {
		return PushDocumentResult{}, fmt.Errorf("%w: kb is required", ErrInvalidArgument)
	}
	dir := strings.TrimSpace(req.Dir)
	if dir == "" {
		dir = c.cfg.DefaultDir
	}
	normDir, err := ValidateDir(dir)
	if err != nil {
		return PushDocumentResult{}, err
	}
	content := strings.TrimSpace(req.Content)
	if content == "" {
		return PushDocumentResult{}, fmt.Errorf("%w: content is required", ErrInvalidArgument)
	}

	// 3. Secret scan BEFORE any network call.
	if found, redactedSummary := c.scanForSecrets(req.Title, content, req.Metadata); found {
		c.recordSecretBlockAudit(ctx, "agmem_push_document", principal, content, redactedSummary)
		c.cfg.Metrics.recordDistill("rolling_sync", "blocked")
		return PushDocumentResult{Blocked: true, BlockReason: "secret_content"}, ErrDeniedSecretContent
	}

	// 4. Compute 5-turn rolling shard index and deterministic shard key.
	shardIndex := 0
	if req.TurnNumber > 0 {
		shardIndex = (req.TurnNumber - 1) / c.rollingSyncInterval
	}
	baseID := firstNonEmpty(req.TaskID, req.SessionID, "session")
	shardKey := fmt.Sprintf("%s:shard-%d", baseID, shardIndex)
	digest := ContentSHA256(content)

	// 5. Reverse-lookup existing itemID by metadata to enforce SHA-256 idempotency.
	existing, lookupErr := c.lookupShardItem(ctx, kb, normDir, shardKey, req.SessionID, req.TaskID, principal)
	if lookupErr != nil && errors.Is(lookupErr, netguard.ErrSSRFBlocked) {
		return PushDocumentResult{}, lookupErr
	}
	if existing != nil {
		existingDigest := existing.SHA256
		if existingDigest == "" && existing.Metadata != nil {
			if s, ok := existing.Metadata["sha256"].(string); ok {
				existingDigest = s
			}
		}
		if existingDigest == "" && existing.Content != "" {
			existingDigest = ContentSHA256(strings.TrimSpace(existing.Content))
		}
		if existingDigest == digest {
			c.cfg.Metrics.recordDistill("rolling_sync", "skipped")
			return PushDocumentResult{
				ItemID:     existing.ID,
				ShardIndex: shardIndex,
				ShardKey:   shardKey,
				SHA256:     digest,
				Skipped:    true,
			}, nil
		}
	}

	meta := maps.Clone(req.Metadata)
	if meta == nil {
		meta = make(map[string]any, 6)
	}
	meta["shard_key"] = shardKey
	meta["shard_index"] = shardIndex
	meta["sha256"] = digest
	if req.SessionID != "" {
		meta["session_id"] = req.SessionID
	}
	if req.TaskID != "" {
		meta["task_id"] = req.TaskID
	}
	if req.TurnNumber > 0 {
		meta["turn_number"] = req.TurnNumber
	}

	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = fmt.Sprintf("%s (shard %d)", baseID, shardIndex+1)
	}

	payload := writeDocPayload{
		Title:    title,
		Content:  content,
		Dir:      normDir,
		SHA256:   digest,
		Metadata: meta,
		TenantID: principal.TenantID,
		OwnerID:  principal.OwnerID(),
	}

	opCtx, cancel := context.WithTimeout(ctx, c.writeTimeout)
	defer cancel()

	var resp writeDocResponse
	if existing != nil && existing.ID != "" {
		endpoint := "/api/kb/" + url.PathEscape(kb) + "/items/" + url.PathEscape(existing.ID)
		_, err = c.doJSON(opCtx, c.writeBackend(), "rolling_sync_update", http.MethodPut, endpoint, payload, &resp, principal)
		if err != nil {
			var stErr *httpStatusError
			if errors.As(err, &stErr) && stErr.StatusCode == http.StatusNotFound {
				c.handleMaskedReadOnly(ctx, "rolling_sync_update", stErr.StatusCode)
				return PushDocumentResult{}, fmt.Errorf("%w: %w", ErrReadOnlyMode, ErrWriteEndpointMasked)
			}
			c.cfg.Metrics.recordDistill("rolling_sync", "error")
			return PushDocumentResult{}, err
		}
		c.cfg.Metrics.recordDistill("rolling_sync", "ok")
		return PushDocumentResult{
			ItemID:     firstNonEmpty(resp.resolvedID(), existing.ID),
			ShardIndex: shardIndex,
			ShardKey:   shardKey,
			SHA256:     digest,
			Updated:    true,
		}, nil
	}

	endpoint := "/api/kb/" + url.PathEscape(kb) + "/docs"
	_, err = c.doJSON(opCtx, c.writeBackend(), "rolling_sync_create", http.MethodPost, endpoint, payload, &resp, principal)
	if err != nil {
		var stErr *httpStatusError
		if errors.As(err, &stErr) && stErr.StatusCode == http.StatusNotFound {
			c.handleMaskedReadOnly(ctx, "rolling_sync_create", stErr.StatusCode)
			return PushDocumentResult{}, fmt.Errorf("%w: %w", ErrReadOnlyMode, ErrWriteEndpointMasked)
		}
		c.cfg.Metrics.recordDistill("rolling_sync", "error")
		return PushDocumentResult{}, err
	}
	c.cfg.Metrics.recordDistill("rolling_sync", "ok")
	return PushDocumentResult{
		ItemID:     resp.resolvedID(),
		ShardIndex: shardIndex,
		ShardKey:   shardKey,
		SHA256:     digest,
		Created:    true,
	}, nil
}

func (c *Client) lookupShardItem(
	ctx context.Context,
	kb, normDir, shardKey, sessionID, taskID string,
	principal spi.Principal,
) (*SearchHit, error) {
	q := url.Values{}
	q.Set("shard_key", shardKey)
	if normDir != "" {
		q.Set("dir", normDir)
	}
	if sessionID != "" {
		q.Set("session_id", sessionID)
	}
	if taskID != "" {
		q.Set("task_id", taskID)
	}
	endpoint := "/api/kb/" + url.PathEscape(kb) + "/items?" + q.Encode()

	opCtx, cancel := context.WithTimeout(ctx, c.searchTimeout)
	defer cancel()

	var resp lookupItemsResponse
	_, err := c.doJSON(opCtx, c.writeBackend(), "lookup_item", http.MethodGet, endpoint, nil, &resp, principal)
	if err != nil {
		return nil, err
	}
	for i := range resp.Items {
		item := &resp.Items[i]
		if item.Metadata != nil {
			if sk, ok := item.Metadata["shard_key"].(string); ok && sk == shardKey {
				return item, nil
			}
		}
	}
	if len(resp.Items) > 0 {
		return &resp.Items[0], nil
	}
	return nil, nil
}

// DistillOnClose distills a ticket/session closure summary into structured KB documents
// segmented at <= 3200 Unicode runes per segment, strictly executing push-new-first then
// delete-old replacement so mid-flight failures can never destroy historical entries.
// Unconditionally blocked under VisibilityRestricted or OutcomeCancelled (0 HTTP calls).
func (c *Client) DistillOnClose(ctx context.Context, req CloseDistillRequest) (CloseDistillResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c == nil || !c.Enabled() {
		return CloseDistillResult{}, ErrNotConfigured
	}
	if c.closed.Load() {
		return CloseDistillResult{}, ErrClosed
	}

	// 1. Hard write block (VisibilityRestricted / OutcomeCancelled) BEFORE any network call.
	if blocked, reason, blockErr := IsWriteBlocked(ctx, req.Visibility, req.Outcome); blocked {
		c.cfg.Metrics.recordBlockedWrite(reason)
		c.cfg.Metrics.recordDistill("close", "blocked")
		return CloseDistillResult{Blocked: true, BlockReason: reason}, blockErr
	}

	principal, err := c.resolvePrincipal(ctx)
	if err != nil {
		return CloseDistillResult{}, err
	}

	// 2. Read-only mode enforcement BEFORE any network call.
	if c.IsReadOnly(ctx) {
		c.cfg.Metrics.recordBlockedWrite("readonly")
		c.cfg.Metrics.recordDistill("close", "blocked")
		return CloseDistillResult{Blocked: true, BlockReason: "readonly"}, ErrReadOnlyMode
	}

	kb := c.resolveKB(req.KB)
	if kb == "" {
		return CloseDistillResult{}, fmt.Errorf("%w: kb is required", ErrInvalidArgument)
	}
	dir := strings.TrimSpace(req.Dir)
	if dir == "" {
		dir = c.cfg.DefaultDir
	}
	normDir, err := ValidateDir(dir)
	if err != nil {
		return CloseDistillResult{}, err
	}
	summary := strings.TrimSpace(req.Summary)
	if summary == "" {
		return CloseDistillResult{}, fmt.Errorf("%w: closure summary is required", ErrInvalidArgument)
	}

	// 3. Secret scan BEFORE any network call.
	if found, redactedSummary := c.scanForSecrets(req.Title, summary, req.Metadata); found {
		c.recordSecretBlockAudit(ctx, "agmem_close_distill", principal, summary, redactedSummary)
		c.cfg.Metrics.recordDistill("close", "blocked")
		return CloseDistillResult{Blocked: true, BlockReason: "secret_content"}, ErrDeniedSecretContent
	}

	// 4. Split into <= 3200-rune segments.
	segments := SplitIntoRuneSegments(summary, c.maxClosureSegmentRunes)
	res := CloseDistillResult{
		Segments:   segments,
		CreatedIDs: make([]string, 0, len(segments)),
	}

	baseTitle := firstNonEmpty(req.Title, req.TaskID, req.SessionID, "closure summary")

	// Phase 1: Push ALL new segments and verify EVERY single one succeeds BEFORE deleting ANY old entry.
	for i, seg := range segments {
		segTitle := baseTitle
		if len(segments) > 1 {
			segTitle = fmt.Sprintf("%s (part %d/%d)", baseTitle, i+1, len(segments))
		}
		meta := maps.Clone(req.Metadata)
		if meta == nil {
			meta = make(map[string]any, 6)
		}
		meta["closure"] = true
		meta["part_index"] = i + 1
		meta["part_total"] = len(segments)
		if req.SessionID != "" {
			meta["session_id"] = req.SessionID
		}
		if req.TaskID != "" {
			meta["task_id"] = req.TaskID
		}

		payload := writeDocPayload{
			Title:    segTitle,
			Content:  seg,
			Dir:      normDir,
			SHA256:   ContentSHA256(seg),
			Metadata: meta,
			TenantID: principal.TenantID,
			OwnerID:  principal.OwnerID(),
		}

		opCtx, cancel := context.WithTimeout(ctx, c.writeTimeout)
		var resp writeDocResponse
		endpoint := "/api/kb/" + url.PathEscape(kb) + "/docs"
		_, pushErr := c.doJSON(opCtx, c.writeBackend(), "close_push", http.MethodPost, endpoint, payload, &resp, principal)
		cancel()

		if pushErr != nil {
			// STRICT ABORT: zero old entries deleted when any new segment push fails!
			var stErr *httpStatusError
			if errors.As(pushErr, &stErr) && stErr.StatusCode == http.StatusNotFound {
				c.handleMaskedReadOnly(ctx, "close_push", stErr.StatusCode)
				pushErr = fmt.Errorf("%w: %w", ErrReadOnlyMode, ErrWriteEndpointMasked)
			}
			c.cfg.Metrics.recordDistill("close", "error")
			return res, fmt.Errorf("agmem: close push segment %d/%d failed (old items preserved): %w", i+1, len(segments), pushErr)
		}
		res.CreatedIDs = append(res.CreatedIDs, resp.resolvedID())
	}

	// Phase 2: All new segments persisted safely; now delete obsolete entries.
	var firstDelErr error
	for _, oldID := range req.ReplaceItemIDs {
		oldID = strings.TrimSpace(oldID)
		if oldID == "" {
			continue
		}
		opCtx, cancel := context.WithTimeout(ctx, c.writeTimeout)
		endpoint := "/api/kb/" + url.PathEscape(kb) + "/items/" + url.PathEscape(oldID)
		_, delErr := c.doJSON(opCtx, c.writeBackend(), "close_delete", http.MethodDelete, endpoint, nil, nil, principal)
		cancel()

		if delErr != nil {
			res.FailedDeleteIDs = append(res.FailedDeleteIDs, oldID)
			if firstDelErr == nil {
				firstDelErr = fmt.Errorf("agmem: delete old item %q after new segments persisted: %w", oldID, delErr)
			}
			continue
		}
		res.DeletedIDs = append(res.DeletedIDs, oldID)
	}

	c.recordAudit(ctx, audit.Event{
		EventType:           "agmem.close.distilled",
		ActorID:             principal.OwnerID(),
		TenantID:            principal.TenantID,
		SessionID:           req.SessionID,
		ToolName:            "agmem_close_distill",
		RedactedArgsSummary: fmt.Sprintf("kb=%s dir=%s segments=%d created=%d deleted=%d failed_delete=%d", kb, normDir, len(segments), len(res.CreatedIDs), len(res.DeletedIDs), len(res.FailedDeleteIDs)),
		ArgsSHA256:          ContentSHA256(summary),
	}, false)

	if firstDelErr != nil {
		c.cfg.Metrics.recordDistill("close", "partial")
		return res, firstDelErr
	}
	c.cfg.Metrics.recordDistill("close", "ok")
	return res, nil
}
