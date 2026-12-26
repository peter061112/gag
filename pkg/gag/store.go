package gag

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/security/redactor"
	"github.com/peter061112/gag/pkg/spi"
)

// RuntimeStore is the minimal pluggable persistence interface defined by FUN-117 §4.
// Live snapshots and post-restart loaded snapshots share exact struct isomorphism.
type RuntimeStore interface {
	SaveRunSnapshot(ctx context.Context, snap RunSnapshot) error
	LoadRunSnapshot(ctx context.Context, runID string) (RunSnapshot, error)
	ListSessionRuns(ctx context.Context, sessionID string) ([]RunSnapshot, error)

	SaveSessionMeta(ctx context.Context, meta SessionMeta) error
	LoadSessionMeta(ctx context.Context, sessionID string) (SessionMeta, error)
	ListSessionMetas(ctx context.Context, ownerID string, filter SessionFilter) ([]SessionMeta, error)
	DeleteSessionMeta(ctx context.Context, ownerID, sessionID string) error

	AppendDAGNode(ctx context.Context, sessionID string, node DAGNode) error
	ListDAGNodes(ctx context.Context, sessionID string) ([]DAGNode, error)
}

// MemRuntimeStore is a thread-safe in-memory RuntimeStore implementation supporting
// dual-key (OwnerID, SessionID) isolation.
type MemRuntimeStore struct {
	mu       sync.RWMutex
	sessions map[spi.RunKey]SessionMeta
	deleted  map[spi.RunKey]bool
	runs     map[string]RunSnapshot
	dagNodes map[spi.RunKey][]DAGNode
	dagIndex map[spi.RunKey]map[string]struct{}
}

// NewMemRuntimeStore constructs an empty in-memory RuntimeStore.
func NewMemRuntimeStore() *MemRuntimeStore {
	return &MemRuntimeStore{
		sessions: make(map[spi.RunKey]SessionMeta),
		deleted:  make(map[spi.RunKey]bool),
		runs:     make(map[string]RunSnapshot),
		dagNodes: make(map[spi.RunKey][]DAGNode),
		dagIndex: make(map[spi.RunKey]map[string]struct{}),
	}
}

func ownerFromCtx(ctx context.Context, fallback string) string {
	if p, ok := spi.PrincipalFromContext(ctx); ok && p.OwnerID() != "" {
		return p.OwnerID()
	}
	if strings.TrimSpace(fallback) != "" {
		return strings.TrimSpace(fallback)
	}
	return DefaultOwnerID
}

func (m *MemRuntimeStore) SaveRunSnapshot(ctx context.Context, snap RunSnapshot) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if strings.TrimSpace(snap.RunID) == "" {
		return fmt.Errorf("%w: run_id is required", ErrInvalidArgument)
	}
	cp := snap.Clone()
	if cp.OwnerID == "" {
		cp.OwnerID = ownerFromCtx(ctx, "")
	}
	m.mu.Lock()
	m.runs[cp.RunID] = cp
	m.mu.Unlock()
	return nil
}

func (m *MemRuntimeStore) LoadRunSnapshot(ctx context.Context, runID string) (RunSnapshot, error) {
	if ctx != nil && ctx.Err() != nil {
		return RunSnapshot{}, ctx.Err()
	}
	m.mu.RLock()
	snap, ok := m.runs[runID]
	m.mu.RUnlock()
	if !ok {
		return RunSnapshot{}, ErrRunNotFound
	}
	if p, hasP := spi.PrincipalFromContext(ctx); hasP && p.OwnerID() != "" && snap.OwnerID != p.OwnerID() {
		return RunSnapshot{}, ErrRunNotFound
	}
	return snap.Clone(), nil
}

func (m *MemRuntimeStore) ListSessionRuns(ctx context.Context, sessionID string) ([]RunSnapshot, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	p, hasP := spi.PrincipalFromContext(ctx)
	callerOwner := ""
	if hasP {
		callerOwner = p.OwnerID()
	}

	m.mu.RLock()
	out := make([]RunSnapshot, 0)
	for _, r := range m.runs {
		if r.SessionID != sessionID {
			continue
		}
		if callerOwner != "" && r.OwnerID != callerOwner {
			continue
		}
		out = append(out, r.Clone())
	}
	m.mu.RUnlock()
	slices.SortFunc(out, func(a, b RunSnapshot) int {
		if a.CreatedAt.Before(b.CreatedAt) {
			return -1
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return 1
		}
		return strings.Compare(a.RunID, b.RunID)
	})
	return out, nil
}

func (m *MemRuntimeStore) SaveSessionMeta(ctx context.Context, meta SessionMeta) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if strings.TrimSpace(meta.ID) == "" {
		return fmt.Errorf("%w: session id is required", ErrInvalidArgument)
	}
	cp := meta.Clone()
	if cp.OwnerID == "" {
		cp.OwnerID = ownerFromCtx(ctx, "")
	}
	key := spi.RunKey{OwnerID: cp.OwnerID, SessionID: cp.ID}
	m.mu.Lock()
	m.sessions[key] = cp
	delete(m.deleted, key)
	m.mu.Unlock()
	return nil
}

func (m *MemRuntimeStore) LoadSessionMeta(ctx context.Context, sessionID string) (SessionMeta, error) {
	if ctx != nil && ctx.Err() != nil {
		return SessionMeta{}, ctx.Err()
	}
	owner := ownerFromCtx(ctx, "")
	key := spi.RunKey{OwnerID: owner, SessionID: sessionID}
	m.mu.RLock()
	meta, ok := m.sessions[key]
	del := m.deleted[key]
	m.mu.RUnlock()
	if !ok || del {
		return SessionMeta{}, ErrSessionNotFound
	}
	return meta.Clone(), nil
}

func (m *MemRuntimeStore) ListSessionMetas(ctx context.Context, ownerID string, filter SessionFilter) ([]SessionMeta, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	m.mu.RLock()
	raw := make([]SessionMeta, 0, len(m.sessions))
	for k, meta := range m.sessions {
		if m.deleted[k] {
			continue
		}
		if ownerID != "" && meta.OwnerID != ownerID {
			continue
		}
		raw = append(raw, meta.Clone())
	}
	m.mu.RUnlock()
	return filterAndSortSessions(raw, filter), nil
}

func (m *MemRuntimeStore) DeleteSessionMeta(ctx context.Context, ownerID, sessionID string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	owner := ownerFromCtx(ctx, ownerID)
	key := spi.RunKey{OwnerID: owner, SessionID: sessionID}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[key]; !ok || m.deleted[key] {
		return ErrSessionNotFound
	}
	m.deleted[key] = true
	return nil
}

func (m *MemRuntimeStore) AppendDAGNode(ctx context.Context, sessionID string, node DAGNode) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if strings.TrimSpace(sessionID) == "" || strings.TrimSpace(node.ID) == "" {
		return fmt.Errorf("%w: session_id and node.id are required", ErrInvalidArgument)
	}
	owner := ownerFromCtx(ctx, "")
	key := spi.RunKey{OwnerID: owner, SessionID: sessionID}
	cp := node.Clone()
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := m.dagIndex[key]
	if idx == nil {
		idx = make(map[string]struct{})
		m.dagIndex[key] = idx
	}
	if _, dup := idx[cp.ID]; dup {
		return nil
	}
	idx[cp.ID] = struct{}{}
	m.dagNodes[key] = append(m.dagNodes[key], cp)
	return nil
}

func (m *MemRuntimeStore) ListDAGNodes(ctx context.Context, sessionID string) ([]DAGNode, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	owner := ownerFromCtx(ctx, "")
	key := spi.RunKey{OwnerID: owner, SessionID: sessionID}
	m.mu.RLock()
	nodes := m.dagNodes[key]
	out := make([]DAGNode, len(nodes))
	for i := range nodes {
		out[i] = nodes[i].Clone()
	}
	m.mu.RUnlock()
	return out, nil
}

// JSONLRuntimeStore is a durable, append-only local JSONL RuntimeStore implementation
// that persists session metadata, DAG nodes, and run snapshots across process restarts.
type JSONLRuntimeStore struct {
	mu       sync.RWMutex
	dir      string
	filePath string
	mem      *MemRuntimeStore
	redactor *redactor.Redactor
}

type jsonlEntry struct {
	Kind      string       `json:"kind"`
	SessionID string       `json:"session_id,omitempty"`
	OwnerID   string       `json:"owner_id,omitempty"`
	Meta      *SessionMeta `json:"meta,omitempty"`
	Run       *RunSnapshot `json:"run,omitempty"`
	Node      *DAGNode     `json:"node,omitempty"`
}

// NewJSONLRuntimeStore opens or initializes a JSONLRuntimeStore under dir,
// replaying all committed records into its in-memory index for restart parity.
func NewJSONLRuntimeStore(dir string) (*JSONLRuntimeStore, error) {
	cleanDir := strings.TrimSpace(dir)
	if cleanDir == "" {
		return nil, fmt.Errorf("%w: jsonl store dir is required", ErrInvalidArgument)
	}
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return nil, fmt.Errorf("gag: create runtime store dir: %w", err)
	}
	s := &JSONLRuntimeStore{
		dir:      cleanDir,
		filePath: filepath.Join(cleanDir, "runtime_store.jsonl"),
		mem:      NewMemRuntimeStore(),
		redactor: redactor.New(),
	}
	if err := s.replay(); err != nil {
		return nil, err
	}
	return s, nil
}

// SetRedactor attaches a Redactor used to scrub prompts, outputs, and summaries
// before persisting records to runtime_store.jsonl.
func (s *JSONLRuntimeStore) SetRedactor(r *redactor.Redactor) {
	if s == nil || r == nil {
		return
	}
	s.mu.Lock()
	s.redactor = r
	s.mu.Unlock()
}

func (s *JSONLRuntimeStore) redactStringLocked(in string) string {
	if s.redactor == nil || in == "" {
		return in
	}
	out, _ := s.redactor.RedactString(in)
	return out
}

func (s *JSONLRuntimeStore) redactSubagentViewsLocked(views []SubagentView) {
	for i := range views {
		views[i].Summary = s.redactStringLocked(views[i].Summary)
		views[i].Error = s.redactStringLocked(views[i].Error)
		if len(views[i].Children) > 0 {
			s.redactSubagentViewsLocked(views[i].Children)
		}
	}
}

func (s *JSONLRuntimeStore) redactRunSnapshotLocked(snap *RunSnapshot) {
	if snap == nil || s.redactor == nil {
		return
	}
	snap.Title = s.redactStringLocked(snap.Title)
	snap.FinalText = s.redactStringLocked(snap.FinalText)
	snap.Error = s.redactStringLocked(snap.Error)
	snap.ExecutionSummary.FinalText = s.redactStringLocked(snap.ExecutionSummary.FinalText)
	for i := range snap.TaskList {
		snap.TaskList[i].Title = s.redactStringLocked(snap.TaskList[i].Title)
	}
	for i := range snap.ArtifactCards {
		snap.ArtifactCards[i].Title = s.redactStringLocked(snap.ArtifactCards[i].Title)
	}
	s.redactSubagentViewsLocked(snap.SubagentTree)
}

func (s *JSONLRuntimeStore) redactDAGNodeLocked(node *DAGNode) {
	if node == nil || s.redactor == nil {
		return
	}
	node.Content = s.redactStringLocked(node.Content)
	node.Summary = s.redactStringLocked(node.Summary)
	if len(node.Payload) > 0 {
		node.Payload = json.RawMessage(s.redactStringLocked(string(node.Payload)))
	}
}

func (s *JSONLRuntimeStore) replay() error {
	f, err := os.Open(s.filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec jsonlEntry
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		rctx := context.Background()
		if rec.OwnerID != "" && rec.OwnerID != DefaultOwnerID {
			rctx = contextWithOwnerID(rctx, rec.OwnerID)
		}
		switch rec.Kind {
		case "session_meta":
			if rec.Meta != nil {
				_ = s.mem.SaveSessionMeta(rctx, *rec.Meta)
			}
		case "session_delete":
			if rec.SessionID != "" {
				_ = s.mem.DeleteSessionMeta(rctx, rec.OwnerID, rec.SessionID)
			}
		case "run_snapshot":
			if rec.Run != nil {
				rec.Run.Normalize()
				_ = s.mem.SaveRunSnapshot(rctx, *rec.Run)
			}
		case "dag_node":
			if rec.SessionID != "" && rec.Node != nil {
				_ = s.mem.AppendDAGNode(rctx, rec.SessionID, *rec.Node)
			}
		}
	}
	return sc.Err()
}

func contextWithOwnerID(ctx context.Context, ownerID string) context.Context {
	tenantID, subj, hasColon := strings.Cut(ownerID, ":")
	if !hasColon {
		tenantID = ""
		subj = ownerID
	}
	return spi.ContextWithPrincipal(ctx, spi.Principal{
		TenantID: tenantID,
		Subject:  subj,
		Roles:    []spi.Role{spi.RoleUser},
		AuthType: spi.AuthTypeService,
	})
}

func (s *JSONLRuntimeStore) appendRecord(rec jsonlEntry) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	f, err := os.OpenFile(s.filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(raw); err != nil {
		return err
	}
	return f.Sync()
}

func (s *JSONLRuntimeStore) SaveRunSnapshot(ctx context.Context, snap RunSnapshot) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	cp := snap.Clone()
	if cp.OwnerID == "" {
		cp.OwnerID = ownerFromCtx(ctx, "")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.redactRunSnapshotLocked(&cp)
	if err := s.appendRecord(jsonlEntry{Kind: "run_snapshot", SessionID: cp.SessionID, OwnerID: cp.OwnerID, Run: &cp}); err != nil {
		return err
	}
	return s.mem.SaveRunSnapshot(ctx, cp)
}

func (s *JSONLRuntimeStore) LoadRunSnapshot(ctx context.Context, runID string) (RunSnapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.mem.LoadRunSnapshot(ctx, runID)
}

func (s *JSONLRuntimeStore) ListSessionRuns(ctx context.Context, sessionID string) ([]RunSnapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.mem.ListSessionRuns(ctx, sessionID)
}

func (s *JSONLRuntimeStore) SaveSessionMeta(ctx context.Context, meta SessionMeta) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	cp := meta.Clone()
	if cp.OwnerID == "" {
		cp.OwnerID = ownerFromCtx(ctx, "")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp.Title = s.redactStringLocked(cp.Title)
	if err := s.appendRecord(jsonlEntry{Kind: "session_meta", SessionID: cp.ID, OwnerID: cp.OwnerID, Meta: &cp}); err != nil {
		return err
	}
	return s.mem.SaveSessionMeta(ctx, cp)
}

func (s *JSONLRuntimeStore) LoadSessionMeta(ctx context.Context, sessionID string) (SessionMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.mem.LoadSessionMeta(ctx, sessionID)
}

func (s *JSONLRuntimeStore) ListSessionMetas(ctx context.Context, ownerID string, filter SessionFilter) ([]SessionMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.mem.ListSessionMetas(ctx, ownerID, filter)
}

func (s *JSONLRuntimeStore) DeleteSessionMeta(ctx context.Context, ownerID, sessionID string) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	owner := ownerFromCtx(ctx, ownerID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.mem.DeleteSessionMeta(ctx, owner, sessionID); err != nil {
		return err
	}
	return s.appendRecord(jsonlEntry{Kind: "session_delete", OwnerID: owner, SessionID: sessionID})
}

func (s *JSONLRuntimeStore) AppendDAGNode(ctx context.Context, sessionID string, node DAGNode) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	owner := ownerFromCtx(ctx, "")
	cp := node.Clone()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.redactDAGNodeLocked(&cp)
	if err := s.appendRecord(jsonlEntry{Kind: "dag_node", SessionID: sessionID, OwnerID: owner, Node: &cp}); err != nil {
		return err
	}
	return s.mem.AppendDAGNode(ctx, sessionID, cp)
}

func (s *JSONLRuntimeStore) ListDAGNodes(ctx context.Context, sessionID string) ([]DAGNode, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.mem.ListDAGNodes(ctx, sessionID)
}

// SPIStoreAdapter adapts any Layer 0 spi.Store to satisfy RuntimeStore with full
// RunSnapshot, SessionMeta, and DAGNode persistence parity.
type SPIStoreAdapter struct {
	store spi.Store

	mu          sync.RWMutex
	sessionMeta map[spi.RunKey]SessionMeta
}

// NewSPIStoreAdapter wraps an spi.Store as a RuntimeStore.
func NewSPIStoreAdapter(st spi.Store) *SPIStoreAdapter {
	return &SPIStoreAdapter{
		store:       st,
		sessionMeta: make(map[spi.RunKey]SessionMeta),
	}
}

func (a *SPIStoreAdapter) SaveRunSnapshot(ctx context.Context, snap RunSnapshot) error {
	cp := snap.Clone()
	raw, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	owner := ownerFromCtx(ctx, cp.OwnerID)
	cp.OwnerID = owner
	return a.store.SaveCheckpoint(ctx, spi.RunCheckpoint{
		RunID:         cp.RunID,
		SessionID:     cp.SessionID,
		OwnerID:       owner,
		CheckpointSeq: cp.LastSeq,
		LeafEntryID:   cp.LeafEntryID,
		Status:        string(cp.Status),
		Snapshot: &events.SnapshotPayload{
			Reason:    events.SnapshotReasonInitial,
			SessionID: cp.SessionID,
			RunID:     cp.RunID,
			LastSeq:   cp.LastSeq,
			Status:    string(cp.Status),
			State:     raw,
		},
		UpdatedAt: cp.UpdatedAt,
	})
}

func (a *SPIStoreAdapter) LoadRunSnapshot(ctx context.Context, runID string) (RunSnapshot, error) {
	owner := ownerFromCtx(ctx, "")
	cp, err := a.store.LoadCheckpoint(ctx, owner, runID)
	if err != nil {
		if errors.Is(err, spi.ErrNotFound) {
			return RunSnapshot{}, ErrRunNotFound
		}
		return RunSnapshot{}, err
	}
	return decodeRunSnapshotFromCheckpoint(cp)
}

func (a *SPIStoreAdapter) ListSessionRuns(ctx context.Context, sessionID string) ([]RunSnapshot, error) {
	owner := ownerFromCtx(ctx, "")
	cps, err := a.store.ListSessionCheckpoints(ctx, owner, sessionID)
	if err != nil {
		return nil, err
	}
	out := make([]RunSnapshot, 0, len(cps))
	for _, cp := range cps {
		if snap, err := decodeRunSnapshotFromCheckpoint(cp); err == nil {
			out = append(out, snap)
		}
	}
	return out, nil
}

func (a *SPIStoreAdapter) SaveSessionMeta(ctx context.Context, meta SessionMeta) error {
	cp := meta.Clone()
	owner := ownerFromCtx(ctx, cp.OwnerID)
	cp.OwnerID = owner

	existing, err := a.store.GetSession(ctx, owner, cp.ID)
	if errors.Is(err, spi.ErrNotFound) {
		vis := spi.VisibilityDefault
		if cp.Visibility == SessionVisibilityRestricted {
			vis = spi.VisibilityRestricted
		}
		_, err = a.store.CreateSession(ctx, spi.SessionRecord{
			ID:           cp.ID,
			OwnerID:      owner,
			Title:        cp.Title,
			WorkspaceDir: cp.WorkspaceDir,
			ContentRev:   max(int64(1), cp.ContentRev),
			Pinned:       cp.Pinned,
			Archived:     cp.Archived,
			SortOrder:    cp.SortOrder,
			IsPublic:     cp.IsPublic,
			Taxonomy:     slices.Clone(cp.Tags),
			Intent:       cp.Intent,
			Visibility:   vis,
			HeadEntryID:  cp.HeadEntryID,
			CreatedAt:    cp.CreatedAt,
			UpdatedAt:    cp.UpdatedAt,
			LastActiveAt: cp.LastActiveAt,
		})
		if err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else {
		tags := slices.Clone(cp.Tags)
		patch := spi.MetadataPatch{
			Title:     &cp.Title,
			Pinned:    &cp.Pinned,
			Archived:  &cp.Archived,
			SortOrder: &cp.SortOrder,
			IsPublic:  &cp.IsPublic,
			Taxonomy:  &tags,
			Intent:    &cp.Intent,
		}
		if cp.Visibility == SessionVisibilityRestricted {
			v := spi.VisibilityRestricted
			patch.Visibility = &v
		}
		if _, err := a.store.PatchMetadata(ctx, owner, cp.ID, patch); err != nil {
			return err
		}
		if cp.HeadEntryID != "" && cp.HeadEntryID != existing.HeadEntryID {
			_, _ = a.store.SwitchHead(ctx, owner, cp.ID, existing.ContentRev, cp.HeadEntryID)
		}
	}

	a.mu.Lock()
	a.sessionMeta[spi.RunKey{OwnerID: owner, SessionID: cp.ID}] = cp
	a.mu.Unlock()
	return nil
}

func (a *SPIStoreAdapter) LoadSessionMeta(ctx context.Context, sessionID string) (SessionMeta, error) {
	owner := ownerFromCtx(ctx, "")
	rec, err := a.store.GetSession(ctx, owner, sessionID)
	if err != nil {
		if errors.Is(err, spi.ErrNotFound) {
			return SessionMeta{}, ErrSessionNotFound
		}
		return SessionMeta{}, err
	}
	meta := sessionMetaFromSPI(rec)
	a.mu.RLock()
	cached, hasCached := a.sessionMeta[spi.RunKey{OwnerID: owner, SessionID: sessionID}]
	a.mu.RUnlock()
	if hasCached {
		meta.Model = cached.Model
		meta.TitleManual = cached.TitleManual
		if cached.Visibility != "" && meta.Visibility != SessionVisibilityRestricted {
			meta.Visibility = cached.Visibility
		}
		if cached.Metadata != nil {
			meta.Metadata = maps.Clone(cached.Metadata)
		}
	}
	meta.normalize()
	return meta, nil
}

func (a *SPIStoreAdapter) ListSessionMetas(ctx context.Context, ownerID string, filter SessionFilter) ([]SessionMeta, error) {
	owner := ownerFromCtx(ctx, ownerID)
	recs, err := a.store.ListSessions(ctx, owner, spi.SessionListFilter{
		Pinned:   filter.Pinned,
		Archived: filter.Archived,
		IsPublic: filter.IsPublic,
		Taxonomy: filter.Tag,
		Intent:   filter.Intent,
		Query:    filter.Query,
		Limit:    filter.Limit,
		Offset:   filter.Offset,
	})
	if err != nil {
		return nil, err
	}
	out := make([]SessionMeta, 0, len(recs))
	a.mu.RLock()
	for _, r := range recs {
		m := sessionMetaFromSPI(r)
		if cached, ok := a.sessionMeta[spi.RunKey{OwnerID: owner, SessionID: r.ID}]; ok {
			m.Model = cached.Model
			m.TitleManual = cached.TitleManual
			if cached.Visibility != "" && m.Visibility != SessionVisibilityRestricted {
				m.Visibility = cached.Visibility
			}
			if cached.Metadata != nil {
				m.Metadata = maps.Clone(cached.Metadata)
			}
		}
		m.normalize()
		out = append(out, m)
	}
	a.mu.RUnlock()
	return out, nil
}

func (a *SPIStoreAdapter) DeleteSessionMeta(ctx context.Context, ownerID, sessionID string) error {
	owner := ownerFromCtx(ctx, ownerID)
	err := a.store.SoftDeleteSession(ctx, owner, sessionID)
	if errors.Is(err, spi.ErrNotFound) {
		return ErrSessionNotFound
	}
	if err == nil {
		a.mu.Lock()
		delete(a.sessionMeta, spi.RunKey{OwnerID: owner, SessionID: sessionID})
		a.mu.Unlock()
	}
	return err
}

func (a *SPIStoreAdapter) AppendDAGNode(ctx context.Context, sessionID string, node DAGNode) error {
	owner := ownerFromCtx(ctx, "")
	rec, err := a.store.GetSession(ctx, owner, sessionID)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(node.Clone())
	if err != nil {
		return err
	}
	_, err = a.store.AppendMessage(ctx, owner, sessionID, rec.ContentRev, spi.MessageRecord{
		ID:        node.ID,
		SessionID: sessionID,
		OwnerID:   owner,
		ParentID:  node.ParentID,
		RunID:     node.RunID,
		Role:      node.Role,
		SurfaceOp: node.SurfaceOp,
		Content:   node.Content,
		Payload:   raw,
		CreatedAt: node.CreatedAt,
	})
	if errors.Is(err, spi.ErrConflict) {
		return nil
	}
	return err
}

func (a *SPIStoreAdapter) ListDAGNodes(ctx context.Context, sessionID string) ([]DAGNode, error) {
	owner := ownerFromCtx(ctx, "")
	msgs, err := a.store.ListMessages(ctx, owner, sessionID)
	if err != nil {
		if errors.Is(err, spi.ErrNotFound) {
			return make([]DAGNode, 0), nil
		}
		return nil, err
	}
	out := make([]DAGNode, 0, len(msgs))
	for _, m := range msgs {
		var node DAGNode
		if len(m.Payload) > 0 && json.Unmarshal(m.Payload, &node) == nil && node.ID != "" {
			out = append(out, node.Clone())
			continue
		}
		out = append(out, DAGNode{
			ID:        m.ID,
			ParentID:  m.ParentID,
			Role:      m.Role,
			Type:      m.Role,
			SurfaceOp: m.SurfaceOp,
			Content:   m.Content,
			RunID:     m.RunID,
			Editable:  m.Role == "user",
			Children:  make([]string, 0),
			CreatedAt: m.CreatedAt.UTC(),
		})
	}
	return out, nil
}

func decodeRunSnapshotFromCheckpoint(cp spi.RunCheckpoint) (RunSnapshot, error) {
	if cp.Snapshot != nil && len(cp.Snapshot.State) > 0 {
		var snap RunSnapshot
		if err := json.Unmarshal(cp.Snapshot.State, &snap); err == nil && snap.RunID != "" {
			snap.Normalize()
			return snap, nil
		}
	}
	snap := RunSnapshot{
		RunID:       cp.RunID,
		SessionID:   cp.SessionID,
		OwnerID:     cp.OwnerID,
		Status:      RunStatus(cp.Status),
		LeafEntryID: cp.LeafEntryID,
		LastSeq:     cp.CheckpointSeq,
		UpdatedAt:   cp.UpdatedAt.UTC(),
	}
	snap.Normalize()
	return snap, nil
}

func sessionMetaFromSPI(rec spi.SessionRecord) SessionMeta {
	vis := SessionVisibilityPrivate
	if rec.Visibility == spi.VisibilityRestricted {
		vis = SessionVisibilityRestricted
	} else if rec.IsPublic {
		vis = SessionVisibilityPublic
	}
	m := SessionMeta{
		ID:           rec.ID,
		OwnerID:      rec.OwnerID,
		Title:        rec.Title,
		WorkspaceDir: rec.WorkspaceDir,
		ContentRev:   rec.ContentRev,
		Pinned:       rec.Pinned,
		Archived:     rec.Archived,
		SortOrder:    rec.SortOrder,
		IsPublic:     rec.IsPublic,
		Tags:         nonNilStrings(rec.Taxonomy),
		Intent:       rec.Intent,
		Visibility:   vis,
		HeadEntryID:  rec.HeadEntryID,
		CreatedAt:    rec.CreatedAt.UTC(),
		UpdatedAt:    rec.UpdatedAt.UTC(),
		LastActiveAt: rec.LastActiveAt.UTC(),
	}
	m.normalize()
	return m
}

func filterAndSortSessions(in []SessionMeta, filter SessionFilter) []SessionMeta {
	q := strings.ToLower(strings.TrimSpace(filter.Query))
	out := make([]SessionMeta, 0, len(in))
	for _, r := range in {
		if filter.Pinned != nil && r.Pinned != *filter.Pinned {
			continue
		}
		if filter.Archived != nil && r.Archived != *filter.Archived {
			continue
		}
		if filter.IsPublic != nil && r.IsPublic != *filter.IsPublic {
			continue
		}
		if filter.Tag != "" && !slices.Contains(r.Tags, filter.Tag) {
			continue
		}
		if filter.Intent != "" && r.Intent != filter.Intent {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(r.Title), q) {
			continue
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b SessionMeta) int {
		if a.Pinned != b.Pinned {
			if a.Pinned {
				return -1
			}
			return 1
		}
		if a.SortOrder != b.SortOrder {
			if a.SortOrder < b.SortOrder {
				return -1
			}
			return 1
		}
		if a.UpdatedAt.After(b.UpdatedAt) {
			return -1
		}
		if a.UpdatedAt.Before(b.UpdatedAt) {
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	if filter.Offset > 0 {
		if filter.Offset >= len(out) {
			return make([]SessionMeta, 0)
		}
		out = out[filter.Offset:]
	}
	if filter.Limit > 0 && len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out
}

func timePtr(t time.Time) *time.Time {
	u := t.UTC()
	return &u
}
