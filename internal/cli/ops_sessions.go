package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/peter061112/gag/pkg/gag"
	"github.com/peter061112/gag/pkg/react"
)

func (a *cliApp) newSessionsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "sessions",
		Short: "List, search, inspect, export, import, prune, and garbage-collect sessions",
	}

	cmd.AddCommand(
		a.newSessionsListCmd(),
		a.newSessionsSearchCmd(),
		a.newSessionsShowCmd(),
		a.newSessionsTreeCmd(),
		a.newSessionsExportCmd(),
		a.newSessionsImportCmd(),
		a.newSessionsDeleteCmd(),
		a.newSessionsPruneCmd(),
		a.newSessionsGCCmd(),
	)
	return cmd
}

func (a *cliApp) openSessionStore() (*gag.JSONLRuntimeStore, string, error) {
	_, _, _, stateDir, _, _ := a.resolvePaths()
	sessionsDir := filepath.Join(stateDir, "sessions")
	if err := ensureSecureDir(sessionsDir); err != nil {
		return nil, "", err
	}
	st, err := gag.NewJSONLRuntimeStore(sessionsDir)
	if err != nil {
		return nil, "", err
	}
	return st, sessionsDir, nil
}

func (a *cliApp) newSessionsListCmd() *cobra.Command {
	var (
		status string
		tag    string
		limit  int
		asJSON bool
	)

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List persisted sessions filtered by status or tag",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, _, err := a.openSessionStore()
			if err != nil {
				return err
			}
			filter := gag.SessionFilter{
				Tag:   strings.TrimSpace(tag),
				Limit: limit,
			}
			switch strings.ToLower(strings.TrimSpace(status)) {
			case "archived":
				filter.Archived = boolPtr(true)
			case "active":
				filter.Archived = boolPtr(false)
			case "pinned":
				filter.Pinned = boolPtr(true)
			case "":
			default:
				return usageError("unknown --status %q (want active|archived|pinned)", status)
			}

			metas, err := st.ListSessionMetas(a.ctx, "", filter)
			if err != nil {
				return err
			}
			if asJSON || a.flags.JSON {
				return a.writeJSONOut(metas)
			}
			if len(metas) == 0 {
				_, _ = fmt.Fprintln(a.io.Out, "no sessions found")
				return nil
			}
			now := a.now()
			for _, m := range metas {
				title := strings.TrimSpace(m.Title)
				if title == "" {
					title = "(untitled)"
				}
				stateLabel := "active"
				if m.Archived {
					stateLabel = "archived"
				}
				_, _ = fmt.Fprintf(a.io.Out, "%-24s  %-8s  %-10s  %s\n",
					m.ID, stateLabel, formatRelativeAge(now, m.LastActiveAt), title)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&status, "status", "", "filter by status (active|archived|pinned)")
	cmd.Flags().StringVar(&tag, "tag", "", "filter by tag")
	cmd.Flags().IntVar(&limit, "limit", 50, "maximum sessions to display")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

type sessionSearchHit struct {
	SessionID string   `json:"session_id"`
	Title     string   `json:"title"`
	Matches   []string `json:"matches"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (a *cliApp) newSessionsSearchCmd() *cobra.Command {
	var (
		limit  int
		asJSON bool
	)

	cmd := &cobra.Command{
		Use:   "search <query>",
		Short: "Full-text search across session titles, tags, and DAG messages",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			query := strings.ToLower(strings.TrimSpace(args[0]))
			if query == "" {
				return usageError("search query must not be empty")
			}
			st, _, err := a.openSessionStore()
			if err != nil {
				return err
			}
			metas, err := st.ListSessionMetas(a.ctx, "", gag.SessionFilter{})
			if err != nil {
				return err
			}

			hits := make([]sessionSearchHit, 0)
			for _, m := range metas {
				var matches []string
				if strings.Contains(strings.ToLower(m.Title), query) || strings.Contains(strings.ToLower(m.ID), query) {
					matches = append(matches, "title:"+m.Title)
				}
				for _, t := range m.Tags {
					if strings.Contains(strings.ToLower(t), query) {
						matches = append(matches, "tag:"+t)
					}
				}
				nodes, _ := st.ListDAGNodes(a.ctx, m.ID)
				for _, n := range nodes {
					text := n.Content
					if text == "" {
						text = n.Summary
					}
					if strings.Contains(strings.ToLower(text), query) {
						snippet := text
						if len(snippet) > 80 {
							snippet = snippet[:77] + "..."
						}
						if a.red != nil {
							snippet, _ = a.red.RedactString(snippet)
						}
						matches = append(matches, fmt.Sprintf("node(%s): %s", n.ID, snippet))
					}
				}
				if len(matches) > 0 {
					hits = append(hits, sessionSearchHit{
						SessionID: m.ID,
						Title:     m.Title,
						Matches:   matches,
						UpdatedAt: m.UpdatedAt,
					})
					if limit > 0 && len(hits) >= limit {
						break
					}
				}
			}

			if asJSON || a.flags.JSON {
				return a.writeJSONOut(hits)
			}
			if len(hits) == 0 {
				_, _ = fmt.Fprintf(a.io.Out, "no matches for %q\n", args[0])
				return nil
			}
			for _, h := range hits {
				_, _ = fmt.Fprintf(a.io.Out, "%s  %s  (%d match(es))\n", h.SessionID, h.Title, len(h.Matches))
			}
			return nil
		},
	}

	cmd.Flags().IntVar(&limit, "limit", 20, "maximum matching sessions to return")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

type sessionShowView struct {
	Meta         gag.SessionMeta   `json:"meta"`
	NodeCount    int               `json:"node_count"`
	RunCount     int               `json:"run_count"`
	LastRun      *gag.RunSnapshot  `json:"last_run,omitempty"`
	TotalTokens  int64             `json:"total_tokens"`
	CacheHitRate float64           `json:"cache_hit_rate"`
	CostUSD      float64           `json:"cost_usd"`
	LeaseStatus  string            `json:"lease_status"`
}

func (a *cliApp) newSessionsShowCmd() *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:               "show <id>",
		Short:             "Show detailed metadata, HEAD, context pressure, token/cache stats, and lease status",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeSessions,
		RunE: func(cmd *cobra.Command, args []string) error {
			sid := strings.TrimSpace(args[0])
			st, _, err := a.openSessionStore()
			if err != nil {
				return err
			}
			meta, err := st.LoadSessionMeta(a.ctx, sid)
			if err != nil {
				return err
			}
			nodes, _ := st.ListDAGNodes(a.ctx, sid)
			runs, _ := st.ListSessionRuns(a.ctx, sid)

			view := sessionShowView{
				Meta:        meta,
				NodeCount:   len(nodes),
				RunCount:    len(runs),
				LeaseStatus: "idle",
			}
			var totalTok int64
			var totalCost float64
			for i := range runs {
				totalTok += runs[i].ContextUsage.TotalTokens
				totalCost += runs[i].ContextUsage.CostUSD
				if runs[i].ContextUsage.CacheKnown {
					view.CacheHitRate = runs[i].ContextUsage.CacheHitRatio
				}
				if runs[i].Status == gag.RunStatusRunning {
					view.LeaseStatus = "active"
				}
			}
			view.TotalTokens = totalTok
			view.CostUSD = totalCost
			if len(runs) > 0 {
				lr := runs[len(runs)-1]
				view.LastRun = &lr
			}

			if asJSON || a.flags.JSON {
				return a.writeJSONOut(view)
			}
			_, _ = fmt.Fprintf(a.io.Out, "Session:      %s\n", meta.ID)
			_, _ = fmt.Fprintf(a.io.Out, "Title:        %s\n", meta.Title)
			_, _ = fmt.Fprintf(a.io.Out, "HEAD:         %s\n", meta.HeadEntryID)
			_, _ = fmt.Fprintf(a.io.Out, "Workspace:    %s\n", meta.WorkspaceDir)
			_, _ = fmt.Fprintf(a.io.Out, "Model:        %s\n", meta.Model)
			_, _ = fmt.Fprintf(a.io.Out, "Nodes / Runs: %d / %d\n", view.NodeCount, view.RunCount)
			_, _ = fmt.Fprintf(a.io.Out, "Tokens:       %d (cost=$%.4f, cache_hit=%.1f%%)\n", view.TotalTokens, view.CostUSD, view.CacheHitRate*100)
			_, _ = fmt.Fprintf(a.io.Out, "Lease:        %s\n", view.LeaseStatus)
			return nil
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func (a *cliApp) newSessionsTreeCmd() *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:               "tree <id>",
		Short:             "Render full JSONL DAG session tree marking HEAD, compaction replace, and branch summaries",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeSessions,
		RunE: func(cmd *cobra.Command, args []string) error {
			sid := strings.TrimSpace(args[0])
			st, _, err := a.openSessionStore()
			if err != nil {
				return err
			}
			meta, err := st.LoadSessionMeta(a.ctx, sid)
			if err != nil {
				return err
			}
			nodes, err := st.ListDAGNodes(a.ctx, sid)
			if err != nil {
				return err
			}

			if asJSON || a.flags.JSON {
				return a.writeJSONOut(map[string]any{
					"session_id": sid,
					"head_id":    meta.HeadEntryID,
					"nodes":      nodes,
				})
			}

			rendered := renderSessionDAGTree(meta.HeadEntryID, nodes)
			_, err = fmt.Fprint(a.io.Out, rendered)
			return err
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

func renderSessionDAGTree(headID string, nodes []gag.DAGNode) string {
	if len(nodes) == 0 {
		return "(empty session DAG)\n"
	}
	byID := make(map[string]gag.DAGNode, len(nodes))
	children := make(map[string][]string, len(nodes))
	var roots []string
	for _, n := range nodes {
		byID[n.ID] = n
	}
	for _, n := range nodes {
		if n.ParentID == "" || byID[n.ParentID].ID == "" {
			roots = append(roots, n.ID)
		} else {
			children[n.ParentID] = append(children[n.ParentID], n.ID)
		}
	}

	var b strings.Builder
	visited := make(map[string]bool, len(nodes))
	var walk func(id, prefix string, isLast bool, isRoot bool)
	walk = func(id, prefix string, isLast bool, isRoot bool) {
		if visited[id] {
			return
		}
		visited[id] = true
		n := byID[id]

		connector := ""
		nextPrefix := prefix
		if !isRoot {
			if isLast {
				connector = "└── "
				nextPrefix = prefix + "    "
			} else {
				connector = "├── "
				nextPrefix = prefix + "│   "
			}
		}

		var markers []string
		if n.ID == headID {
			markers = append(markers, "HEAD")
		}
		if n.Type == string(react.NodeCompaction) || n.SurfaceOp == string(react.SurfaceReplace) {
			markers = append(markers, "compaction replace")
		}
		if n.Type == "branch_summary" || n.BranchLabel != "" {
			lbl := "branch_summary"
			if n.BranchLabel != "" {
				lbl = "branch:" + n.BranchLabel
			}
			markers = append(markers, lbl)
		}

		preview := strings.TrimSpace(n.Content)
		if preview == "" {
			preview = strings.TrimSpace(n.Summary)
		}
		preview = strings.ReplaceAll(preview, "\n", " ")
		if len(preview) > 60 {
			preview = preview[:57] + "..."
		}

		tagStr := ""
		if len(markers) > 0 {
			tagStr = " [" + strings.Join(markers, ", ") + "]"
		}
		fmt.Fprintf(&b, "%s%s%s (%s)%s %s\n", prefix, connector, n.ID, n.Role, tagStr, preview)

		kids := children[id]
		for i, cid := range kids {
			walk(cid, nextPrefix, i == len(kids)-1, false)
		}
	}

	for i, rid := range roots {
		walk(rid, "", i == len(roots)-1, true)
	}
	return b.String()
}

func (a *cliApp) newSessionsExportCmd() *cobra.Command {
	var (
		format string
		redact bool
	)

	cmd := &cobra.Command{
		Use:               "export <id>",
		Short:             "Export session in md, json, or jsonl format with optional secret redaction",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeSessions,
		RunE: func(cmd *cobra.Command, args []string) error {
			sid := strings.TrimSpace(args[0])
			var expFmt gag.ExportFormat
			switch strings.ToLower(strings.TrimSpace(format)) {
			case "md", "markdown":
				expFmt = gag.ExportFormatMarkdown
			case "json":
				expFmt = gag.ExportFormatJSON
			case "jsonl", "":
				expFmt = gag.ExportFormatJSONL
			default:
				return usageError("unsupported --format %q (want md|json|jsonl)", format)
			}

			st, _, err := a.openSessionStore()
			if err != nil {
				return err
			}
			rt, err := gag.NewRuntime(gag.WithRuntimeStore(st), gag.WithRedactor(a.red))
			if err != nil {
				return err
			}
			defer func() {
				shCtx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				_ = rt.Shutdown(shCtx)
			}()

			sess, err := rt.OpenSession(a.ctx, sid)
			if err != nil {
				return err
			}
			data, err := sess.Export(a.ctx, expFmt, redact)
			if err != nil {
				return err
			}

			outPath := strings.TrimSpace(a.flags.OutputFile)
			if outPath != "" {
				if err := atomicWriteFile(outPath, data, 0o600); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(a.io.Out, "exported session %s (%s) to %s\n", sid, format, outPath)
				return nil
			}
			_, err = a.io.Out.Write(data)
			if err == nil && len(data) > 0 && data[len(data)-1] != '\n' {
				_, err = a.io.Out.Write([]byte{'\n'})
			}
			return err
		},
	}

	cmd.Flags().StringVar(&format, "format", "jsonl", "export format (md|json|jsonl)")
	cmd.Flags().BoolVar(&redact, "redact", false, "redact sensitive credentials before writing export")
	return cmd
}

func (a *cliApp) newSessionsImportCmd() *cobra.Command {
	var onConflict string

	cmd := &cobra.Command{
		Use:   "import <path>",
		Short: "Import a session archive with strict schema and acyclic DAG validation",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := strings.TrimSpace(args[0])
			conflictPolicy := strings.ToLower(strings.TrimSpace(onConflict))
			if conflictPolicy == "" {
				conflictPolicy = "fail"
			}
			if conflictPolicy != "fail" && conflictPolicy != "rename" {
				return usageError("invalid --on-conflict %q (want fail or rename)", onConflict)
			}

			meta, nodes, err := parseAndValidateSessionArchive(path)
			if err != nil {
				return err
			}

			st, _, err := a.openSessionStore()
			if err != nil {
				return err
			}

			if meta.ID == "" {
				meta.ID = fmt.Sprintf("sess-import-%d", a.now().UnixNano())
			}

			// Check for existing session ID conflict BEFORE writing anything!
			if _, loadErr := st.LoadSessionMeta(a.ctx, meta.ID); loadErr == nil {
				if conflictPolicy == "fail" {
					return fmt.Errorf("session %q already exists (use --on-conflict rename)", meta.ID)
				}
				meta.ID = fmt.Sprintf("%s-import-%d", meta.ID, a.now().UnixNano())
			}

			if meta.CreatedAt.IsZero() {
				meta.CreatedAt = a.now()
			}
			if meta.UpdatedAt.IsZero() {
				meta.UpdatedAt = a.now()
			}
			if meta.LastActiveAt.IsZero() {
				meta.LastActiveAt = meta.UpdatedAt
			}
			if meta.HeadEntryID == "" && len(nodes) > 0 {
				meta.HeadEntryID = nodes[len(nodes)-1].ID
			}

			if err := st.SaveSessionMeta(a.ctx, meta); err != nil {
				return err
			}
			for _, n := range nodes {
				if err := st.AppendDAGNode(a.ctx, meta.ID, n); err != nil {
					return err
				}
			}

			_, _ = fmt.Fprintf(a.io.Out, "imported session %s (%d nodes)\n", meta.ID, len(nodes))
			return nil
		},
	}

	cmd.Flags().StringVar(&onConflict, "on-conflict", "fail", "behavior when session ID already exists (fail|rename)")
	return cmd
}

// parseAndValidateSessionArchive parses a JSON or JSONL session export and strictly validates
// schema integrity and DAG acyclicity (rejecting self-loops, cycles, duplicate IDs, and malformed lines).
func parseAndValidateSessionArchive(path string) (gag.SessionMeta, []gag.DAGNode, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return gag.SessionMeta{}, nil, fmt.Errorf("read import file: %w", err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return gag.SessionMeta{}, nil, usageError("session import file is empty")
	}

	var meta gag.SessionMeta
	var nodes []gag.DAGNode

	// Try full JSON export format first ({meta, dag: {nodes}}).
	var jsonDoc struct {
		Meta *gag.SessionMeta `json:"meta"`
		DAG  *gag.SessionDAG  `json:"dag"`
	}
	if err := json.Unmarshal(trimmed, &jsonDoc); err == nil && jsonDoc.Meta != nil && jsonDoc.DAG != nil {
		meta = *jsonDoc.Meta
		nodes = jsonDoc.DAG.Nodes
	} else {
		// Parse JSONL export format (strictly rejecting any malformed JSON line).
		sc := bufio.NewScanner(bytes.NewReader(trimmed))
		sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
		lineNum := 0
		for sc.Scan() {
			lineNum++
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var probe map[string]json.RawMessage
			if err := json.Unmarshal(line, &probe); err != nil {
				return gag.SessionMeta{}, nil, fmt.Errorf("invalid JSON at line %d: %w", lineNum, err)
			}
			var typ string
			if rawTyp, ok := probe["type"]; ok {
				_ = json.Unmarshal(rawTyp, &typ)
			}
			if typ == "session_meta" || probe["meta"] != nil {
				var wrap struct {
					Meta gag.SessionMeta `json:"meta"`
				}
				if err := json.Unmarshal(line, &wrap); err != nil {
					return gag.SessionMeta{}, nil, fmt.Errorf("invalid session_meta at line %d: %w", lineNum, err)
				}
				meta = wrap.Meta
				continue
			}
			var node gag.DAGNode
			if err := json.Unmarshal(line, &node); err != nil {
				return gag.SessionMeta{}, nil, fmt.Errorf("invalid DAG node at line %d: %w", lineNum, err)
			}
			if strings.TrimSpace(node.ID) == "" {
				return gag.SessionMeta{}, nil, fmt.Errorf("DAG node missing required id at line %d", lineNum)
			}
			nodes = append(nodes, node)
		}
		if err := sc.Err(); err != nil {
			return gag.SessionMeta{}, nil, err
		}
	}

	if err := validateDAGIntegrity(nodes); err != nil {
		return gag.SessionMeta{}, nil, err
	}
	return meta, nodes, nil
}

// validateDAGIntegrity rejects duplicate IDs, self-loops, cycles along ParentID or Children edges,
// and missing referenced parents.
func validateDAGIntegrity(nodes []gag.DAGNode) error {
	byID := make(map[string]gag.DAGNode, len(nodes))
	for _, n := range nodes {
		if strings.TrimSpace(n.ID) == "" {
			return errors.New("invalid DAG: node has empty id")
		}
		if _, dup := byID[n.ID]; dup {
			return fmt.Errorf("invalid DAG: duplicate node id %q", n.ID)
		}
		if n.ParentID == n.ID {
			return fmt.Errorf("invalid DAG: cycle detected (self-loop on node %q)", n.ID)
		}
		byID[n.ID] = n
	}

	// Verify ParentID chain has zero cycles (3-color state: 0=unvisited, 1=visiting, 2=done).
	parentColor := make(map[string]int, len(nodes))
	for _, n := range nodes {
		cur := n.ID
		var path []string
		for cur != "" {
			state := parentColor[cur]
			if state == 1 {
				return fmt.Errorf("invalid DAG: cycle detected involving node %q", cur)
			}
			if state == 2 {
				break
			}
			parentColor[cur] = 1
			path = append(path, cur)
			node, exists := byID[cur]
			if !exists {
				return fmt.Errorf("invalid DAG: missing parent node %q", cur)
			}
			cur = node.ParentID
		}
		for _, id := range path {
			parentColor[id] = 2
		}
	}

	// Also verify explicit Children adjacency has zero cycles.
	childColor := make(map[string]int, len(nodes))
	var dfs func(id string) error
	dfs = func(id string) error {
		childColor[id] = 1
		node := byID[id]
		for _, cid := range node.Children {
			if cid == id {
				return fmt.Errorf("invalid DAG: cycle detected (self-child on node %q)", id)
			}
			if _, ok := byID[cid]; !ok {
				continue
			}
			switch childColor[cid] {
			case 1:
				return fmt.Errorf("invalid DAG: cycle detected along children edge %q -> %q", id, cid)
			case 0:
				if err := dfs(cid); err != nil {
					return err
				}
			}
		}
		childColor[id] = 2
		return nil
	}
	for _, n := range nodes {
		if childColor[n.ID] == 0 {
			if err := dfs(n.ID); err != nil {
				return err
			}
		}
	}

	return nil
}

func (a *cliApp) newSessionsDeleteCmd() *cobra.Command {
	var force bool

	cmd := &cobra.Command{
		Use:               "delete <id>",
		Short:             "Delete a persisted session and clean up associated leases/temp artifacts",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: a.completeSessions,
		RunE: func(cmd *cobra.Command, args []string) error {
			sid := strings.TrimSpace(args[0])
			st, _, err := a.openSessionStore()
			if err != nil {
				return err
			}
			if err := st.DeleteSessionMeta(a.ctx, "", sid); err != nil {
				if force && errors.Is(err, gag.ErrSessionNotFound) {
					_, _ = fmt.Fprintf(a.io.Out, "session %s already absent\n", sid)
					return nil
				}
				return err
			}

			// Clean up any associated temp/lease directories under stateDir.
			_, _, _, stateDir, _, _ := a.resolvePaths()
			_ = os.RemoveAll(filepath.Join(stateDir, "tmp", sid))
			_ = os.Remove(filepath.Join(stateDir, "leases", sid+".lease"))

			_, _ = fmt.Fprintf(a.io.Out, "deleted session %s\n", sid)
			return nil
		},
	}

	cmd.Flags().BoolVar(&force, "force", false, "succeed even if session is already missing")
	return cmd
}

type pruneReport struct {
	DryRun        bool     `json:"dry_run"`
	OlderThan     string   `json:"older_than"`
	Keep          int      `json:"keep"`
	TotalSessions int      `json:"total_sessions"`
	Protected     int      `json:"protected"`
	Candidates    []string `json:"candidates"`
	Deleted       []string `json:"deleted"`
}

func (a *cliApp) newSessionsPruneCmd() *cobra.Command {
	var (
		olderThan string
		keep      int
		dryRun    bool
		asJSON    bool
	)

	cmd := &cobra.Command{
		Use:   "prune",
		Short: "Prune stale sessions older than a threshold while protecting the newest --keep N sessions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dur, err := parseExtendedDuration(olderThan)
			if err != nil || dur <= 0 {
				return usageError("invalid --older-than duration %q (e.g. 7d, 24h)", olderThan)
			}
			if keep < 0 {
				return usageError("--keep must be non-negative")
			}

			st, _, err := a.openSessionStore()
			if err != nil {
				return err
			}
			metas, err := st.ListSessionMetas(a.ctx, "", gag.SessionFilter{})
			if err != nil {
				return err
			}

			// Sort newest first by LastActiveAt (tie-break UpdatedAt, then ID).
			slices.SortFunc(metas, func(x, y gag.SessionMeta) int {
				xt := x.LastActiveAt
				if xt.IsZero() {
					xt = x.UpdatedAt
				}
				yt := y.LastActiveAt
				if yt.IsZero() {
					yt = y.UpdatedAt
				}
				if xt.After(yt) {
					return -1
				}
				if xt.Before(yt) {
					return 1
				}
				return strings.Compare(x.ID, y.ID)
			})

			cutoff := a.now().Add(-dur)
			protected := min(keep, len(metas))
			rep := pruneReport{
				DryRun:        dryRun,
				OlderThan:     olderThan,
				Keep:          keep,
				TotalSessions: len(metas),
				Protected:     protected,
				Candidates:    make([]string, 0),
				Deleted:       make([]string, 0),
			}

			for i := protected; i < len(metas); i++ {
				m := metas[i]
				ts := m.LastActiveAt
				if ts.IsZero() {
					ts = m.UpdatedAt
				}
				if ts.Before(cutoff) {
					rep.Candidates = append(rep.Candidates, m.ID)
					if !dryRun {
						if dErr := st.DeleteSessionMeta(a.ctx, m.OwnerID, m.ID); dErr == nil {
							rep.Deleted = append(rep.Deleted, m.ID)
						}
					}
				}
			}

			if asJSON || a.flags.JSON {
				return a.writeJSONOut(rep)
			}
			if dryRun {
				_, _ = fmt.Fprintf(a.io.Out, "prune dry-run: %d candidate(s) (protected newest %d of %d)\n",
					len(rep.Candidates), rep.Protected, rep.TotalSessions)
				for _, id := range rep.Candidates {
					_, _ = fmt.Fprintf(a.io.Out, "  would delete: %s\n", id)
				}
				return nil
			}
			_, _ = fmt.Fprintf(a.io.Out, "pruned %d session(s) (protected newest %d)\n", len(rep.Deleted), rep.Protected)
			return nil
		},
	}

	cmd.Flags().StringVar(&olderThan, "older-than", "30d", "age threshold (e.g. 7d, 48h, 30m)")
	cmd.Flags().IntVar(&keep, "keep", 0, "minimum number of most recent sessions to protect from deletion")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "list matching sessions without deleting anything")
	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}

// parseExtendedDuration supports Go durations plus day/week suffixes (e.g. "7d", "2w").
func parseExtendedDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return 0, errors.New("empty duration")
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil {
			return 0, err
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	if strings.HasSuffix(s, "w") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "w"))
		if err != nil {
			return 0, err
		}
		return time.Duration(n) * 7 * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

type gcReport struct {
	ReclaimedFiles int   `json:"reclaimed_files"`
	ReclaimedBytes int64 `json:"reclaimed_bytes"`
}

func (a *cliApp) newSessionsGCCmd() *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "gc",
		Short: "Reclaim orphan spill blobs, stale temp workdirs, and expired lease files",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, _, err := a.openSessionStore()
			if err != nil {
				return err
			}
			activeMetas, err := st.ListSessionMetas(a.ctx, "", gag.SessionFilter{})
			if err != nil {
				return err
			}
			activeIDs := make(map[string]struct{}, len(activeMetas))
			for _, m := range activeMetas {
				activeIDs[m.ID] = struct{}{}
			}

			_, _, _, stateDir, _, _ := a.resolvePaths()
			rep := gcReport{}

			// Reclaim orphan entries in spill/, tmp/, and leases/.
			for _, sub := range []string{"spill", "tmp", "leases"} {
				dir := filepath.Join(stateDir, sub)
				entries, rErr := os.ReadDir(dir)
				if rErr != nil {
					continue
				}
				for _, ent := range entries {
					name := ent.Name()
					sid := strings.TrimSuffix(name, ".lease")
					if _, active := activeIDs[sid]; active {
						continue
					}
					fullPath := filepath.Join(dir, name)
					var bytesFreed int64
					if ent.IsDir() {
						_, bytesFreed = measureDirUsage(fullPath)
					} else if fi, fiErr := ent.Info(); fiErr == nil {
						bytesFreed = fi.Size()
					}
					if rmErr := os.RemoveAll(fullPath); rmErr == nil {
						rep.ReclaimedFiles++
						rep.ReclaimedBytes += bytesFreed
					}
				}
			}

			if asJSON || a.flags.JSON {
				return a.writeJSONOut(rep)
			}
			_, _ = fmt.Fprintf(a.io.Out, "gc complete: reclaimed %d item(s), %d bytes\n", rep.ReclaimedFiles, rep.ReclaimedBytes)
			return nil
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "output JSON")
	return cmd
}
