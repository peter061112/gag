package checkpoint

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// DAGStore is the minimal append-only conversation DAG interface integrated with
// checkpointing and 3-granularity rewind (code-only / conversation-only / both).
type DAGStore interface {
	CurrentLeaf() string
	SwitchLeaf(nodeID string) error
	AppendNode(parentID, role, content string, meta map[string]any) (string, error)
	BindCheckpoint(nodeID, checkpointID string) error
}

// DAGRecord is one immutable line in an append-only JSONL DAG file.
type DAGRecord struct {
	Kind         string         `json:"kind"` // "node", "checkpoint_bind", "switch_leaf"
	ID           string         `json:"id,omitempty"`
	ParentID     string         `json:"parent_id,omitempty"`
	Role         string         `json:"role,omitempty"`
	Content      string         `json:"content,omitempty"`
	CheckpointID string         `json:"checkpoint_id,omitempty"`
	LeafID       string         `json:"leaf_id,omitempty"`
	Meta         map[string]any `json:"meta,omitempty"`
	Timestamp    time.Time      `json:"ts"`
}

// JSONLDAG implements an immutable append-only JSONL DAG store where existing
// lines are NEVER modified or truncated.
type JSONLDAG struct {
	mu      sync.RWMutex
	path    string
	leafID  string
	seq     int
	nodes   map[string]DAGRecord
	records []DAGRecord
}

// OpenJSONLDAG opens or creates an append-only JSONL DAG file at filePath.
func OpenJSONLDAG(filePath string) (*JSONLDAG, error) {
	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return nil, err
	}
	d := &JSONLDAG{
		path:  filePath,
		nodes: make(map[string]DAGRecord),
	}
	f, err := os.Open(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return d, nil
		}
		return nil, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec DAGRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, err
		}
		d.records = append(d.records, rec)
		switch rec.Kind {
		case "node":
			d.nodes[rec.ID] = rec
			d.leafID = rec.ID
			d.seq++
		case "switch_leaf":
			d.leafID = rec.LeafID
		}
	}
	return d, sc.Err()
}

func (d *JSONLDAG) appendRecordLocked(rec DAGRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(d.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(raw, '\n')); err != nil {
		return err
	}
	d.records = append(d.records, rec)
	return nil
}

// CurrentLeaf returns the active DAG leaf node ID.
func (d *JSONLDAG) CurrentLeaf() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.leafID
}

// AppendNode appends an immutable message/notice node as a child of parentID (or current leaf).
func (d *JSONLDAG) AppendNode(parentID, role, content string, meta map[string]any) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if parentID == "" {
		parentID = d.leafID
	}
	d.seq++
	id := fmt.Sprintf("node-%04d", d.seq)
	rec := DAGRecord{
		Kind:      "node",
		ID:        id,
		ParentID:  parentID,
		Role:      role,
		Content:   content,
		Meta:      meta,
		Timestamp: time.Now().UTC(),
	}
	if err := d.appendRecordLocked(rec); err != nil {
		return "", err
	}
	d.nodes[id] = rec
	d.leafID = id
	return id, nil
}

// SwitchLeaf appends a leaf-switch marker pointing to an existing DAG node without
// mutating any prior JSONL line.
func (d *JSONLDAG) SwitchLeaf(nodeID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if nodeID == "" {
		return nil
	}
	if _, ok := d.nodes[nodeID]; !ok {
		return fmt.Errorf("%w: dag node %q not found", ErrInvalidArgument, nodeID)
	}
	rec := DAGRecord{
		Kind:      "switch_leaf",
		LeafID:    nodeID,
		Timestamp: time.Now().UTC(),
	}
	if err := d.appendRecordLocked(rec); err != nil {
		return err
	}
	d.leafID = nodeID
	return nil
}

// BindCheckpoint appends a checkpoint binding record for nodeID without modifying prior lines.
func (d *JSONLDAG) BindCheckpoint(nodeID, checkpointID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	rec := DAGRecord{
		Kind:         "checkpoint_bind",
		ID:           nodeID,
		CheckpointID: checkpointID,
		Timestamp:    time.Now().UTC(),
	}
	return d.appendRecordLocked(rec)
}

// Records returns a snapshot of all appended DAG records.
func (d *JSONLDAG) Records() []DAGRecord {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]DAGRecord, len(d.records))
	copy(out, d.records)
	return out
}
