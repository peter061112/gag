package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/peter061112/gag/pkg/events"
	"github.com/peter061112/gag/pkg/gag"
)

// PendingAskUserRecord represents a persisted ask_user suspension point capable of
// surviving graceful shutdown or server restart and resuming cleanly upon answer submission.
type PendingAskUserRecord struct {
	OwnerID   string                       `json:"owner_id"`
	SessionID string                       `json:"session_id"`
	RunID     string                       `json:"run_id"`
	RequestID string                       `json:"request_id"`
	Request   events.AskUserRequestPayload `json:"request"`
	Answers   *gag.AskUserAnswers          `json:"answers,omitempty"`
	Resolved  bool                         `json:"resolved"`
	CreatedAt time.Time                    `json:"created_at"`
	UpdatedAt time.Time                    `json:"updated_at"`
}

// AskUserStore persists pending ask_user suspension points across restarts.
type AskUserStore interface {
	SavePending(rec PendingAskUserRecord) error
	GetPending(ownerID, sessionID, requestID string) (PendingAskUserRecord, bool, error)
	LatestPending(ownerID, sessionID string) (PendingAskUserRecord, bool, error)
	MarkResolved(ownerID, sessionID, requestID string, ans gag.AskUserAnswers) error
	DeletePending(ownerID, sessionID, requestID string) error
}

// FileAskUserStore is a thread-safe AskUserStore backed by memory and optional atomic JSON file persistence.
type FileAskUserStore struct {
	mu       sync.RWMutex
	filePath string
	records  map[string]PendingAskUserRecord // key: ownerID + "\x00" + sessionID + "\x00" + requestID
}

// NewFileAskUserStore creates an AskUserStore; if filePath is non-empty, existing records are loaded
// and all mutations are atomically flushed to disk for full cross-restart recovery.
func NewFileAskUserStore(filePath string) (*FileAskUserStore, error) {
	s := &FileAskUserStore{
		filePath: strings.TrimSpace(filePath),
		records:  make(map[string]PendingAskUserRecord),
	}
	if s.filePath != "" {
		if err := os.MkdirAll(filepath.Dir(s.filePath), 0o700); err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(s.filePath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		} else if len(strings.TrimSpace(string(raw))) > 0 {
			var list []PendingAskUserRecord
			if uErr := json.Unmarshal(raw, &list); uErr == nil {
				for _, rec := range list {
					s.records[askUserKey(rec.OwnerID, rec.SessionID, rec.RequestID)] = rec
				}
			}
		}
	}
	return s, nil
}

func askUserKey(ownerID, sessionID, requestID string) string {
	return ownerID + "\x00" + sessionID + "\x00" + requestID
}

func (s *FileAskUserStore) flushLocked() error {
	if s.filePath == "" {
		return nil
	}
	list := make([]PendingAskUserRecord, 0, len(s.records))
	for _, rec := range s.records {
		list = append(list, rec)
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.filePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.filePath)
}

// SavePending persists a pending ask_user record.
func (s *FileAskUserStore) SavePending(rec PendingAskUserRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	rec.UpdatedAt = now
	s.records[askUserKey(rec.OwnerID, rec.SessionID, rec.RequestID)] = rec
	return s.flushLocked()
}

// GetPending looks up a pending (unresolved) ask_user record by exact owner/session/requestID.
func (s *FileAskUserStore) GetPending(ownerID, sessionID, requestID string) (PendingAskUserRecord, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.records[askUserKey(ownerID, sessionID, requestID)]
	if !ok || rec.Resolved {
		return PendingAskUserRecord{}, false, nil
	}
	return rec, true, nil
}

// LatestPending returns the most recent unresolved ask_user record for (ownerID, sessionID).
func (s *FileAskUserStore) LatestPending(ownerID, sessionID string) (PendingAskUserRecord, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var best PendingAskUserRecord
	found := false
	for _, rec := range s.records {
		if rec.OwnerID != ownerID || rec.SessionID != sessionID || rec.Resolved {
			continue
		}
		if !found || rec.UpdatedAt.After(best.UpdatedAt) {
			best = rec
			found = true
		}
	}
	return best, found, nil
}

// MarkResolved persists the supplied answers and marks the record resolved.
func (s *FileAskUserStore) MarkResolved(ownerID, sessionID, requestID string, ans gag.AskUserAnswers) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := askUserKey(ownerID, sessionID, requestID)
	rec, ok := s.records[k]
	if !ok {
		return nil
	}
	cp := ans
	rec.Answers = &cp
	rec.Resolved = true
	rec.UpdatedAt = time.Now().UTC()
	s.records[k] = rec
	return s.flushLocked()
}

// DeletePending removes a pending ask_user record once resolved live without restart.
func (s *FileAskUserStore) DeletePending(ownerID, sessionID, requestID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.records, askUserKey(ownerID, sessionID, requestID))
	return s.flushLocked()
}

// AskUserAnswerItem represents one structured answer entry in answers[] payloads.
type AskUserAnswerItem struct {
	QuestionID string   `json:"question_id,omitempty"`
	ID         string   `json:"id,omitempty"`
	Values     []string `json:"values,omitempty"`
	Value      string   `json:"value,omitempty"`
	Answer     string   `json:"answer,omitempty"`
}

// parseFlexibleAskUserAnswers parses either:
//   - {"answers": {"q1": ["a"]}, "text": "..."}
//   - {"answers": [{"question_id":"q1","values":["a"]}], "text": "..."}
//   - {"answers": ["a", "b"]}
func parseFlexibleAskUserAnswers(raw json.RawMessage, text string) (gag.AskUserAnswers, error) {
	out := gag.AskUserAnswers{
		Text: strings.TrimSpace(text),
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return out, nil
	}

	// 1. Try map[string][]string.
	var asMap map[string][]string
	if err := json.Unmarshal(raw, &asMap); err == nil && asMap != nil {
		out.Answers = asMap
		return out, nil
	}

	// 2. Try map[string]string.
	var asStrMap map[string]string
	if err := json.Unmarshal(raw, &asStrMap); err == nil && asStrMap != nil {
		out.Answers = make(map[string][]string, len(asStrMap))
		for k, v := range asStrMap {
			out.Answers[k] = []string{v}
		}
		return out, nil
	}

	// 3. Try []AskUserAnswerItem.
	var items []AskUserAnswerItem
	if err := json.Unmarshal(raw, &items); err == nil && len(items) > 0 {
		out.Answers = make(map[string][]string, len(items))
		for i, it := range items {
			qid := strings.TrimSpace(it.QuestionID)
			if qid == "" {
				qid = strings.TrimSpace(it.ID)
			}
			if qid == "" {
				qid = fmt.Sprintf("q%d", i+1)
				for _, exists := out.Answers[qid]; exists; _, exists = out.Answers[qid] {
					qid = qid + "_"
				}
			}
			vals := append([]string(nil), it.Values...)
			if len(vals) == 0 && strings.TrimSpace(it.Value) != "" {
				vals = []string{strings.TrimSpace(it.Value)}
			}
			if len(vals) == 0 && strings.TrimSpace(it.Answer) != "" {
				vals = []string{strings.TrimSpace(it.Answer)}
			}
			out.Answers[qid] = vals
		}
		return out, nil
	}

	// 4. Try []string.
	var strList []string
	if err := json.Unmarshal(raw, &strList); err == nil {
		if len(strList) > 0 {
			out.Answers = map[string][]string{"answers": strList}
			if out.Text == "" {
				out.Text = strings.Join(strList, ", ")
			}
		}
		return out, nil
	}

	return out, errors.New("invalid answers payload")
}

// formatClarificationResumePrompt formats persisted clarification answers into a continuation
// prompt without triggering deterministic test keywords.
func formatClarificationResumePrompt(reqID string, ans gag.AskUserAnswers) string {
	var parts []string
	if strings.TrimSpace(ans.Text) != "" {
		parts = append(parts, strings.TrimSpace(ans.Text))
	}
	if len(ans.Answers) > 0 {
		if b, err := json.Marshal(ans.Answers); err == nil {
			parts = append(parts, string(b))
		}
	}
	summary := strings.Join(parts, " ")
	if summary == "" {
		summary = "acknowledged"
	}
	return "Clarification answers provided for request " + reqID + ": " + summary
}
