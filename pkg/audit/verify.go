package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

// VerifyReport summarizes a successful offline hash-chain audit verification.
type VerifyReport struct {
	FilesChecked   int    `json:"files_checked"`
	EntriesChecked int    `json:"entries_checked"`
	FirstSeq       uint64 `json:"first_seq"`
	LastSeq        uint64 `json:"last_seq"`
	FinalHash      string `json:"final_hash"`
	Valid          bool   `json:"valid"`
}

// VerifyError identifies the exact file, 1-based line number, sequence, and cause
// of a detected audit chain tamper, deletion, or anchor break.
type VerifyError struct {
	File   string
	Line   int
	Seq    uint64
	Reason string
	Err    error
}

func (e *VerifyError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("audit verify failed at %s:%d (seq=%d, reason=%s): %v", e.File, e.Line, e.Seq, e.Reason, e.Err)
	}
	return fmt.Sprintf("audit verify failed at %s:%d (seq=%d, reason=%s)", e.File, e.Line, e.Seq, e.Reason)
}

func (e *VerifyError) Unwrap() error {
	return e.Err
}

// VerifyFiles performs pure read-only offline verification across one or more
// ordered rotated audit JSONL files. It detects any 1-byte tamper, unknown field,
// deleted or inserted line, sequence gap, or broken cross-file prev_hash anchor.
func VerifyFiles(paths ...string) (*VerifyReport, error) {
	if len(paths) == 0 {
		return nil, errors.New("audit: at least one file path is required")
	}

	var (
		expectedSeq  uint64 = 1
		expectedPrev        = GenesisHash
		totalEntries int
		firstSeq     uint64
		lastSeq      uint64
	)

	for _, path := range paths {
		fi, err := os.Lstat(path)
		if err != nil {
			return nil, &VerifyError{File: path, Line: 0, Reason: "stat_failed", Err: err}
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, &VerifyError{File: path, Line: 0, Reason: "symlink_not_allowed", Err: ErrSymlinkNotAllowed}
		}

		f, err := os.Open(path)
		if err != nil {
			return nil, &VerifyError{File: path, Line: 0, Reason: "open_failed", Err: err}
		}

		reader := bufio.NewReaderSize(f, 64*1024)
		lineNum := 0
		fileEntries := 0

		for {
			rawLine, readErr := reader.ReadBytes('\n')
			if len(rawLine) == 0 && errors.Is(readErr, io.EOF) {
				break
			}
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				_ = f.Close()
				return nil, &VerifyError{File: path, Line: lineNum + 1, Reason: "read_error", Err: readErr}
			}

			lineNum++
			trimmed := bytes.TrimRight(rawLine, "\r\n")
			if len(trimmed) == 0 {
				_ = f.Close()
				return nil, &VerifyError{File: path, Line: lineNum, Reason: "empty_line"}
			}

			var ev Event
			dec := json.NewDecoder(bytes.NewReader(trimmed))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&ev); err != nil {
				_ = f.Close()
				return nil, &VerifyError{File: path, Line: lineNum, Reason: "invalid_json", Err: err}
			}
			// Reject trailing non-whitespace tokens on the same line.
			var extra any
			if err := dec.Decode(&extra); err != io.EOF {
				_ = f.Close()
				return nil, &VerifyError{File: path, Line: lineNum, Reason: "trailing_garbage"}
			}

			if ev.Seq != expectedSeq {
				_ = f.Close()
				return nil, &VerifyError{
					File:   path,
					Line:   lineNum,
					Seq:    ev.Seq,
					Reason: fmt.Sprintf("seq_gap: got %d, expected %d", ev.Seq, expectedSeq),
				}
			}
			if ev.PrevHash != expectedPrev {
				_ = f.Close()
				return nil, &VerifyError{
					File:   path,
					Line:   lineNum,
					Seq:    ev.Seq,
					Reason: "anchor_mismatch",
				}
			}
			if ev.EntryHash == "" {
				_ = f.Close()
				return nil, &VerifyError{
					File:   path,
					Line:   lineNum,
					Seq:    ev.Seq,
					Reason: "missing_entry_hash",
				}
			}

			computed, err := ComputeEntryHash(ev)
			if err != nil {
				_ = f.Close()
				return nil, &VerifyError{File: path, Line: lineNum, Seq: ev.Seq, Reason: "hash_compute_error", Err: err}
			}
			if ev.EntryHash != computed {
				_ = f.Close()
				return nil, &VerifyError{
					File:   path,
					Line:   lineNum,
					Seq:    ev.Seq,
					Reason: "hash_mismatch",
				}
			}

			if totalEntries == 0 {
				firstSeq = ev.Seq
			}
			lastSeq = ev.Seq
			expectedSeq = ev.Seq + 1
			expectedPrev = ev.EntryHash
			totalEntries++
			fileEntries++

			if errors.Is(readErr, io.EOF) {
				break
			}
		}

		_ = f.Close()
		if fileEntries == 0 {
			return nil, &VerifyError{File: path, Line: 0, Reason: "empty_file"}
		}
	}

	return &VerifyReport{
		FilesChecked:   len(paths),
		EntriesChecked: totalEntries,
		FirstSeq:       firstSeq,
		LastSeq:        lastSeq,
		FinalHash:      expectedPrev,
		Valid:          true,
	}, nil
}
