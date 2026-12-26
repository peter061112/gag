package cassette

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// SaveDir atomically persists c into dir as cassette.meta.json and interactions.jsonl.
// Both files are human-readable, deterministic, and git-diffable.
func (c *Cassette) SaveDir(dir string) error {
	if c == nil {
		return fmt.Errorf("%w: cassette is nil", ErrInvalidMeta)
	}
	if strings.TrimSpace(dir) == "" {
		return fmt.Errorf("%w: directory path is empty", ErrInvalidMeta)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("cassette: mkdir %q: %w", dir, err)
	}

	meta := c.Meta
	if meta.SchemaVersion == "" {
		meta.SchemaVersion = SchemaVersion
	}
	if meta.RecordMode == "" {
		meta.RecordMode = ModeLLMOnly
	}
	meta.InteractionCount = len(c.Interactions)

	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("cassette: marshal meta: %w", err)
	}
	metaBytes = append(metaBytes, '\n')

	var jsonlBuf bytes.Buffer
	for i, inter := range c.Interactions {
		line, merr := json.Marshal(inter)
		if merr != nil {
			return fmt.Errorf("cassette: marshal interaction[%d]: %w", i, merr)
		}
		jsonlBuf.Write(line)
		jsonlBuf.WriteByte('\n')
	}

	if err := atomicWriteFile(filepath.Join(dir, MetaFileName), metaBytes, 0o644); err != nil {
		return fmt.Errorf("cassette: write %s: %w", MetaFileName, err)
	}
	if err := atomicWriteFile(filepath.Join(dir, InteractionsFileName), jsonlBuf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("cassette: write %s: %w", InteractionsFileName, err)
	}
	return nil
}

// LoadDir reads and validates cassette.meta.json and interactions.jsonl from dir.
// Uses bufio.Reader so arbitrarily large SSE interactions never hit bufio.Scanner's 64 KiB cap.
func LoadDir(dir string) (*Cassette, error) {
	metaPath := filepath.Join(dir, MetaFileName)
	metaRaw, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, fmt.Errorf("cassette: read %s: %w", metaPath, err)
	}
	var meta Meta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return nil, fmt.Errorf("%w: parse %s: %v", ErrInvalidMeta, MetaFileName, err)
	}
	if meta.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("%w: unsupported schema_version %q (want %q)", ErrInvalidMeta, meta.SchemaVersion, SchemaVersion)
	}
	if !meta.RecordMode.Valid() {
		return nil, fmt.Errorf("%w: invalid record_mode %q", ErrInvalidMeta, meta.RecordMode)
	}

	interPath := filepath.Join(dir, InteractionsFileName)
	f, err := os.Open(interPath)
	if err != nil {
		return nil, fmt.Errorf("cassette: open %s: %w", interPath, err)
	}
	defer f.Close()

	br := bufio.NewReaderSize(f, 64*1024)
	interactions := make([]Interaction, 0, meta.InteractionCount)
	lineNo := 0
	for {
		line, rerr := br.ReadBytes('\n')
		if len(line) > 0 {
			lineNo++
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				var inter Interaction
				if uerr := json.Unmarshal(trimmed, &inter); uerr != nil {
					return nil, fmt.Errorf("cassette: parse %s line %d: %w", InteractionsFileName, lineNo, uerr)
				}
				interactions = append(interactions, inter)
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				break
			}
			return nil, fmt.Errorf("cassette: read %s: %w", InteractionsFileName, rerr)
		}
	}

	if meta.InteractionCount > 0 && len(interactions) != meta.InteractionCount {
		return nil, fmt.Errorf("%w: interaction_count=%d but loaded %d lines",
			ErrInvalidMeta, meta.InteractionCount, len(interactions))
	}

	return &Cassette{
		Meta:         meta,
		Interactions: interactions,
	}, nil
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".cassette-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}
