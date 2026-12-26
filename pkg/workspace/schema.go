package workspace

import (
	"encoding/json"
	"math"
)

// ToolPack identifies the decoupled risk tier of workspace tools.
type ToolPack string

const (
	PackLocalCodeRO ToolPack = "local_code_ro"
	PackWorkspaceRW ToolPack = "workspace_rw"
	PackLSP         ToolPack = "lsp"
)

// Profile controls which tool packs are mounted into L0 Zone 1 or enabled.
type Profile string

const (
	ProfileGeneralQA Profile = "general_qa"
	ProfileCodeRO    Profile = "code_ro"
	ProfileCodeRW    Profile = "code_rw"
)

// CoreSchemaTokenBudget is the hard upper bound on merged core schema tokens
// (local_code_ro + workspace_rw).
const CoreSchemaTokenBudget = 1500

// ToolSpec defines a compact, canonical tool declaration suitable for LLM function calling.
type ToolSpec struct {
	Name        string         `json:"name"`
	Aliases     []string       `json:"aliases,omitempty"`
	Pack        ToolPack       `json:"pack"`
	ReadOnly    bool           `json:"read_only"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

// LocalCodeROToolSpecs returns the 4 read-only neutral code retrieval tools
// safe for L0 Zone 1 mounting across both OS and virtual fs.FS backends.
func LocalCodeROToolSpecs() []ToolSpec {
	return []ToolSpec{
		{
			Name:        "rg",
			Aliases:     []string{"grep", "grep_search"},
			Pack:        PackLocalCodeRO,
			ReadOnly:    true,
			Description: "Search text/regex in workspace files (smart-case, .gitignore aware).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query":          map[string]any{"type": "string"},
					"path":           map[string]any{"type": "string"},
					"glob":           map[string]any{"type": "string"},
					"case_sensitive": map[string]any{"type": "boolean"},
					"context_lines":  map[string]any{"type": "integer", "minimum": 0, "maximum": 3},
					"files_only":     map[string]any{"type": "boolean"},
					"max_results":    map[string]any{"type": "integer"},
				},
				"required": []string{"query"},
			},
		},
		{
			Name:        "find",
			Aliases:     []string{"glob", "find_files", "list_dir"},
			Pack:        PackLocalCodeRO,
			ReadOnly:    true,
			Description: "List or glob files/dirs in workspace (.gitignore aware).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":        map[string]any{"type": "string"},
					"pattern":     map[string]any{"type": "string"},
					"extensions":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"type":        map[string]any{"type": "string", "enum": []string{"file", "dir", "any"}},
					"max_depth":   map[string]any{"type": "integer"},
					"max_results": map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "read_file",
			Pack:        PackLocalCodeRO,
			ReadOnly:    true,
			Description: "Read numbered lines from a text file (default max 300 lines).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":       map[string]any{"type": "string"},
					"start_line": map[string]any{"type": "integer", "minimum": 1},
					"limit":      map[string]any{"type": "integer", "minimum": 1, "maximum": 300},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "sync_repo",
			Pack:        PackLocalCodeRO,
			ReadOnly:    true,
			Description: "Fetch/refresh a repository archive or ref into a read-only cache or virtual fs.FS.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"url": map[string]any{"type": "string"},
					"ref": map[string]any{"type": "string"},
				},
				"required": []string{"url"},
			},
		},
	}
}

// WorkspaceRWToolSpecs returns the 4 mutating/exec workspace tools gated by
// capability/profile policy and disabled on read-only virtual fs.FS backends.
func WorkspaceRWToolSpecs() []ToolSpec {
	return []ToolSpec{
		{
			Name:        "write_file",
			Pack:        PackWorkspaceRW,
			ReadOnly:    false,
			Description: "Atomically create or overwrite a file, preserving mode and line endings.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":    map[string]any{"type": "string"},
					"content": map[string]any{"type": "string"},
				},
				"required": []string{"path", "content"},
			},
		},
		{
			Name:        "edit_file",
			Pack:        PackWorkspaceRW,
			ReadOnly:    false,
			Description: "Exact text replacement (single or atomic batch edits[], optional replace_all).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":        map[string]any{"type": "string"},
					"old_text":    map[string]any{"type": "string"},
					"new_text":    map[string]any{"type": "string"},
					"replace_all": map[string]any{"type": "boolean"},
					"edits": map[string]any{
						"type": "array",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"old_text": map[string]any{"type": "string"},
								"new_text": map[string]any{"type": "string"},
							},
							"required": []string{"old_text", "new_text"},
						},
					},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "apply_patch",
			Pack:        PackWorkspaceRW,
			ReadOnly:    false,
			Description: "Atomically apply a unified diff patch (modify/create/delete/rename).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"patch": map[string]any{"type": "string"},
				},
				"required": []string{"patch"},
			},
		},
		{
			Name:        "exec",
			Pack:        PackWorkspaceRW,
			ReadOnly:    false,
			Description: "Run a bounded command in workspace with credential stripping and process-group cleanup.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"command":    map[string]any{"type": "string"},
					"cwd":        map[string]any{"type": "string"},
					"timeout_ms": map[string]any{"type": "integer"},
				},
				"required": []string{"command"},
			},
		},
	}
}

// LSPToolSpecs returns the 5 opt-in semantic LSP tools (never mounted into L0 Zone 1).
func LSPToolSpecs() []ToolSpec {
	return []ToolSpec{
		{
			Name:        "lsp_diagnostics",
			Pack:        PackLSP,
			ReadOnly:    true,
			Description: "Fetch compiler/type diagnostics for a file from the active LSP server.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string"},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "lsp_definition",
			Pack:        PackLSP,
			ReadOnly:    true,
			Description: "Find symbol definition locations at file line/character.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":      map[string]any{"type": "string"},
					"line":      map[string]any{"type": "integer", "minimum": 0},
					"character": map[string]any{"type": "integer", "minimum": 0},
				},
				"required": []string{"path", "line", "character"},
			},
		},
		{
			Name:        "lsp_references",
			Pack:        PackLSP,
			ReadOnly:    true,
			Description: "Find workspace references to the symbol at file line/character.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":                map[string]any{"type": "string"},
					"line":                map[string]any{"type": "integer", "minimum": 0},
					"character":           map[string]any{"type": "integer", "minimum": 0},
					"include_declaration": map[string]any{"type": "boolean"},
				},
				"required": []string{"path", "line", "character"},
			},
		},
		{
			Name:        "lsp_document_symbols",
			Aliases:     []string{"lsp_symbols"},
			Pack:        PackLSP,
			ReadOnly:    true,
			Description: "Return structured symbol outline and line ranges for a file.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string"},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "lsp_hover",
			Pack:        PackLSP,
			ReadOnly:    true,
			Description: "Return type signature and documentation comment at file line/character.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":      map[string]any{"type": "string"},
					"line":      map[string]any{"type": "integer", "minimum": 0},
					"character": map[string]any{"type": "integer", "minimum": 0},
				},
				"required": []string{"path", "line", "character"},
			},
		},
	}
}

// CoreToolSpecs returns the merged Tier A (local_code_ro) + Tier B (workspace_rw) specs.
func CoreToolSpecs() []ToolSpec {
	ro := LocalCodeROToolSpecs()
	rw := WorkspaceRWToolSpecs()
	out := make([]ToolSpec, 0, len(ro)+len(rw))
	out = append(out, ro...)
	out = append(out, rw...)
	return out
}

// L0Zone1ToolsForProfile returns the exact tools mounted into L0 Zone 1 for profile.
// General QA mounts zero tools; code_ro mounts ONLY local_code_ro; LSP tools NEVER enter L0 Zone 1.
func L0Zone1ToolsForProfile(profile Profile) []ToolSpec {
	switch profile {
	case ProfileCodeRO, ProfileCodeRW:
		return LocalCodeROToolSpecs()
	default:
		return nil
	}
}

// ActiveToolsForProfile returns the full set of permitted tools for profile and lspEnabled.
func ActiveToolsForProfile(profile Profile, readOnlyBackend, lspEnabled bool) []ToolSpec {
	var out []ToolSpec
	switch profile {
	case ProfileGeneralQA:
		return nil
	case ProfileCodeRO:
		out = append(out, LocalCodeROToolSpecs()...)
	case ProfileCodeRW:
		out = append(out, LocalCodeROToolSpecs()...)
		if !readOnlyBackend {
			out = append(out, WorkspaceRWToolSpecs()...)
		}
	}
	if lspEnabled {
		out = append(out, LSPToolSpecs()...)
	}
	return out
}

// EstimateSchemaTokens computes a conservative upper-bound token count for the
// serialized canonical JSON schemas (ceil(bytes / 3.5)) so budget assertions remain
// safe across BPE tokenizers (cl100k, o200k, Anthropic, Gemini).
func EstimateSchemaTokens(specs []ToolSpec) int {
	if len(specs) == 0 {
		return 0
	}
	type wireSpec struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		Parameters  map[string]any `json:"parameters"`
	}
	wire := make([]wireSpec, len(specs))
	for i, s := range specs {
		wire[i] = wireSpec{
			Name:        s.Name,
			Description: s.Description,
			Parameters:  s.Parameters,
		}
	}
	raw, err := json.Marshal(wire)
	if err != nil {
		return 0
	}
	return int(math.Ceil(float64(len(raw)) / 3.5))
}
