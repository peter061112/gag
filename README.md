# gag

[中文文档](README_ZH.md)

`gag` is a standalone, Go-first agent execution CLI, embeddable Go SDK runtime, standardized reusable React web UI component library (`@gag/ui`), and MCP/ACP/Server orchestration platform.

> **Status**: Active implementation — CLI/TUI, embeddable Go SDK (`pkg/gag`), headless control-plane server (`gag serve` / `gag server`), MCP/ACP/Cluster transports, and React 19 `@gag/ui` component library are implemented and verified.

## Core Capabilities

- **Standalone CLI & TUI**: Interactive terminal UI, headless pipe/JSONL/schema-constrained execution, dynamic shell completions (`bash`, `zsh`, `fish`, `powershell`), strict config validation (`--strict-config`), and collision-safe single-letter alias `g`.
- **Dual Upstream Protocols & Device Auth**: Native streaming compatibility with OpenAI (Chat Completions & Responses API) and Anthropic Messages API, explicit effort-to-wire mapping, and RFC 8628-style device pairing authentication.
- **KV-Cache-First Core & Wall-Proof Compaction**: Zero-hardcoding progressive L0/L1 capability activation, 4-zone immutable-to-volatile prefix layout, mathematically wall-proof auto-compaction derived from `(model_max_context, model_max_output)` with fork-prefix summarization, 4-pass ReAct loop, live `steer`/`follow_up` dual queues, and branchable JSONL DAG sessions.
- **Dual-Mode Subagents**: Fast in-process goroutine subagents with byte-identical parent KV prefix forking, plus fast-start OS-isolated subagents with CoW workspace snapshot/clone acceleration (DTFS / Btrfs / XFS / APFS / OverlayFS / Git worktree), sandboxed scratch script execution, and structured summary aggregation.
- **Dynamic Tools & Bidirectional MCP**: Go SDK generic tool registration, per-session isolated dynamic tool add/remove with KV-cache prefix preservation, plus MCP Client & MCP Server (`stdio` and Streamable HTTP).
- **Embeddable Go SDK & Zero-Copy Streaming**: Live `*Runtime` / `*Session` / `*RunHandle` query/control APIs and single-serialization zero-copy SSE/WebSocket streaming bridges with atomic snapshot catch-up and slow-subscriber backpressure isolation.
- **ACP, Server Mode & Multi-Machine Teaming**: Standard IDE Agent Client Protocol (`gag acp`), headless HTTP+SSE/WS/MCP/gRPC-HTTP server (`gag serve` / `gag server`), and multi-machine worker teaming with label scheduling and cascading cancellation.
- **Reusable Web UI Library (`@gag/ui`)**: Zero-framework-dependency React 19 component library and Go-embeddable static bundle (sidebar session filtering & swipe batch ops, right-edge docked feature rail, multi-turn task list, artifact cards with preview, 4-state collapsible composer, and context/cache/compaction usage ring).

## Quick Start

```bash
# Build full binary (with embedded Web UI)
go build -trimpath -o gag ./cmd/gag

# Build minimal headless binary (without embedded Web UI)
go build -trimpath -tags noembedui -o gag-headless ./cmd/gag

# Run tests with race detector
go test -race ./...

# Start the control-plane server
./gag serve --listen 127.0.0.1:8080 --metrics-addr 127.0.0.1:9091
```

## Toolchain & License

- **Go**: Built with Go `1.27.5` (`go.mod` `go 1.27.0`), standard-library-first architecture.
- **Web UI**: React 19 + TypeScript + Vite (`web/`).
- **License**: Licensed under the [BSD Zero Clause License (0BSD)](LICENSE).
