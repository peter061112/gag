# Third-Party Licenses

`gag` itself is licensed under the BSD Zero Clause License (`0BSD`); see [LICENSE](LICENSE).

All direct runtime dependencies in both the Go module (`go.mod`) and the embedded/published Web UI workspace (`web/`) are vetted permissive open-source licenses (`0BSD`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Apache-2.0`, `MPL-2.0`). No GPL/AGPL dependencies are included.

## Go Standard Library

- **Go Standard Library** (`go 1.27`) — BSD-3-Clause License (Copyright The Go Authors, https://go.dev/LICENSE)

## Direct Go Module Dependencies (`go.mod`)

| Module | Version | License | Upstream |
| --- | --- | --- | --- |
| `github.com/BurntSushi/toml` | `v1.6.0` | MIT | https://github.com/BurntSushi/toml |
| `github.com/charmbracelet/bubbletea` | `v1.3.11` | MIT | https://github.com/charmbracelet/bubbletea |
| `github.com/charmbracelet/lipgloss` | `v1.1.0` | MIT | https://github.com/charmbracelet/lipgloss |
| `github.com/charmbracelet/x/term` | `v0.2.1` | MIT | https://github.com/charmbracelet/x |
| `github.com/coder/acp-go-sdk` | `v0.20.0` | MIT | https://github.com/coder/acp-go-sdk |
| `github.com/coder/websocket` | `v1.8.17` | ISC | https://github.com/coder/websocket |
| `github.com/creack/pty` | `v1.1.24` | MIT | https://github.com/creack/pty |
| `github.com/go-sql-driver/mysql` | `v1.11.0` | MPL-2.0 | https://github.com/go-sql-driver/mysql |
| `github.com/jackc/pgx/v5` | `v5.13.0` | MIT | https://github.com/jackc/pgx |
| `github.com/modelcontextprotocol/go-sdk` | `v1.9.1` | MIT | https://github.com/modelcontextprotocol/go-sdk |
| `github.com/redis/go-redis/v9` | `v9.24.1` | BSD-2-Clause | https://github.com/redis/go-redis |
| `github.com/spf13/cobra` | `v1.10.2` | Apache-2.0 | https://github.com/spf13/cobra |
| `golang.org/x/sys` | `v0.51.0` | BSD-3-Clause | https://cs.opensource.google/go/x/sys |
| `gopkg.in/yaml.v3` | `v3.0.1` | MIT / Apache-2.0 | https://github.com/go-yaml/yaml |
| `modernc.org/sqlite` | `v1.64.0` | BSD-3-Clause | https://gitlab.com/cznic/sqlite |

> Note: The default `cmd/gag` binary (both standard and `-tags noembedui` headless variants) avoids linking heavy external DB/Redis drivers (`pgx/v5`, `go-redis/v9`, `mysql`, `sqlite`) unless explicitly imported by host Go SDK consumers (`pkg/store/*`, `pkg/ha`).

## Web UI Workspace Dependencies (`web/package.json`)

| Package | Version | License | Role |
| --- | --- | --- | --- |
| `react` / `react-dom` | `^19.3.1` | MIT | Peer / app runtime for `@gag/ui` and `@gag/web-app` |
| `typescript` | `^5.9.3` | Apache-2.0 | Build-time type checking |
| `vite` | `7.2.2` | MIT | Build-time static bundler |
| `@vitejs/plugin-react` | `4.7.0` | MIT | Build-time React JSX transform |
| `vitest` / `@vitest/coverage-v8` | `3.2.7` | MIT | Dev-only unit & coverage runner |
| `@types/react` / `@types/react-dom` | `^19.3.x` | MIT | Dev-only TypeScript definitions |

`@gag/ui-core` has zero runtime dependencies. `@gag/ui` has zero MUI dependencies and only declares `react` / `react-dom` as peer dependencies.
