# gag

[English](README.md)

`gag` 是基于最新稳定版 Go 打造的独立通用 Agent 执行 CLI、嵌入式 Go SDK 运行时、标准化可复用会话 Web 组件库（`@gag/ui`）以及 MCP / ACP / Server 多机协作平台。

> **当前状态**：核心功能已完成实现并持续加固，涵盖 CLI/TUI、嵌入式 Go SDK（`pkg/gag`）、无头控制面服务（`gag serve` / `gag server`）、MCP/ACP/Cluster 协议以及 React 19 `@gag/ui` 前端组件库。

## 核心能力

- **CLI 交互与无头执行**：交互式 TUI、管道与无头 JSONL / JSON Schema 约束模式、多 Shell 动态补全（`bash`/`zsh`/`fish`/`powershell`）、`--strict-config` 严格校验及冲突安全的默认单字母别名 `g`。
- **双上游协议与设备登录认证**：原生流式兼容 OpenAI（Chat Completions / Responses）与 Anthropic Messages 协议、显式思考档位线缆映射与终端设备配对登录。
- **前缀复用优先与壁垒安全自动压缩**：零硬编码 L0/L1 按需能力激活、4-Zone KV-Cache 不可变前缀编排、基于 `(model_max_context, model_max_output)` 自动推导的安全压缩公式与 Fork-Prefix 热缓存摘要、4-Pass ReAct 调度、实时 `steer`/`follow_up` 双队列与 JSONL DAG 会话树。
- **双模式 Subagent**：低开销高并发轻量 Goroutine 子代理（100% 父前缀 Fork 复用），以及支持 CoW 快照/克隆（DTFS / Btrfs / XFS / APFS / OverlayFS / Git Worktree）与 OS 沙箱的快启隔离 Subagent，支持隔离临时脚本执行与结构化摘要汇总。
- **动态工具与 MCP 双向互通**：业务侧 Go 泛型工具注册、按会话严格隔离且 KV 无损的动态增删工具，以及基于官方 Go SDK 的 MCP Client 与 MCP Server（`stdio` 与 Streamable HTTP）。
- **嵌入式 Go SDK 与零拷贝流**：启动后通过返回实例引用实时查询/控制会话资源，并通过单次序列化共享缓冲的零拷贝流式接口直通业务 WS / SSE 通道。
- **ACP、Server 模式与多机 Subagent 组队**：支持 IDE 标准 `gag acp`、`gag serve`（别名 `gag server`）控制面，以及多机 Worker 注册发现、MCP 暴露与端到端级联取消。
- **标准化可复用 Web 组件库（`@gag/ui`）**：React 19 零框架依赖核心与 Go Embed 静态包，内置侧边栏过滤与划选、右侧贴边功能栏、Task List、产物 Card、四态折叠输入框及 Usage 小圆圈。

## 快速开始

```bash
# 构建完整二进制（含内嵌 Web UI）
go build -trimpath -o gag ./cmd/gag

# 构建精简无头二进制（不含内嵌 Web UI）
go build -trimpath -tags noembedui -o gag-headless ./cmd/gag

# 运行并发竞态检测测试
go test -race ./...

# 启动控制面服务
./gag serve --listen 127.0.0.1:8080 --metrics-addr 127.0.0.1:9091
```

## 工具链与开源许可

- **Go 版本**：构建锁定 Go `1.27.5`（`go.mod` 指令 `go 1.27.0`），标准库优先。
- **Web UI**：React 19 + TypeScript + Vite（`web/`）。
- **许可证**：采用最开放的 [BSD Zero Clause License (0BSD)](LICENSE)。
