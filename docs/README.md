# Kibo Documentation

Welcome to the technical documentation for **Kibo** (`v0.1.1`, Rust 2024, `AGPL-3.0-only`). Every guide in this directory is derived directly from the repository source code.

## Guide Index

| Document | Focus |
|---|---|
| [architecture.md](architecture.md) | Layered architecture, desktop tabs, chat sub-tabs, internal multi-process modes, and vendored crates |
| [Extensions](extensions/README.md) | Folder selection, list controls, settings, and the scope of the desktop UI |
| [proxy-and-testing.md](proxy-and-testing.md) | HTTP/HTTPS & WebSocket MITM listener, Repeater, single-packet group send, sandboxed Intruder, Scanner, and workbench tools |
| [agents-and-orchestrator.md](agents-and-orchestrator.md) | Native AI agents, 7 providers, vault, 27 live tools, Orchestrator phases, `PhaseLoopGuard`, and the `Examples` tab |
| [memory-and-js-graph.md](memory-and-js-graph.md) | Global `.kmem.lz4` Target Memory, project Web Memory, SQLite FTS5/BM25 index, static JS AST call graph, and loader strategies |
| [mcp-server.md](mcp-server.md) | Built-in MCP server (34 tools), loopback bearer auth, scope/approval policy, headless `--mcp-stdio`, and stdio relay |
| [storage-and-build.md](storage-and-build.md) | `~/.kibo/` layout, `sessions.db` schema & redaction, build/test commands, CI matrix, and cross-platform packaging |

## Root References

- [README.md](../README.md) — Overview and quick start
- [ROADMAP.md](../ROADMAP.md) — Completed milestones and planned work
- [CONTRIBUTING.md](../CONTRIBUTING.md) — Development setup, checks, and PR checklist
- [SECURITY.md](../SECURITY.md) — Security architecture, platform limitations, and vulnerability reporting
- [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) — Community standards
