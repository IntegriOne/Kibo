# Kibo

**Kibo** is a pure-Rust desktop web security workbench built with [`iced 0.14`](https://iced.rs). It combines a local HTTP/HTTPS and WebSocket intercepting proxy, Repeater, synchronized single-packet group send, an OS-sandboxed Intruder, passive/active scanning engines, a built-in Model Context Protocol (MCP) server, and native AI agents with graph-backed memory and static JavaScript call graph analysis.

> **Version:** `0.1.1` · **Edition:** Rust 2024 (`rust-version = 1.100`) · **License:** [`AGPL-3.0-only`](LICENSE)

> **Authorization notice:** Kibo is intended strictly for authorized security testing, development debugging, and educational use on systems you own or have explicit written permission to test.

---

## Key Features

- **Local HTTP/HTTPS & WebSocket Proxy** — Live HTTP/1.1, HTTP/2, and WebSocket listener with a local Certificate Authority (`rcgen`), custom certificate loading, SPKI fingerprinting, intercept queue, match/replace rules, response modifiers, upstream proxy chaining, HAR import/export, and live WebSocket frame tracking.
- **Repeater & Synchronized Single-Packet Groups** — Dedicated HTTP/1.1, HTTP/2, and WebSocket tabs with 1-based UI numbering and synchronized group sending (`SinglePacketH2` / `LastByteRelease`).
- **OS-Sandboxed Intruder** — Executes live fuzzing and brute-force attacks inside an isolated subprocess (`kibo --type=intruder-worker`) with Sniper, Battering Ram, Pitchfork, and Cluster Bomb modes, payload generators/processors, SQLi wordlists, grep match/extract, and baseline `#0` deltas.
- **Native AI Agents & Orchestrator** — Built-in chat workspace supporting 7 providers (`OpenAI`, `Anthropic`, `GLM / Z.ai`, `DeepSeek`, `Custom API`, `Codex` CLI, `Claude` CLI), an encrypted API key vault (`ChaCha20-Poly1305`), **27 live internal tools**, dynamic model routing, adaptive reasoning, phased execution (`ReconPassive`, `ReconWithFetch`, `Testing`, `DiscoveryExpansion`, `Full`), `ReconStage` 1–6 tracking, deterministic anti-loop guards (`PhaseLoopGuard`), and a built-in English **Examples** sub-tab.
- **Persistent Graph Memory & JS AST Call Graph** — Global LZ4-compressed per-target memory (`.kmem.lz4`) with test-coverage matrix and provenance, paired with project-scoped raw HTTP/JS Web Memory, a SQLite FTS5/BM25 metadata index with freshness digests, and static JavaScript AST call graph tracing (`js_symbols`, `callers`, `callees`, `js_trace`).
- **Click-to-Resume SQLite Sessions** — Redacted `sessions.db` history with search, `All`/`Agent`/`Text`/`Archived` filters, `/clear` boundary persistence, one-time legacy `chats.json` migration with deletion tombstones, and automatic `Ask First` consent reset on resume.
- **Built-in MCP Server** — Local URL and Base64 conversions start at `http://127.0.0.1:9877/mcp` by default without a token. The MCP tab shows the runtime catalog and remembers the local port. Project access requires manual approval and bearer authentication.
- **Full Security Workbench** — `Dashboard`, `Target` (scope, site map, diff), `Scanner` / passive engine, `Collaborator` (offline interaction review), `Sequencer`, `Decoder` (`codec`), `Comparer`, `Logger`, `Organizer`, `Discover`, and report export (HTML/JSON/XML/HAR).

---

## Quick Start

### Prerequisites

- **Rust** `1.100+`
- **Python 3** (for `tools/verify_packaging.py` and `tools/package.py`)
- **Linux system libraries** (Debian/Ubuntu): `pkg-config cmake bubblewrap fonts-liberation libfontconfig1-dev libfreetype-dev libx11-dev libx11-xcb-dev libxcb1-dev libxcursor-dev libxi-dev libxrandr-dev libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev libgtk-3-dev`
- **Windows:** MSVC Build Tools (WiX Toolset 3.14 optional for building `.msi`)
- **macOS:** Xcode Command Line Tools

### Build and Run

```sh
# Build the desktop + worker binary (required by the Intruder worker)
cargo build --locked -p kibo --bin kibo

# Run the desktop application
cargo run --locked -p kibo --bin kibo

# Run headless MCP over stdio against a saved project (read-only by default)
cargo run --locked -p kibo --bin kibo -- --mcp-stdio path/to/project.osrust

# Enable active HTTP requests in headless MCP mode (still scope-checked)
cargo run --locked -p kibo --bin kibo -- --mcp-stdio path/to/project.osrust --allow-http
```

### Verify & Test

```sh
python3 tools/verify_packaging.py
cargo check --locked --all-targets
cargo test --locked -p kibo --lib -- --test-threads=1
cargo test --locked -p kibo --bin kibo -- --test-threads=1
cargo test --locked --tests -- --test-threads=1
```

See [docs/storage-and-build.md](docs/storage-and-build.md) for platform packaging (`.exe`, `.msi`, `.deb`, `.rpm`, `.pkg`).

---

## Documentation

| Document | Contents |
|---|---|
| [docs/README.md](docs/README.md) | Documentation index and reading order |
| [docs/architecture.md](docs/architecture.md) | Layered architecture, 15 desktop tabs, 14 chat sub-tabs, and multi-process modes |
| [docs/extensions](docs/extensions/README.md) | Extensions UI, local folder selection, and current limits |
| [docs/proxy-and-testing.md](docs/proxy-and-testing.md) | Proxy listener, CA/MITM, Repeater, single-packet groups, Intruder sandbox, Scanner, and tools |
| [docs/agents-and-orchestrator.md](docs/agents-and-orchestrator.md) | 7 providers, 27 live tools, Orchestrator phases, `PhaseLoopGuard`, and `Examples` tab |
| [docs/memory-and-js-graph.md](docs/memory-and-js-graph.md) | `.kmem.lz4` Target Memory, Web Memory, SQLite FTS5 index, and static JS AST call graph |
| [docs/mcp-server.md](docs/mcp-server.md) | Built-in MCP server, 34 MCP tools, bearer auth, scope policy, and stdio mode |
| [docs/storage-and-build.md](docs/storage-and-build.md) | `~/.kibo/` layout, `sessions.db`, encrypted vault, build commands, CI matrix, and installers |

Project governance and planning:

- [ROADMAP.md](ROADMAP.md) — Completed milestones (listener, agents, MCP) and planned work
- [CONTRIBUTING.md](CONTRIBUTING.md) — Development workflow, testing rules, and pull request checklist
- [SECURITY.md](SECURITY.md) — Security model, platform limitations, and vulnerability reporting
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Community standards

---

## Repository Layout

```text
.
├── Cargo.toml                 # Workspace root (kibo v0.1.1, edition 2024)
├── build-rust.cmd             # Windows release build script -> dist/kibo.exe
├── build-sandbox.sh           # Unix release build script -> dist/kibo
├── src/
│   ├── agents/                # Providers, vault, runtime, orchestrator, tools, kibo/ memory & JS AST
│   ├── proxy/                 # Local HTTP/HTTPS & WebSocket MITM listener, CA, rules, capture DB
│   ├── repeater/              # HTTP/1.1, HTTP/2, WebSocket tabs, and group send engine
│   ├── race/                  # Single-packet H2, last-byte release, and parallel batch sender
│   ├── intruder/              # Attack engine, generators, processors, grep, SQLi lists, OS sandbox
│   ├── engine/ & scanner/     # Passive/active checks, auth flows, crawl watch, scan configs
│   ├── mcp/                   # Streamable HTTP MCP server (34 tools), stdio relay, bounded search
│   ├── iced_ui/               # Pure-Rust desktop shell (15 tabs, Chat, Extensions, MCP UI)
│   └── core/, target/, ...    # Shared HTTP model, scope, settings, decoder, comparer, reports
├── tests/                     # Integration and end-to-end test suites
├── tools/                     # package.py, verify_packaging.py, WiX/RPM/desktop/macOS templates
└── vendor/                    # Vendored iced_winit, iced_renderer, iced_tiny_skia
```

---

## License

Kibo is licensed under the **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)**. See [LICENSE](LICENSE) for full terms.
