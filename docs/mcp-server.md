# Built-in MCP Server

Kibo ships a built-in **Model Context Protocol (MCP)** server (`src/mcp/`) with desktop UI controls (`src/iced_ui/tools/mcp.rs`, `mcp_bridge.rs`) and a headless stdio mode (`kibo --mcp-stdio`). External MCP clients (such as coding agents or desktop assistants) can inspect and operate Kibo through strict scope and permission controls.

---

## 1. Transports & Entry Points

### Desktop loopback server

Kibo starts a local text service at **`http://127.0.0.1:9877/mcp`** by default. The **MCP** tab shows the running address, a **Copy endpoint** button and the runtime tool catalog.

Any local client can convert text it supplies using URL or Base64 encoding and decoding. These four tools require no token and have no access to the open project. The server rejects requests with a browser Origin header. The panel shows the last tool name, time and access decision without displaying its input.

To change the port, stop the service, enter a port from 1024 to 65535 and press Enter. Kibo remembers the last successful text service port on this device. If the port is busy, Kibo reports the conflict and stays stopped. Turn off **Start text tools with Kibo** to keep the listener off at the next launch.

The catalog also lists project tools so users can review what is restricted. Project access always requires a separate manual decision and a bearer token. Kibo never restores project access at startup.

### Headless Stdio Mode
Run directly against a saved `.osrust` project without launching the GUI:

```sh
# Read-only by default (active HTTP disabled)
kibo --mcp-stdio path/to/project.osrust

# Explicitly allow active HTTP requests (still checked against Project::scope)
kibo --mcp-stdio path/to/project.osrust --allow-http
```

`maybe_run_mcp_stdio()` (`src/iced_ui/main.rs`) hydrates saved HTTP/WS history, scanner issues, Organizer items, scope, and upstream proxies from the project file and serves line-delimited JSON-RPC over stdin/stdout.

### Stdio-to-Loopback Relay (`src/mcp/mcp_stdio.rs`)
Translates line-delimited JSON-RPC from stdio-only MCP clients to Kibo's loopback HTTP endpoint, rejecting non-loopback URLs and invalid bearer tokens.

---

## 2. Access Policy & Safety Controls

`McpAccessPolicy` (`src/mcp/mcp_server.rs`) and `DesktopMcpBridge` (`src/iced_ui/tools/mcp_bridge.rs`) enforce:

- **Project `Scope`:** All outbound active actions validate target hosts/ports against the project's include/exclude scope rules.
- **`auto_approve_targets`:** Optional allowlist of hosts/wildcards/ports (e.g. `example.com, *.api.example.com, 127.0.0.1:8080`).
- **`allow_active_http`:** Explicit user toggle, **default `false`**. Outbound HTTP send tools are blocked until enabled.
- **Bounded search (`src/mcp/mcp_search.rs`):** Pure-Rust matcher with a shared character-inspection budget to protect against catastrophic regex/search overhead.
- **Queued UI mutations:** Control calls (`set_task_execution_engine_state`, `set_proxy_intercept_state`, `set_active_editor_contents`) queue changes safely for the Iced desktop shell to apply on its event loop.

---

## 3. Exposed MCP Tool Catalog (34 Tools)

Defined in `src/mcp/mcp_server.rs`:

### Proxy & Traffic History
- `get_proxy_http_history`
- `get_proxy_http_history_regex`
- `get_proxy_websocket_history`
- `get_proxy_websocket_history_regex`
- `get_http_traffic` / `get_http_traffics`
- `get_websocket_traffic` / `get_websocket_traffics`

### Organizer & Scanner
- `get_organizer_items` / `get_organizer_items_regex` / `get_organizer_item`
- `get_scanner_issues` / `get_scanner_issue`

### Repeater, Intruder & Active HTTP
- `create_repeater` / `create_repeater_tab` / `create_repeater_tab_http2`
- `send_http1_request` / `send_http2_request` *(requires `allow_active_http` + scope)*
- `send_to_intruder`

### Collaborator (Offline Review)
- `generate_collaborator_payload`
- `get_collaborator_interactions`

### Options & Desktop Control
- `output_project_options` / `set_project_options`
- `output_user_options` / `set_user_options`
- `set_proxy_intercept_state`
- `set_task_execution_engine_state`
- `get_active_editor_contents` / `set_active_editor_contents`

### Encoding & Utility Helpers
- `base64_encode` / `base64_decode`
- `url_encode` / `url_decode`
- `generate_random_string`

> **Note:** Kibo's newer internal AI agent tools (`.kmem.lz4` Target Memory, Web Memory, JS AST call graph, full Intruder sandbox lifecycle, and synchronized single-packet Repeater groups) currently live in `src/agents/tools.rs`. Exposing selected subsets over MCP is tracked on [ROADMAP.md](../ROADMAP.md).
