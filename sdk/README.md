# Kibo Extension SDK (Multi-Language Out-of-Process IPC)

Kibo extensions run as isolated child processes communicating with Kibo over **line-delimited JSON-RPC 2.0 (NDJSON)** on `stdin` / `stdout`, with `stderr` captured into the extension's **Errors** tab.

You can write extensions in **Python, Node.js/TypeScript, Go, Rust, or any language** that reads/writes JSON lines.

## Quickstart

1. Create a folder containing `extension.json` (or `kibo-extension.json`) and your entrypoint script/binary.
2. In Kibo, open **Extensions → Installed → Add** and select that folder.
3. Kibo detects the manifest, starts the extension, and renders its dynamic UI in the **UI** tab.

Included ready-to-use example extensions:
- `sdk/examples/header_auditor_py` (Python) — Passive Security Header Auditor with live filterable table, toggler, `issues.add`, and per-project state persistence.
- `sdk/examples/secret_hunter_py` (Python) — Secret & JWT Leak Hunter with `SplitPane` inspector, redacted `CodeBlock`, **Send to Repeater** (`repeater.send`), **Save to Organizer** (`organizer.add`), and `issues.add`.
- `sdk/examples/api_mapper_node` (Node.js ESM) — JSON/REST API Endpoint & Parameter Mapper with `KeyValue`, `Progress`, and delta table streaming (`ui.append_table_rows`).
- `sdk/examples/cors_auditor_go` (Go) — Passive CORS & Cookie Misconfiguration Auditor using the zero-dependency Go SDK (`sdk/go`), with `SplitPane` inspector, redacted cookie evidence, **Send CORS PoC to Repeater** (`repeater.send`), `organizer.add`, `issues.add`, and per-project state persistence. Runs out-of-the-box via `go run .` (or compile to a native binary with `go build -o cors_auditor .` and update `command` in `extension.json`).

## Manifest (`extension.json`)

```json
{
  "api_version": 1,
  "id": "kibo.header-auditor",
  "name": "Security Header Auditor",
  "version": "1.0.0",
  "description": "Checks HTTP responses for missing security headers.",
  "author": "You",
  "command": "python3",
  "args": ["-u", "main.py"],
  "permissions": ["http_read", "issues_write", "ui_tab", "project_state"],
  "subscriptions": {
    "in_scope_only": false,
    "methods": [],
    "mime_types": ["html", "json"],
    "events": ["http_completed", "project_switched"]
  }
}
```

### Capabilities (`permissions`)
- `http_read`: Receive `event.http_completed` notifications and call `exchange.get_body`.
- `http_modify`: Handle synchronous `hook.http_request` calls (enforced fail-open timeout, default 2000ms).
- `http_send`: Reserved for extension-originated HTTP requests (tagged `ext:<id>` to prevent infinite loops).
- `issues_write`: Submit findings via `issues.add`.
- `organizer_write`: Save notes/items via `organizer.add`.
- `repeater_send`: Create Repeater drafts via `repeater.send`.
- `ui_tab`: Render declarative UI via `ui.render` and `ui.append_table_rows`.
- `context_menu`: Receive context menu actions.
- `project_state`: Persist per-project JSON state via `project.set_state` / `project.get_state`.

## Protocol Summary

### Host → Extension
- `kibo.init` — Sent on startup with `api_version`, `project_name`, `project_profile`, `saved_state`.
- `event.http_completed` — Async HTTP metadata + headers + bounded body preview (filtered by `subscriptions` and guarded against `ext:<id>` self-loops).
- `event.project_switched` — Sent when the active Kibo project changes, carrying the new project's `saved_state`.
- `ui.event` — Emitted when the user interacts with a button, text input, checkbox, toggler, or table row in your extension UI.
- `hook.http_request` *(request)* — Optional synchronous request hook with fail-open timeout (`hook_timeout_ms`).

### Extension → Host
- `ui.render` — Replace the declarative `UiNode` tree for a surface (`column`, `row`, `card`, `scrollable`, `split_pane`, `text`, `heading`, `badge`, `button`, `text_input`, `checkbox`, `toggler`, `table`, `code_block`, `key_value`, `progress`, `divider`).
- `ui.append_table_rows` — Delta-append rows to a named `Table` without resending the full tree.
- `ui.toast` — Show a status/toast notification in Kibo.
- `log.output` / `log.error` — Append lines to the extension's **Output** or **Errors** tab.
- `issues.add` / `organizer.add` / `repeater.send` — Integrate findings and requests into Kibo's native tools.
- `project.set_state` / `project.get_state` — Save/read per-project JSON state inside `.osrust` project files.
- `exchange.get_body` — Lazily fetch full request/response body for a recorded exchange index.
