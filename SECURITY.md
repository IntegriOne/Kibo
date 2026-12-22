# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |
| `< 0.1.0` | No |

---

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities in public GitHub issues or pull requests.

Use **GitHub Private Vulnerability Reporting (Security Advisories)** on this repository to submit a report privately. Include:

- Affected component (e.g. proxy listener, Intruder sandbox, MCP server, AI vault/session storage)
- Kibo version and OS / architecture
- Clear reproduction steps or a minimal proof of concept
- Expected vs. actual security impact

Maintainers will acknowledge the report, assess severity, coordinate a fix, and credit reporters who wish to be acknowledged once a patch is available.

---

## Security Architecture & Boundaries

Kibo is designed with defense-in-depth across its major execution surfaces:

### 1. OS Sandboxing
- **Intruder worker (`kibo --type=intruder-worker`):** Runs live attacks in a short-lived subprocess with minimal inherited handles, bounded worker threads/memory, no child process spawning, and OS write containment while allowing outbound network access to targets (`src/intruder/sandbox.rs`).

### 2. Local MCP Server Safety
- Binds strictly to loopback (`http://127.0.0.1:<port>/mcp`).
- Authenticates requests with a 43-character Base64URL bearer token (`src/mcp/mcp_stdio.rs`).
- Enforces `Project::scope`, optional wildcard `auto_approve_targets`, and an explicit user toggle `allow_active_http` (default **`false`**).
- Headless stdio mode (`kibo --mcp-stdio <project.osrust>`) keeps active HTTP disabled unless `--allow-http` is explicitly supplied.

### 3. AI Agent Safety & Prompt-Injection Hygiene
- **Encrypted API key vault:** Provider secrets are sealed with `ChaCha20-Poly1305` under a per-install 32-byte `vault.key` protected by owner-only permissions (`core::private_files`, DACL / `0600`) and returned wrapped in `Zeroizing<String>` (`src/agents/vault.rs`).
- **Hardline Safety Floor & Scope Gate:** Blocks out-of-scope hosts, destructive routes (such as `/logout`, `/delete-account`), and path traversal regardless of autonomy mode.
- **Safe session resume:** Resuming a saved agent session from `sessions.db` **always** resets consent to `Ask First` (`AutonomyPolicy::Manual`) and never auto-replays in-flight requests.
- **Untrusted target framing:** Raw target HTTP/WS/JS/Intruder tool outputs are wrapped via `wrap_untrusted_http_output` (`untrusted_target_data: true`, `security_notice`).
- **No cookie/auth forwarding on asset fetch:** `fetch_web_assets` performs unauthenticated GETs only, enforces SSRF guards per hop, and validates JavaScript content types.

### 4. Local Storage Redaction & Privacy
- `sessions.db` redacts `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `API-Key`, `X-Auth-Token`, `Bearer`/`Basic` tokens, `sk-*` keys, and the active provider API key before writing messages or tool summaries (capped at 2048 bytes).
- Text chats default to memory-only (`record.keep = false`); chats labeled *Conversation in memory only* are never written to `chats.json` or `sessions.db`.
- Agent chats never write transcripts to plain-text `chats.json`; redacted SQLite persistence can be disabled per chat via `Save redacted history (SQLite)`.
- Target Memory (`.kmem.lz4`) rejects sensitive secrets in facts, notes, locations, and evidence references.

---

## Known Security Limitations

- **Unsigned release builds:** Current packaging workflows do not yet ship Authenticode (Windows) or Apple Developer ID / notarized (macOS) signatures. Verify downloaded artifacts using `.sha256` checksums.
- **Collaborator:** `src/collaborator/` currently supports offline review of previously recorded interaction logs only — no hosted callback server is bundled.
- **Local CA trust:** Installing Kibo's generated proxy root CA into your OS or browser trust store enables HTTPS interception. Treat the CA private key as sensitive and remove the trust entry when finished.
