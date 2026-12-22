# Storage Layout, Build & Packaging

This document describes where Kibo stores local data, how SQLite chat persistence works, and how to build, test, and package Kibo across platforms.

---

## 1. On-Disk Layout (`~/.kibo/`)

Derived by `src/iced_ui/chat/home.rs` using an opaque SHA-256 project identifier (`project/<path>` or `temporary`). The installation directory and the project file's own folder are never modified.

```text
~/.kibo/
├── config.toml                       # storage_version = 1
├── agents/
│   ├── providers/
│   │   ├── config.json               # Non-secret provider metadata (isolated Custom keys)
│   │   └── vault.key                 # 32-byte ChaCha20-Poly1305 master key (0600 / owner DACL)
│   ├── sessions/
│   │   ├── chats.json                # Legacy opt-in plain-text chats (retained intact)
│   │   └── temporary-sessions.db     # SQLite session store for temporary projects
│   ├── goals/                        # Persisted workflow goals per project
│   ├── skills/ & pending/            # Skills & pending review proposals
│   └── memory/                       # Persistent agent notes
├── projects/<sha256-id>/
│   └── sessions/
│       ├── sessions.db               # SQLite session store for named .osrust projects
│       └── sqlite-migrated           # One-time migration marker
├── target_memory/
│   └── <safe_host>.kmem.lz4          # Global LZ4-compressed target knowledge graph & matrix
├── logs/
└── cache/
```

---

## 2. SQLite Session Store (`sessions.db`)

Implemented in `src/iced_ui/chat/sessions_db.rs`:

- **Tables:**
  - `sessions` — `id`, `project_id`, `title`, `kind` (`agent`/`text`), `target_host`, `provider`, `model`, `tools_enabled`, `summary`, `cleared`, `offset_idx`, `legacy_key`, `plan_json`, `goal_meter_json`, `status`, `archived`, `turn_count`, `tool_call_count`, `created_at`, `updated_at`.
  - `messages` — Ordered redacted `user`/`assistant` turns (`ON DELETE CASCADE`).
  - `tool_events` — Bounded (2048-byte max) redacted tool call args & result summaries with evidence pointers (`hist#..`, `attack#../req#..`, `URL:line:col`).
  - `deleted_legacy` — Tombstone table recording `legacy_key`s of deleted migrated chats so they never resurrect.
- **Privacy & Redaction:**
  - Redacts `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `API-Key`, `X-Auth-Token`, `Bearer`/`Basic` tokens, `sk-*` keys, and the active provider API key.
  - Plain-text chats default to memory-only (`record.keep = false`); chats labeled *Conversation in memory only* never write to `chats.json` or `sessions.db`.
  - Agent chats never write transcripts to `chats.json` and provide a per-chat toggle (`Save redacted history (SQLite)`).
- **Safe Resume:** Clicking a saved row in the sidebar opens it directly (no UUIDs or CLI `-c` flags), builds a compact `[Resumed Session]` header, clamps `cleared` / `offset_idx` to loaded turn bounds, and resets agent consent to `Ask First` (`AutonomyPolicy::Manual`).
- **Save As isolation:** Saving a project to a new path wipes in-memory sessions, turns, `db_id`, `saved_sessions`, `resume_header`, and workflow state before loading the new namespace.

---

## 3. Building & Testing

```sh
# Packaging manifest static check
python3 tools/verify_packaging.py        # use `python` on Windows

# Check all targets and build the kibo worker binary
cargo check --locked --all-targets
cargo build --locked -p kibo --bin kibo

# Run test suites
cargo test --locked -p kibo --lib -- --test-threads=1
cargo test --locked -p kibo --bin kibo -- --test-threads=1
cargo test --locked --tests -- --test-threads=1
```

On headless Linux, prefix GUI binary tests with `xvfb-run -a`.

---

## 4. CI Matrix (`.github/workflows/ci.yml`)

Runs on pushes to `main`, `ci/**`, pull requests to `main`, and `workflow_dispatch`:

- `ubuntu-latest` (Linux x64 + headless Xvfb)
- `windows-2025-vs2026` (Windows x64 MSVC)
- `windows-11-arm` (Windows 11 ARM64 MSVC)
- `macos-latest` (macOS)
- `xcode-27` (macOS Xcode 27)
- `fedora:latest` container (builds, validates, installs, and removes the RPM package)

---

## 5. Cross-Platform Packaging (`tools/`, `.github/workflows/release.yml`)

### Local Scripts
- **Windows portable `.exe`:** `build-rust.cmd` → `dist\kibo.exe`
- **Unix portable binary:** `sh build-sandbox.sh` → `dist/kibo`
- **Native installers (`tools/package.py`):**
  - **Windows x64:** WiX 3.14 (`tools/packaging/windows.wxs`) → `kibo-<version>-x64.msi` + versioned portable `kibo-<version>-windows-x86_64.exe` (per-user install under `LocalAppData\Programs\Kibo`, Start Menu shortcut, `.osrust` file association) + `.sha256`.
  - **Windows ARM64:** WiX v4 CLI (`tools/packaging/windows-arm64.wxs`, `-arch arm64`, `WixToolset.UI.wixext`) → `kibo-<version>-arm64.msi` + versioned portable `kibo-<version>-windows-aarch64.exe` + `.sha256`.
  - **Optional Windows Authenticode signing:** Runs `signtool.exe` when `KIBO_WIN_CERT_PFX` and `KIBO_WIN_CERT_PASSWORD` are set (decoded from `KIBO_WIN_CERT_B64` in CI and removed in an `always()` cleanup step).
  - **Linux:** `dpkg-deb` + `dpkg-shlibdeps` → `kibo_<version>-1_<arch>.deb`, `rpmbuild` (`tools/packaging/kibo.spec`) → `kibo-<version>-1.<arch>.rpm`, and versioned portable `kibo-<version>-linux-<arch>` + `.sha256`.
  - **macOS:** Bundles `Kibo.app` (`iconutil`, `Info.plist`) + `pkgbuild` → `kibo-<version>-<arch>.pkg` and versioned portable `kibo-<version>-macos-<arch>` (supports optional Developer ID signing & `notarytool` notarization) + `.sha256`.

### Release Workflow (`.github/workflows/release.yml`)
- Pins Linux builds to **`ubuntu-26.04`** LTS, Windows x64 to **`windows-2025-vs2026`**, Windows ARM64 to **`windows-11-arm`**, and macOS to **`macos-latest`**.
- Runs `tools/verify_packaging.py` and `tools/package.py` on every matrix runner, uploads versioned artifacts (`retention-days: 14`) for `workflow_dispatch` dry-runs, and on `v*` tags generates a unified **`SHA256SUMS.txt`** and publishes all installers and portable binaries directly to **GitHub Releases** via `softprops/action-gh-release@v3`.
- Signing and notarization secrets are optional: unsigned / ad-hoc builds succeed when secrets are unset, and temporary certificates/keychains are always cleaned up afterwards.
