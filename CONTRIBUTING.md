# Contributing to Kibo

Thank you for contributing to Kibo. Please read [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) and [SECURITY.md](SECURITY.md) before opening a pull request.

---

## Development Setup

### Requirements

- **Rust** `1.100+` (Edition `2024`) with `clippy`:
  ```sh
  rustup component add clippy
  ```
- **Python 3** (for packaging verification scripts)
- **Linux** system packages (Ubuntu/Debian):
  ```sh
  sudo apt-get update
  sudo apt-get install -y --no-install-recommends \
    pkg-config cmake bubblewrap fonts-liberation libfontconfig1-dev \
    libfreetype-dev libx11-dev libx11-xcb-dev libxcb1-dev libxcursor-dev \
    libxi-dev libxrandr-dev libxkbcommon-dev libxkbcommon-x11-dev \
    libwayland-dev libgtk-3-dev xvfb
  ```
- **Windows:** Visual Studio MSVC Build Tools (WiX Toolset 3.14 only if packaging `.msi`)
- **macOS:** Xcode Command Line Tools

---

## Standard Verification Workflow

Run the same checks enforced by `.github/workflows/ci.yml` before submitting changes:

```sh
# 1. Verify packaging manifests
python3 tools/verify_packaging.py        # use `python` on Windows

# 2. Check all targets and build the kibo worker binary
cargo check --locked --all-targets
cargo build --locked -p kibo --bin kibo

# 3. Run library, UI binary, and integration tests
cargo test --locked -p kibo --lib -- --test-threads=1
cargo test --locked -p kibo --bin kibo -- --test-threads=1   # prefix with `xvfb-run -a` on headless Linux
cargo test --locked --tests -- --test-threads=1
```

> **Note:** Always build `kibo` (`cargo build --locked -p kibo --bin kibo`) before running tests that spawn worker subprocesses (such as Intruder sandbox tests).

---

## Coding & Architecture Guidelines

- **Keep changes locked:** Do not modify `Cargo.toml` or `Cargo.lock` unless the change explicitly requires a dependency update, and keep `--locked` CI passing.
- **No silent error swallowing:** Propagate SQLite, I/O, and parsing errors explicitly instead of falling back to defaults or silently skipping rows.
- **Respect security boundaries:**
  - Never bypass `Project::scope`, the Hardline Safety Floor, or `allow_active_http` (default `false` in MCP).
  - Never log or persist plaintext API keys, `Authorization`, `Cookie`, or `Set-Cookie` headers to `sessions.db`, `chats.json`, or `.kmem.lz4` Target Memory.
  - Wrap target-controlled HTTP/WS/JS tool outputs via `wrap_untrusted_http_output`.
  - Keep the Intruder sandbox fail-closed when OS prerequisites are missing.
- **One-based UI numbering:** Repeater tabs (`info.number`) and Intruder sheets (`Sheet.number`) are exposed as 1-based IDs to users and agents; translate to 0-based indices only internally.
- **Clippy & formatting:** Keep builds warning-free (`[lints.clippy] all = "warn"`) and run `cargo fmt --check` on touched files.
- **Documentation parity:** When changing tool schemas, phase allowlists, MCP endpoints, or storage paths, update the matching guide under [docs/](docs/README.md) and keep [ROADMAP.md](ROADMAP.md) accurate.

---

## Pull Request Checklist

- [ ] Focused, minimal diff with no unrelated edits.
- [ ] New behavior and bug fixes include targeted unit or integration tests.
- [ ] All relevant verification commands pass with zero compiler warnings.
- [ ] No secrets, tokens, or personal project files (`.osrust`, `.kmem.lz4`, `sessions.db`) are committed.
- [ ] Documentation updated where behavior, commands, or contracts changed.
- [ ] Security-sensitive changes are clearly called out for review.

---

## Reporting Bugs & Security Issues

- Use **GitHub Issues** for reproducible bugs and feature requests (never include credentials, private target URLs, or unredacted captures).
- Report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
