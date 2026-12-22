# Vendored Crates

`Cargo.toml` patches three Iced crates via `[patch.crates-io]`:

- `vendor/iced_winit` (`0.14.1`) — window/frame pacing hook (`iced_winit::set_frame_handler`) used by `src/iced_ui/frames.rs`
- `vendor/iced_renderer` (`0.14.0`) — renderer integration paired with the patched `iced_winit` / `iced_tiny_skia`
- `vendor/iced_tiny_skia` (`0.14.1`) — software renderer fixes paired with Iced `0.14`

These crates remain licensed under their original upstream license (**MIT** — Héctor Ramón Jiménez / Iced contributors). Do not remove `vendor/` without updating `[patch.crates-io]` and verifying frame pacing and headless UI layout tests across Windows, Linux, and macOS.
