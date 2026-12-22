//! A guest for the experimental number panel. No Kibo or Iced dependency.

// SAFETY: These two symbols have unique names in this standalone Wasm module.
#[unsafe(no_mangle)]
pub extern "C" fn kibo_init() -> i32 {
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn kibo_update(event: i32, current: i32) -> i32 {
    match event {
        1 => current.saturating_add(1).min(999_999),
        2 => current.saturating_sub(1).max(0),
        3 => 0,
        _ => current,
    }
}
