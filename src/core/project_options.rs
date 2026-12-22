//! Project preference keys and retention defaults from core.ProjectOptions.
use super::settings::Settings;
pub const KEEP_AUDIT_BODIES: &str = "project.keepAuditBodies";
pub const BODY_CAP_KB: &str = "project.bodyCapKb";
pub const AUDIT_MEMORY_MB: &str = "project.auditMemoryMb";
pub const WS_MEMORY_MB: &str = "project.wsMemoryMb";
pub const LOG_OUT_OF_SCOPE: &str = "proxy.logOutOfScope";
pub const OUT_OF_SCOPE_CHOICE: &str = "proxy.outOfScopeChoice";
pub const SCOPE_ADVANCED: &str = "scope.advanced";
pub const DEFAULT_AUDIT_MEMORY_MB: i32 = 100;
pub const DEFAULT_WS_MEMORY_MB: i32 = 32;
pub const AUDIT_TOOL: &str = "audit";

pub fn keep_audit_bodies(s: &Settings) -> bool {
    s.get_bool(KEEP_AUDIT_BODIES, false)
}
pub fn body_cap_bytes(s: &Settings) -> usize {
    (s.get_int(BODY_CAP_KB, 0).max(0) as usize).saturating_mul(1024)
}
pub fn audit_memory_bytes(s: &Settings) -> usize {
    (s.get_int(AUDIT_MEMORY_MB, DEFAULT_AUDIT_MEMORY_MB).max(0) as usize)
        .saturating_mul(1024 * 1024)
}
pub fn ws_memory_bytes(s: &Settings) -> usize {
    (s.get_int(WS_MEMORY_MB, DEFAULT_WS_MEMORY_MB).max(0) as usize).saturating_mul(1024 * 1024)
}
pub fn log_out_of_scope(s: &Settings) -> bool {
    s.get_bool(LOG_OUT_OF_SCOPE, true)
}
pub fn out_of_scope_choice(s: &Settings) -> String {
    s.get(OUT_OF_SCOPE_CHOICE, "ask")
}
