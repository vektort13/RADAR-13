// Structured Windows-security metadata. No capability or enforcement is inferred.
export const SECURITY_FAMILIES = Object.freeze(["protection", "persistence", "access", "driver", "credentials", "execution", "ransomware"]);
export const SECURITY_KINDS = Object.freeze({
  protection_changed: "protection", persistence_changed: "persistence", admin_group_changed: "access", remote_logon: "access",
  log_cleared: "protection", driver_loaded: "driver", process_access: "credentials", process_launch: "execution",
  recovery_changed: "ransomware", file_mutation: "ransomware", canary_changed: "ransomware", process_tampering: "execution",
});
export const SECURITY_ORIGINS = Object.freeze(["event_log", "registry_snapshot", "service_snapshot", "task_snapshot", "wmi_snapshot", "handle_sample", "file_watch", "process_telemetry", "driver_snapshot"]);
export const SECURITY_FLAGS = Object.freeze([
  "disabled", "enabled", "added", "removed", "updated", "broad_scope", "user_writable", "recent_file", "unsigned", "untrusted",
  "elevated", "system_account", "browser_parent", "document_parent", "script_host", "encoded", "downloads_payload", "executes_payload",
  "autorun", "known_vulnerable", "dangerous_access", "lsass_target", "new_account", "failed_logons", "external_address", "read", "write",
  "rename", "delete", "multiple_directories", "extension_changed", "high_volume", "denied", "baseline", "approved_context", "requested", "privilege_granted",
]);
export const SECURITY_CHECK_STATES = Object.freeze(["enabled", "disabled", "unknown", "not_applicable"]);
export const SECURITY_SOURCES = Object.freeze(["os_protection", "persistence", "windows_security", "system_monitor", "process_access", "file_activity", "process_execution"]);
export const SECURITY_STALE_MS = 90_000;

/** A fresh heartbeat does not make an older OS inspection current. */
export function securityStatus(heartbeat, status, nowUtcMs) {
  const snapshot = heartbeat?.os_security;
  const reported = !!snapshot && Array.isArray(snapshot.checks) && snapshot.checks.length > 0;
  const at = Number.isFinite(snapshot?.updated_utc_ms) && snapshot.updated_utc_ms > 0 ? snapshot.updated_utc_ms : null;
  const ageMs = at === null ? null : Math.max(0, nowUtcMs - at);
  const fresh = reported && at !== null && status.fresh === true && snapshot.updated_utc_ms <= nowUtcMs + 5000 && ageMs < SECURITY_STALE_MS;
  const rows = reported ? snapshot.checks.map((check) => ({ ...check, known: fresh, present: fresh ? check.state : "unknown", lastKnown: check.state })) : [];
  return { reported, fresh, at, ageMs, rows, disabled: fresh ? rows.filter((row) => row.state === "disabled").length : null,
    unknown: fresh ? rows.filter((row) => row.state === "unknown").length : rows.length };
}

export function securityFamilyOf(kind) {
  return kind?.type === "security" && SECURITY_FAMILIES.includes(kind.event?.family) ? kind.event.family : null;
}

export const SECURITY_ICONS = Object.freeze({ protection: "shield", persistence: "rule", access: "remote", driver: "driver", credentials: "shield", execution: "process", ransomware: "journal" });
