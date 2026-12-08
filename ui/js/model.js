// RADAR-13 · the wire model as the front-end sees it.
//
// Source of truth: crates/r13-model/src/*.rs (serde attributes included).
// This file mirrors those types as JSDoc typedefs and adds the small pure
// helpers the interface needs. It has no DOM and no I/O.
//
// Two deliberate deviations from "every number is a JSON number", decided
// together with the model:
//   * ProcessKey.created  is a decimal STRING (FILETIME, 100 ns ticks since
//     1601; "0" means unknown);
//   * Timestamp.mono_ns   is a decimal STRING.
// Both exceed 2^53 and would lose digits as JavaScript numbers.

import { isNarrowed } from "./partial.js";

/**
 * @typedef {"net"|"clip.read"|"clip.write"|"screen"|"kbd.hook"|"kbd.poll"|"kbd.raw"|"remote"|"cam"|"mic"|"autorun"} Capability
 * @typedef {"none"|"observe"|"warn"|"restrict_after"|"prevent_before"} Enforcement
 * @typedef {"win32k_clipboard"|"win32k_keyboard"|"kernel_process"|"wts"|"wfp"|"wfp_inbound"|"journal"|"os_protection"|"persistence"|"windows_security"|"system_monitor"|"process_access"|"file_activity"|"process_execution"} SourceId
 * @typedef {"lan"|"internet"} NetScope   NetScope::of: a private or link-local address is "lan", every other "internet"
 * @typedef {"working"|"partial"|"stale"|"unavailable"|"integrity_unverified"} SourceState
 * @typedef {"observed"|"derived"|"hypothesis"} Evidence
 * @typedef {"info"|"attention"|"suspicious"} RiskLevel
 * @typedef {"ask"|"allow"|"deny"} Decision
 * @typedef {"learning"|"ask"|"strict"} Mode
 * @typedef {"before"|"after"|"suspicion"|"protection_problem"} PromptTiming
 * @typedef {"system"|"program_files"|"program_data"|"user_profile"|"temp"|"other"|"unknown"} PathClass
 * @typedef {"active"|"connected"|"disconnected"|"listening"|"idle"|"other"|"ended"} SessionState
 * @typedef {"bad_frame"|"invalid_request"|"unsupported_protocol"|"unauthorized"|"replay"|"expired"|"stale_policy"|"unknown_reference"|"mismatch"|"not_offered"|"elevation_required"|"policy_refused"|"store_full"|"rate_limited"|"unavailable"|"internal"} IpcErrorCode
 * @typedef {"unknown"|"unsigned"|"untrusted"|"trusted"} SignatureState
 * @typedef {"write"|"render"|"synthesized_by_read"|"suspected_rewrite"|"denied"} ClipboardWriteClass
 * @typedef {"answered"|"expired"|"withdrawn"|"evicted"|"rejected"} PromptClosedReason
 *
 * @typedef {{ pid: number, created: string }} ProcessKey      created: FILETIME as a decimal string, "0" = unknown (weak key)
 * @typedef {{ utc_ms: number, mono_ns: string }} Timestamp     mono_ns: decimal string
 * @typedef {{ subject: string, trusted: boolean }} Signer
 * @typedef {{ key: string, path: string, path_class: PathClass, sha256: string|null, signature: SignatureState,
 *             signer: Signer|null, package_family: string|null, service: string|null, file_version: string|null,
 *             md5?: string|null, run_as?: string|null, category?: string|null, component_running?: boolean|null }} AppIdentity
 *             signer is present exactly when signature is "untrusted" or "trusted"
 *
 * @typedef {{ type: "until", utc_ms: number } | { type: "until_reboot", boot: string } | { type: "forever" }} Term
 * @typedef {{ app: string, sha256: string|null, signer: string|null, service: string|null }} SubjectMatch
 * @typedef {{ sid: string, session: number, elevated: boolean }} Actor
 *   sid (model v5): the account's SID only in a reply to that account; ANOTHER_USER ("another_user") for
 *   anyone else's — never shown as a SID
 * @typedef {"machine"|"user"} RuleScope   whose processes a rule applies to (model v5): every user of the
 *   computer, or only the account that created it (created_by)
 * @typedef {{ id: number, subject: SubjectMatch, capability: Capability, decision: Decision, term: Term,
 *             created_utc_ms: number, created_by: Actor, origin_seq: number|null, note: string|null,
 *             scope?: RuleScope }} Rule
 *   scope (model v5): absent = "machine" (every rule made before model v5 is one)
 * @typedef {{ decision: Decision, rule: number|null,
 *             reason: "rule"|"content_changed"|"content_unknown"|"signer_changed"|"signer_unknown"|"rule_expired"|"mode_default",
 *             enforcement: Enforcement, not_asked?: string }} Verdict
 *   not_asked (model v5): absent = the prompt was not suppressed; otherwise a `prompt.*` reason code saying why
 *   no question was put to the user about an act that would have been asked about (the record is journaled anyway)
 *
 * @typedef {{ code: string, weight: number }} RiskReason
 * @typedef {{ score: number, level: RiskLevel, reasons: RiskReason[], alternatives: string[] }} RiskSummary
 * @typedef {"protection"|"persistence"|"access"|"driver"|"credentials"|"execution"|"ransomware"} SecurityFamily
 * @typedef {{ family: SecurityFamily, kind: string, process: ProcessKey|null, object: string, before: string|null,
 *   after: string|null, related_image: string|null, user_sid: string|null, origin: string, event_id: number|null,
 *   record_id: string|null, flags: string[], count: number, incident_id?: string|null, incident_count?: number,
 *   incident_escalated?: boolean, notify?: boolean, reported_utc_ms?: number|null, target_user_sid?: string|null }} SecurityEvent
 * @typedef {{ id: string, state: "enabled"|"disabled"|"unknown"|"not_applicable", value: string|null, reason: string|null }} SecurityCheck
 * @typedef {{ updated_utc_ms: number, checks: SecurityCheck[] }} SecurityStatus
 *
 * @typedef {(
 *   { type: "security", event: SecurityEvent } |
 *   { type: "clipboard_read", caller: ProcessKey, owner: ProcessKey|null, sequence: number, calls: number } |
 *   { type: "clipboard_write", writer: ProcessKey, class: ClipboardWriteClass, calls: number,
 *     rewrite: { judged_by: ProcessKey, sequence_before: number, sequence_after: number }|null } |
 *   { type: "windows_hook", process: ProcessKey, hook_type: number, module: string|null, succeeded: boolean,
 *     repeats?: { calls: number, first_utc_ms: number, last_utc_ms: number } }   repeats (model v5): absent = one
 *     call; present = a summary of `calls` further identical calls of a hook that cannot see keystrokes |
 *   { type: "raw_input_registration", process: ProcessKey, usage_page: number, usage: number, flags: number,
 *     windows: number, visible_windows: number, succeeded: boolean } |
 *   { type: "key_state_polling", process: ProcessKey, background_calls: number, ms_since_last_key?: number }
 *     ms_since_last_key (model v5): absent = Windows did not report it |
 *   { type: "network_attempt", process: ProcessKey|null, image: string|null, direction: "outbound"|"inbound"|null,
 *     protocol: number|null, remote_address: string|null, remote_port: number|null, local_port: number|null, blocked: boolean,
 *     existing_connection: boolean }   null: the platform did not report it (never a value) |
 *   { type: "process_started", process: ProcessKey, parent: ProcessKey|null, creator: ProcessKey|null, image: string, session: number } |
 *   { type: "process_seen", process: ProcessKey, parent: ProcessKey|null, image: string, session: number } |
 *   { type: "process_exited", process: ProcessKey, exit_code: number|null } |
 *   { type: "session_changed", session: number, state: SessionState, remote: boolean, client_address: string|null,
 *     seen_at_start?: boolean, user_changed?: boolean, client_name_changed?: boolean }   (model v5) absent = false:
 *     seen_at_start = the session already existed when the service started (not a new logon); the other two say
 *     the user or the client name changed while the state did not (the names themselves are never recorded) |
 *   { type: "source_state_changed", source: SourceId, from: SourceState, to: SourceState, reason: string } |
 *   { type: "coverage_gap", source: SourceId, from_utc_ms: number, to_utc_ms: number, lost_events: number|null, reason: string } |
 *   { type: "self_test", source: SourceId, passed: boolean } |
 *   { type: "port_scan", remote_address: string, scope: NetScope, protocols: number[], local_ports: number[],
 *     port_sweep: { ports: number, window_ms: number }|null, scanner: { failed: number, succeeded: number, span_ms: number }|null } |
 *   { type: "inbound_summary", from_utc_ms: number, to_utc_ms: number, drops: number, remotes: number, lan_drops: number,
 *     internet_drops: number, scan_prevention_drops: number, firewall_drops: number, suppressed_alerts: number,
 *     reply_shaped_drops?: number }   reply_shaped_drops (model v4b): absent = 0; a subset of drops that look like late
 *     replies to this computer's own connections (TCP/UDP from remote port 1–1023, 3478, 5349 or 19302 to local
 *     49152–65535) and are NOT counted by the port-scan search
 * )} ObservationKind
 * @typedef {{ at: Timestamp, source: SourceId, evidence: Evidence, kind: ObservationKind }} Observation
 *
 * @typedef {(
 *   { type: "rule_added", rule: Rule } | { type: "rule_revoked", id: number, by: Actor } |
 *   { type: "rule_expired", id: number } | { type: "mode_changed", from: Mode, to: Mode, by: Actor }
 * )} PolicyChange
 * @typedef {(
 *   { type: "observation", observation: Observation, app: AppIdentity|null, session: number|null, verdict: Verdict|null,
 *     risk: RiskSummary|null } |
 *   { type: "policy", change: PolicyChange } |
 *   { type: "service_start", version: string, previous_run_closed_cleanly: boolean, gap_from_utc_ms: number|null } |
 *   { type: "service_stop", reason: string } |
 *   { type: "checkpoint", records: number, head: string } |
 *   { type: "system_setting_changed", setting: string, before: string, after: string, by: Actor } |
 *   { type: "journal_pruned", from_seq: number, to_seq: number, segments: number, bytes: number,
 *     first_kept_seq: number|null, first_kept_hash: string|null }   (model v5) retention removed the oldest records |
 *   { type: "net_block_changed", app: string, sha256: string|null, blocked: boolean,
 *     reason: "content_changed"|"content_unknown"|"rule", rule: number, session: number|null }   (model v5) the
 *     network block of a program changed with its file, not with the policy: an allow exception pinned to the
 *     file content no longer applies (blocked) or applies again (not blocked)
 * )} RecordBody
 * @typedef {{ schema: number, seq: number, boot: string, generation: number, at: Timestamp, policy_version: number,
 *             body: RecordBody, prev: string, hash: string }} JournalRecord
 *
 * @typedef {{ source: SourceId, state: SourceState, since_utc_ms: number, last_event_utc_ms: number|null,
 *             last_selftest_utc_ms: number|null, lost_events: number, reason: string }} SourceHealth
 * @typedef {{ capability: Capability, enforcement: Enforcement, sources: SourceId[] }} CapabilityStatus
 * @typedef {{ generation: number, beat: number, utc_ms: number, boot: string, journal_seq: number, journal_head: string,
 *             policy_version: number, mode: Mode, sources: SourceHealth[], capabilities: CapabilityStatus[], os_security?: SecurityStatus }} Heartbeat
 *
 * @typedef {{ capability: Capability, decision: Decision, term: Term }} Offer
 * @typedef {{ capability: Capability, decision: Decision, reason: string }} WithheldOffer
 *             a choice the product cannot honour right now; shown disabled, with the reason code (reason.rs)
 * @typedef {{ seq: number, nonce: string, expires_utc_ms: number, policy_version: number, timing: PromptTiming,
 *             capability: Capability, app: AppIdentity, subject: SubjectMatch, risk: RiskSummary|null, offers: Offer[],
 *             withheld: WithheldOffer[], on_timeout: Decision, scope?: RuleScope }} Prompt
 *             capability: what the record is about; offers may concern another one (after a clipboard read
 *             the only restriction on offer is the network)
 *             scope (model v5): whose processes the rule made by this window's answer applies to, whichever
 *             offer is chosen — "machine" when this client is an elevated administrator, "user" (this account
 *             only) otherwise; absent from an older service, which made every rule for the whole computer
 * @typedef {{ seq: number, nonce: string, policy_version: number, subject: SubjectMatch, capability: Capability,
 *             decision: Decision, term: Term }} DecisionCommand
 * @typedef {{ code: IpcErrorCode, message: string }} IpcError
 *
 * @typedef {{ counts: { capability: Capability, count: number }[], attention: number, suspicious: number }} ActivityBucket
 * @typedef {{ source: SourceId, from_utc_ms: number, to_utc_ms: number, state: SourceState }} CoverageSpan
 * @typedef {{ seq: number, utc_ms: number }} JournalStart   the first record the journal still holds (model v5)
 * @typedef {{ from_utc_ms: number, to_utc_ms: number, clean: boolean, reason: string|null }} ServiceDowntime
 *   an interval in which the service did not run (model v5): from the end of a run to the next start. clean:
 *   the run ended with a stop record that is not `service.stop_fatal` (stopped on purpose); reason: the stop
 *   reason, or `service.unclean_stop`, or null
 * @typedef {{ type: "activity", request: number, from_utc_ms: number, bucket_ms: number,
 *             buckets: ActivityBucket[], coverage: CoverageSpan[], journal_start?: JournalStart,
 *             downtime?: ServiceDowntime[] }} ActivityMessage
 *   journal_start and downtime (model v5): absent when unknown or empty; downtime holds the intervals that
 *   overlap the reply's range, oldest first, at most MAX_DOWNTIMES
 * @typedef {{ lost_records: number, dossier_skipped: number, prompts_refused: number, digest_evicted: number,
 *             processes_refused: number }} ServiceCounters   what the service refused or could not do since it
 *   started (model v5, Status.counters)
 * @typedef {{ type: "status", request: number, challenge: string, heartbeat: Heartbeat, digest_pending?: number,
 *             counters?: ServiceCounters }} StatusMessage
 *   digest_pending (model v5, absent = 0): incidents (of any level) of the last 24 hours this client may see that
 *   wait in the digest because of the per-minute prompt budget; counters absent from an older service
 */

export const PROTOCOL_VERSION = 1;
export const MAX_EVENTS_PER_REPLY = 500;

/** Capabilities in the fixed order used by every list, lane and legend. */
export const CAPABILITIES = Object.freeze([
  "net", "clip.read", "clip.write", "kbd.hook", "kbd.raw", "kbd.poll", "remote", "screen", "cam", "mic", "autorun",
]);

/** Sources in the order of `SourceId::ALL`; the number shown to the user is index + 1. */
export const SOURCES = Object.freeze(["win32k_clipboard", "win32k_keyboard", "kernel_process", "wts", "wfp", "wfp_inbound", "journal",
  "os_protection", "persistence", "windows_security", "system_monitor", "process_access", "file_activity", "process_execution"]);
/** NetScope::ALL. */
export const NET_SCOPES = Object.freeze(["lan", "internet"]);
/** The journal schema this page reads (JOURNAL_SCHEMA); older records keep their shape. */
export const JOURNAL_SCHEMA = 2;
/** RecordBody::SystemSettingChanged.setting of the engine option that makes Windows report port-scan drops. */
export const SETTING_WFP_NET_EVENT_KEYWORDS = "wfp.net_event_keywords";
/** INBOUND_SUMMARY_MS: an inbound summary covers one whole wall-clock minute. */
export const INBOUND_SUMMARY_MS = 60_000;

export const SOURCE_STATES = Object.freeze(["working", "partial", "stale", "unavailable", "integrity_unverified"]);
export const ENFORCEMENTS = Object.freeze(["none", "observe", "warn", "restrict_after", "prevent_before"]);
export const DECISIONS = Object.freeze(["ask", "allow", "deny"]);
export const PROMPT_TIMINGS = Object.freeze(["before", "after", "suspicion", "protection_problem"]);
export const RISK_LEVELS = Object.freeze(["info", "attention", "suspicious"]);
export const EVIDENCE = Object.freeze(["observed", "derived", "hypothesis"]);
export const PATH_CLASSES = Object.freeze(["system", "program_files", "program_data", "user_profile", "temp", "other", "unknown"]);
export const SESSION_STATES = Object.freeze(["active", "connected", "disconnected", "listening", "idle", "other", "ended"]);
export const MODES = Object.freeze(["learning", "ask", "strict"]);
export const IPC_ERROR_CODES = Object.freeze([
  "bad_frame", "invalid_request", "unsupported_protocol", "unauthorized", "replay", "expired", "stale_policy",
  "unknown_reference", "mismatch", "not_offered", "elevation_required", "policy_refused", "store_full",
  "rate_limited", "unavailable", "internal",
]);
export const OBSERVATION_TYPES = Object.freeze([
  "clipboard_read", "clipboard_write", "windows_hook", "raw_input_registration", "key_state_polling",
  "network_attempt", "process_started", "process_seen", "process_exited", "session_changed", "source_state_changed",
  "coverage_gap", "self_test", "port_scan", "inbound_summary",
  "security",
]);
export const CLIPBOARD_WRITE_CLASSES = Object.freeze(["write", "render", "synthesized_by_read", "suspected_rewrite", "denied"]);
export const SIGNATURE_STATES = Object.freeze(["unknown", "unsigned", "untrusted", "trusted"]);
export const PROMPT_CLOSED_REASONS = Object.freeze(["answered", "expired", "withdrawn", "evicted", "rejected"]);
export const VERDICT_REASONS = Object.freeze(["rule", "content_changed", "content_unknown", "signer_changed", "signer_unknown", "rule_expired", "mode_default"]);
export const NET_DIRECTIONS = Object.freeze(["outbound", "inbound"]);
/** RuleScope::ALL (model v5). An absent scope is "machine". */
export const RULE_SCOPES = Object.freeze(["machine", "user"]);
/** Actor.sid in a reply to a client of another account (ANOTHER_USER, model v5): never a SID to show. */
export const ANOTHER_USER = "another_user";
/** ServiceCounters fields, in the order view 05 lists them (model v5). */
export const SERVICE_COUNTERS = Object.freeze(["lost_records", "prompts_refused", "digest_evicted", "dossier_skipped", "processes_refused"]);
/** Largest number of downtimes one activity reply carries (MAX_DOWNTIMES); the page reads no more. */
export const MAX_DOWNTIMES = 512;
/** ServiceStop reason of a run that ended because of an internal fault: never a clean stop. */
export const SERVICE_STOP_FATAL = "service.stop_fatal";
/**
 * How long the sources may take to come up after the service starts (they subscribe a few seconds after
 * ServiceStart). A source that was not observing for at most this long right after a start was connecting,
 * not failing.
 */
export const SOURCE_STARTUP_MS = 15_000;

/**
 * Whether a `coverage_gap` is the seconds a source took to connect after the service started: reason
 * `not_subscribed` (a source is in it only until its first subscription, r13-journal health.rs) and at
 * most SOURCE_STARTUP_MS long. A longer one is a source that did not come up: a problem.
 */
export function isStartupGap(kind) {
  if (kind?.type !== "coverage_gap" || typeof kind.reason !== "string") return false;
  if (kind.reason.split(" ")[0] !== "not_subscribed") return false;
  const length = kind.to_utc_ms - kind.from_utc_ms;
  return Number.isFinite(length) && length >= 0 && length <= SOURCE_STARTUP_MS;
}

/** The scope of a rule or prompt as the model reads it: absent (an older service) is "machine". */
export function ruleScopeOf(value) {
  return value?.scope === "user" ? "user" : "machine";
}

/** Whether an actor is another account than the viewer's (model v5 marks it; an older service sends every SID). */
export function isAnotherUser(actor) {
  return actor?.sid === ANOTHER_USER;
}

/** Largest number of rules one get_rules reply carries (MAX_RULES_PER_REPLY). */
export const MAX_RULES_PER_REPLY = 500;
/** get_activity: buckets are whole minutes, ranges start on a minute, at most a day of buckets. */
export const MIN_ACTIVITY_BUCKET_MS = 60_000;
export const MAX_ACTIVITY_BUCKETS = 1440;

/**
 * Interface state classes (docs/src/properties/design-system.md, «Состояния»). "narrowed" is a
 * source whose observation a setting narrows (a quiet partial, partial.js): calm, not a problem.
 */
export const STATES = Object.freeze(["fact", "prevented", "attention", "problem", "unknown", "live", "narrowed"]);

const FILETIME_UNIX_DIFF = 116_444_736_000_000_000n;

/**
 * Whether a process key lacks the creation time. Such a key is usable for
 * display only: Windows reuses process ids.
 * @param {ProcessKey|null|undefined} key
 */
export function isWeakKey(key) {
  return !key || typeof key.created !== "string" || key.created === "0" || !/^[0-9]{1,20}$/.test(key.created);
}

/**
 * Converts a FILETIME given as a decimal string to Unix milliseconds.
 * Returns null for "0", malformed input and times before 1970.
 * @param {string} created
 * @returns {number|null}
 */
export function filetimeToUtcMs(created) {
  if (typeof created !== "string" || !/^[0-9]{1,20}$/.test(created)) return null;
  const ticks = BigInt(created);
  if (ticks <= FILETIME_UNIX_DIFF) return null;
  const ms = (ticks - FILETIME_UNIX_DIFF) / 10_000n;
  return ms <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(ms) : null;
}

/** Whether two keys denote the same process id (creation time may be unknown on either side). */
export function samePid(a, b) {
  return !!a && !!b && a.pid === b.pid;
}

/** Whether two keys denote the same process INSTANCE. False when either key is weak. */
export function sameInstance(a, b) {
  return samePid(a, b) && !isWeakKey(a) && !isWeakKey(b) && a.created === b.created;
}

const HOOK_NAMES = new Map([
  [-1, "WH_MSGFILTER"], [0, "WH_JOURNALRECORD"], [1, "WH_JOURNALPLAYBACK"], [2, "WH_KEYBOARD"],
  [3, "WH_GETMESSAGE"], [4, "WH_CALLWNDPROC"], [5, "WH_CBT"], [6, "WH_SYSMSGFILTER"], [7, "WH_MOUSE"],
  [9, "WH_DEBUG"], [10, "WH_SHELL"], [11, "WH_FOREGROUNDIDLE"], [12, "WH_CALLWNDPROCRET"],
  [13, "WH_KEYBOARD_LL"], [14, "WH_MOUSE_LL"],
]);

/** Symbolic name of a SetWindowsHookEx hook type, or null for an unknown value. */
export function hookName(hookType) {
  return HOOK_NAMES.get(hookType) ?? null;
}

/** Whether a hook of this type always sees keystrokes (mirrors r13_model::hook::sees_keystrokes). */
export function hookTypeSeesKeystrokes(hookType) {
  return hookType === 2 || hookType === 13 || hookType === 3 || hookType === 0;
}

/**
 * Whether a hook of this type is handed keyboard input on its way without being a keyboard hook:
 * WH_CBT, WH_MSGFILTER, WH_SYSMSGFILTER, WH_DEBUG (mirrors r13_model::hook::filters_messages).
 */
export function hookFiltersMessages(hookType) {
  return hookType === 5 || hookType === -1 || hookType === 6 || hookType === 9;
}

/**
 * Whether a module path is a file directly in C:\Windows\System32 or C:\Windows\SysWOW64
 * (mirrors r13_model::hook::is_system_module: no case, "/" read as "\", an optional "\\?\" prefix).
 */
export function isSystemModule(module) {
  if (typeof module !== "string") return false;
  const raw = module.startsWith("\\\\?\\") ? module.slice(4) : module;
  const path = raw.replaceAll("/", "\\").toLowerCase();
  return ["c:\\windows\\system32\\", "c:\\windows\\syswow64\\"].some((dir) => {
    if (!path.startsWith(dir)) return false;
    const file = path.slice(dir.length);
    return file.length > 0 && !file.includes("\\");
  });
}

/**
 * Whether one SetWindowsHookEx call can see keystrokes of other programs (mirrors
 * r13_model::hook::call_sees_keystrokes): a keyboard hook type, or a message-filtering type whose
 * hook procedure lives in a module outside Windows.
 */
export function hookSeesKeystrokes(hookType, module) {
  if (hookTypeSeesKeystrokes(hookType)) return true;
  return hookFiltersMessages(hookType) && typeof module === "string" && !isSystemModule(module);
}

export const RIDEV_REMOVE = 0x0001;
export const RIDEV_EXCLUDE = 0x0010;
export const RIDEV_PAGEONLY = 0x0020;
export const RIDEV_INPUTSINK = 0x0100;
export const RIDEV_EXINPUTSINK = 0x1000;
/** The mode bits of a registration (RIDEV_EXMODEMASK). */
export const RIDEV_MODE_MASK = 0x00f0;

/**
 * Whether a registration adds a keyboard device (mirrors
 * r13_model::observation::raw_input::covers_keyboard): usage page 1, not a
 * removal, and either the whole page (PAGEONLY) or usage 6 (keyboard) or 7
 * (keypad) that is not excluded.
 * @param {{ usage_page: number, usage: number, flags: number }} kind
 */
export function rawInputCoversKeyboard(kind) {
  const flags = kind.flags >>> 0;
  if (kind.usage_page !== 1 || flags & RIDEV_REMOVE) return false;
  const mode = flags & RIDEV_MODE_MASK;
  if (mode === RIDEV_PAGEONLY) return true;
  if (mode === RIDEV_EXCLUDE) return false;
  return kind.usage === 6 || kind.usage === 7;
}

/**
 * Classifies a Raw Input registration the way the interface words it.
 * @param {{ usage_page: number, usage: number, flags: number }} kind
 * @returns {"remove"|"keyboard_background"|"keyboard"|"other_device"}
 */
export function rawInputClass(kind) {
  const flags = kind.flags >>> 0;
  if (flags & RIDEV_REMOVE) return "remove";
  if (!rawInputCoversKeyboard(kind)) return "other_device";
  return flags & (RIDEV_INPUTSINK | RIDEV_EXINPUTSINK) ? "keyboard_background" : "keyboard";
}

/** IANA protocol number to a short name, or null. */
export function protocolName(protocol) {
  if (protocol === 6) return "TCP";
  if (protocol === 17) return "UDP";
  if (protocol === 1) return "ICMP";
  if (protocol === 58) return "ICMPv6";
  return null;
}

/**
 * The capability an observation is about, if any. Mirrors
 * `ObservationKind::capability` exactly: a write that Windows synthesised for
 * a reader is not a use of the clipboard-write capability, a hook that
 * cannot see keystrokes is not a use of the keyboard-hook capability, and a
 * Raw Input registration that removes a device or is for another device
 * (mouse, gamepad, …) is not a use of the raw-keyboard capability; all
 * return null.
 * @param {ObservationKind} kind
 * @returns {Capability|null}
 */
export function capabilityOf(kind) {
  switch (kind?.type) {
    case "clipboard_read": return "clip.read";
    case "clipboard_write": return kind.class === "synthesized_by_read" ? null : "clip.write";
    case "windows_hook": return hookSeesKeystrokes(kind.hook_type, kind.module) ? "kbd.hook" : null;
    case "raw_input_registration": return rawInputCoversKeyboard(kind) ? "kbd.raw" : null;
    case "key_state_polling": return "kbd.poll";
    case "network_attempt":
    case "port_scan":
    case "inbound_summary": return "net";
    case "session_changed": return kind.remote ? "remote" : null;
    case "security": return kind.event?.family === "persistence" ? "autorun" : null;
    default: return null;
  }
}

/**
 * The lane an observation is drawn on and the category it is listed under.
 * Unlike `capabilityOf` it files a format conversion Windows made for a
 * reader under clipboard READING, which is what it is. A hook that cannot see
 * keystrokes stays outside the keyboard family (null): it is listed under
 * its own category «хуки Windows» and never next to keyboard interception.
 * @param {ObservationKind} kind
 * @returns {Capability|null}
 */
export function familyOf(kind) {
  if (kind?.type === "clipboard_write" && kind.class === "synthesized_by_read") return "clip.read";
  return capabilityOf(kind);
}

/**
 * The process an observation is about, if any (mirrors `ObservationKind::subject`).
 * A network attempt names a process only when the service could attribute it
 * to exactly one running instance.
 * @param {ObservationKind} kind
 * @returns {ProcessKey|null}
 */
export function subjectOf(kind) {
  switch (kind?.type) {
    case "clipboard_read": return kind.caller ?? null;
    case "clipboard_write": return kind.writer ?? null;
    case "windows_hook":
    case "raw_input_registration":
    case "key_state_polling":
    case "network_attempt":
    case "process_started":
    case "process_seen":
    case "process_exited": return kind.process ?? null;
    case "security": return kind.event?.process ?? null;
    default: return null;
  }
}

/**
 * What is known about the signature of a program. "unknown" is a statement
 * about the CHECK (not made or failed) and is never shown as "not signed".
 * A value this build does not know is treated as unknown.
 * @param {AppIdentity|null|undefined} app
 * @returns {SignatureState}
 */
export function signatureOf(app) {
  const state = app?.signature;
  return SIGNATURE_STATES.includes(state) ? state : "unknown";
}

/** Whether an unprivileged user can normally replace files in a location of this class. */
export function pathClassUserWritable(pathClass) {
  return pathClass === "user_profile" || pathClass === "temp" || pathClass === "program_data"
    || pathClass === "other" || pathClass === "unknown";
}

/** Rank of a risk level: info 0, attention 1, suspicious 2; -1 when absent. */
export function riskRank(level) {
  return RISK_LEVELS.indexOf(level);
}

/** Rank of an enforcement level, weakest 0. Unknown values rank as "none". */
export function enforcementRank(enforcement) {
  const index = ENFORCEMENTS.indexOf(enforcement);
  return index < 0 ? 0 : index;
}

/**
 * Enforcement of one capability according to a heartbeat. A capability the
 * heartbeat does not list is "none"; if it is listed more than once the
 * weakest entry counts (the same rule the service applies to prompts).
 * @param {Heartbeat|null} heartbeat
 * @param {Capability} capability
 * @returns {Enforcement}
 */
export function enforcementOf(heartbeat, capability) {
  const entries = (heartbeat?.capabilities ?? []).filter((entry) => entry.capability === capability);
  if (entries.length === 0) return "none";
  return entries.reduce((weakest, entry) =>
    enforcementRank(entry.enforcement) < enforcementRank(weakest) ? entry.enforcement : weakest, entries[0].enforcement);
}

/**
 * Whether RADAR-13 can act on a capability at this enforcement level: stop it
 * before it happens or restrict the program after. Below that it can only
 * record or warn, and no wording may promise more.
 * @param {Enforcement} enforcement
 */
export function canRestrict(enforcement) {
  return enforcement === "prevent_before" || enforcement === "restrict_after";
}

/** Sources that feed one capability according to a heartbeat. */
export function sourcesOf(heartbeat, capability) {
  const out = new Set();
  for (const entry of heartbeat?.capabilities ?? []) {
    if (entry.capability === capability) for (const source of entry.sources ?? []) out.add(source);
  }
  return [...out];
}

/**
 * Interface state class of a source state. A working source is "live";
 * nothing else ever is. A partial source is shown by its reason (partial.js):
 * narrowed by a setting ("narrowed", calm) or a problem.
 * @param {SourceState} state
 * @param {string|null} [reason]  SourceHealth.reason; without it a partial source is a problem
 * @returns {"live"|"narrowed"|"problem"|"unknown"}
 */
export function sourceStateClass(state, reason = null, source = null) {
  if (state === "working") return "live";
  if (state === "stale") return "unknown";
  if (isNarrowed(state, reason, source)) return "narrowed";
  return "problem";
}

/** Name of the mark that goes with a source state (and, for `partial`, its reason). */
export function sourceStateMark(state, reason = null, source = null) {
  if (state === "working") return "live";
  if (isNarrowed(state, reason, source)) return "narrowed";
  if (state === "partial") return "partial";
  if (state === "stale") return "unknown";
  return "problem";
}
