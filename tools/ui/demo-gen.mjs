// RADAR-13 · generator of the demo scenes under ui/demo/.
//
//   node tools/ui/demo-gen.mjs
//
// Every output file is a JSON array of ServerMessage objects in the exact
// wire format of crates/r13-model, model v4: ProcessKey.created and
// Timestamp.mono_ns are decimal strings; clipboard_read has `calls`;
// clipboard_write has one of the five classes, `calls` and `rewrite` (the
// basis of a suspected rewrite, null otherwise); hooks are `windows_hook`
// with any hook type; network_attempt has a nullable `process`, `image`,
// `local_port` and `existing_connection`; process_started has `creator`;
// process_seen exists; AppIdentity has `signature`; Prompt has `capability`;
// the `activity` reply carries `coverage`; an observation record carries
// `session`; journal records are schema 2; the source `wfp_inbound` reports
// `port_scan` and `inbound_summary` (with `reply_shaped_drops` only when it is
// not 0, as the service writes it); `system_setting_changed` records a change
// of a Windows setting. Model v5: every prompt carries `scope` (the scope of
// the rule its answer would create for this client: "user" in the scenes of an
// account without administrator rights, "machine" in the queue, answered as
// an administrator); the `activity` reply carries `journal_start` and the
// `downtime` intervals that overlap it (clean: a stop the journal recorded;
// unclean: no stop record), both omitted when empty, as the service writes
// them; a `status` reply (relayed by the host) carries `digest_pending`, always
// written, and the refusal `counters`; `net_block_changed` records a network
// block that changed with the program file; `service_start` names
// `service.unclean_stop` after an unclean end. Two scenes show what the time
// before the journal and an unclean restart look like: `first` (the journal
// begins mid-hour) and `crash`. crates/r13-model/tests/ui_demo_contract.rs decodes
// every file with the real serde types and encodes it again: a field the
// service would not write, or one it always writes that is missing here,
// fails. ui/tests/wire.test.mjs checks the same from the Rust sources.
//
// Everything is fictional and deterministic: the user profile is
// C:\Users\user, addresses come from the documentation ranges
// (203.0.113.0/24, 198.51.100.0/24, 2001:db8::/32), programs and vendors are
// invented (Windows components keep their real names); local network
// addresses are 192.168.x.y. Hashes are well
// formed but are NOT the journal chain of r13-journal: they will not verify.
//
// All times are absolute around T0 = 2026-12-06T14:13:02Z. The demo
// transport shifts them to "now" on load (ui/js/transport/demo.js).

import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const OUT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "ui", "demo");

const T0 = 1_796_566_382_000;
const BOOT = "boot-5f1c9a3e7d204b68";
const BOOT_UTC = T0 - 5 * 3600_000 - 11 * 60_000;
const GENERATION = 418_203_977;
const POLICY_VERSION = 17;
const DEMO_SID = "S-1-5-21-1111111111-2222222222-3333333333-1001";
const SOURCES = ["win32k_clipboard", "win32k_keyboard", "kernel_process", "wts", "wfp", "wfp_inbound", "journal"];

/** T0's day at "HH:MM:SS" (UTC). */
function at(clock) {
  const [h, m, s] = clock.split(":").map(Number);
  const dayStart = Math.floor(T0 / 86_400_000) * 86_400_000;
  return dayStart + ((h * 60 + m) * 60 + (s ?? 0)) * 1000;
}
const filetime = (utcMs) => (BigInt(utcMs) * 10_000n + 116_444_736_000_000_000n).toString();
const stamp = (utcMs) => ({ utc_ms: utcMs, mono_ns: (BigInt(utcMs - BOOT_UTC) * 1_000_000n).toString() });
const sha = (text) => createHash("sha256").update(text).digest("hex");
const key = (pid, startedUtc) => ({ pid, created: startedUtc === null ? "0" : filetime(startedUtc) });
/** The NT device form of a Win32 path, as the filtering platform reports it. */
const ntPath = (path) => `\\device\\harddiskvolume3${path.slice(2).toLowerCase()}`;

/**
 * An application identity. `signature` defaults to "trusted" with a signer,
 * "unsigned" without one; pass "unknown" for a file whose check did not run.
 */
function app(path, pathClass, options = {}) {
  const signature = options.signature ?? (options.signer ? (options.trusted === false ? "untrusted" : "trusted") : "unsigned");
  const signed = signature === "trusted" || signature === "untrusted";
  return {
    key: path.toLowerCase(),
    path,
    path_class: pathClass,
    sha256: options.sha256 === null ? null : sha(`content:${path}`),
    signature,
    signer: signed ? { subject: options.signer, trusted: signature === "trusted" } : null,
    package_family: options.package ?? null,
    service: options.service ?? null,
    file_version: options.version ?? null,
    ...(options.sha256 === null ? {} : { md5: createHash("md5").update(`content:${path}`).digest("hex") }),
    run_as: options.service ? "NT AUTHORITY\\SYSTEM" : "LAB\\user",
  };
}

function risk(reasons, alternatives = []) {
  const total = reasons.reduce((sum, [, weight]) => sum + weight, 0);
  const score = Math.max(0, Math.min(100, total));
  const level = score >= 60 ? "suspicious" : score >= 30 ? "attention" : "info";
  return { score, level, reasons: reasons.map(([code, weight]) => ({ code, weight })), alternatives };
}

const verdict = (decision, enforcement, reason = "mode_default", rule = null) => ({ decision, rule, reason, enforcement });

/** The process an observation is about, as ObservationKind::subject() picks it. */
const subjectProcess = (kind) => kind.process ?? kind.caller ?? kind.writer ?? null;

/**
 * An observation record body. `session` defaults to the interactive session 1
 * for an observation about a known process and to null otherwise (the service
 * writes the session of the subject process, None when there is none).
 */
function observation(utcMs, source, kind, options = {}) {
  const full = kind.type === "clipboard_write" && !("rewrite" in kind) ? { ...kind, rewrite: null } : kind;
  return {
    utcMs,
    body: {
      type: "observation",
      observation: { at: stamp(utcMs), source, evidence: options.evidence ?? "observed", kind: full },
      app: options.app ?? null,
      session: options.session !== undefined ? options.session : subjectProcess(full) ? 1 : null,
      verdict: options.verdict ?? null,
      risk: options.risk ?? null,
    },
  };
}

/** Turns a time-ordered list of { utcMs, body } into journal records with increasing sequence numbers. */
function journal(entries, firstSeq, perSecond = 0.31) {
  const sorted = [...entries].sort((a, b) => a.utcMs - b.utcMs);
  const start = sorted.length ? sorted[0].utcMs : T0;
  let prev = sha("demo-journal-anchor");
  let lastSeq = firstSeq - 1;
  return sorted.map((entry) => {
    const seq = Math.max(lastSeq + 1, firstSeq + Math.floor(((entry.utcMs - start) / 1000) * perSecond));
    lastSeq = seq;
    const record = {
      schema: 2, seq, boot: BOOT, generation: GENERATION, at: stamp(entry.utcMs),
      policy_version: entry.policyVersion ?? POLICY_VERSION, body: entry.body, prev, hash: "",
    };
    record.hash = sha(JSON.stringify({ ...record, hash: undefined }));
    prev = record.hash;
    return record;
  });
}

function sourceHealth(source, state, since, lastEvent, lastSelftest, lost = 0, reason = "ok") {
  return { source, state, since_utc_ms: since, last_event_utc_ms: lastEvent, last_selftest_utc_ms: lastSelftest, lost_events: lost, reason };
}

const CAPABILITY_TABLE = [
  { capability: "net", enforcement: "prevent_before", sources: ["wfp"] },
  { capability: "clip.read", enforcement: "warn", sources: ["win32k_clipboard"] },
  { capability: "clip.write", enforcement: "warn", sources: ["win32k_clipboard"] },
  { capability: "screen", enforcement: "none", sources: [] },
  { capability: "kbd.hook", enforcement: "warn", sources: ["win32k_keyboard"] },
  { capability: "kbd.poll", enforcement: "warn", sources: ["win32k_keyboard"] },
  { capability: "kbd.raw", enforcement: "warn", sources: ["win32k_keyboard"] },
  { capability: "remote", enforcement: "observe", sources: ["wts"] },
  { capability: "cam", enforcement: "none", sources: [] },
  { capability: "mic", enforcement: "none", sources: [] },
  { capability: "autorun", enforcement: "none", sources: [] },
];

function heartbeat(records, sources, options = {}) {
  const last = records[records.length - 1];
  return {
    generation: GENERATION, beat: options.beat ?? 3214, utc_ms: T0, boot: BOOT,
    journal_seq: last.seq + 13, journal_head: sha(`head:${last.hash}`),
    policy_version: POLICY_VERSION, mode: options.mode ?? "ask", sources, capabilities: CAPABILITY_TABLE,
  };
}

const welcome = (hb) => ({ type: "welcome", protocol: 1, service_version: "0.1.0", challenge: "demo-challenge-not-checked", heartbeat: hb, session: 1, dev_mode: true });

/** Counters of a service that refused nothing since it started (ServiceCounters, model v5). */
const NO_REFUSALS = Object.freeze({ lost_records: 0, dossier_skipped: 0, prompts_refused: 0, digest_evicted: 0, processes_refused: 0 });

/**
 * The status reply the host relays (model v5): the questions waiting in the digest and what the
 * service refused or could not do since it started. `digest_pending` is always written.
 */
const status = (hb, digestPending = 0, counters = NO_REFUSALS) => ({
  type: "status", request: 0, challenge: "demo-challenge-not-checked", heartbeat: hb, digest_pending: digestPending, counters: { ...counters },
});

/** The first record the journal still holds, long before the scenes' hour (Activity.journal_start, model v5). */
const JOURNAL_START = { seq: 1, utc_ms: at("09:03:11") - 41 * 86_400_000 };

/** Deterministic pseudo-random numbers (mulberry32). */
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const WINDOW_TO = Math.floor(T0 / 60_000) * 60_000 + 60_000; // 14:14:00
const WINDOW_FROM = WINDOW_TO - 60 * 60_000;                  // 13:14:00
const bucketIndex = (utcMs) => Math.floor((utcMs - WINDOW_FROM) / 60_000);

/** The time before the service started is reported as `unavailable` for every source. */
function beforeStart(serviceStart) {
  if (serviceStart <= WINDOW_FROM) return [];
  return SOURCES.map((source) => ({ source, from_utc_ms: WINDOW_FROM, to_utc_ms: serviceStart, state: "unavailable" }));
}

/**
 * Builds the activity reply. `net(i, random)` gives the network count of
 * minute i; `marks` lists [clock, capability, count]; `levels` lists
 * [clock, "attention" | "suspicious"]; `blind` lists capabilities and the
 * minutes in which their source did not observe (counts forced to zero);
 * `downUntil` zeroes every count before that time (the service was not running).
 * `journalStart` and `downtime` (model v5) say what the unobserved time was: before the journal's
 * first record, or an interval in which the service did not run; `downtime` is omitted when empty,
 * as the service writes it.
 */
function activity({ seed, net, marks, levels, blind = [], coverage, downUntil = null, netRecords = [], journalStart = JOURNAL_START, downtime = [] }) {
  const random = rng(seed);
  const buckets = [];
  for (let index = 0; index < 60; index += 1) {
    const counts = new Map();
    const current = WINDOW_FROM + index * 60_000 <= T0 && T0 < WINDOW_FROM + (index + 1) * 60_000;
    const value = current ? 1 : net(index, random);
    if (value > 0) counts.set("net", value);
    buckets.push({ counts, attention: 0, suspicious: 0 });
  }
  for (const [clock, capability, count] of marks) {
    const bucket = buckets[bucketIndex(at(clock))];
    bucket.counts.set(capability, (bucket.counts.get(capability) ?? 0) + count);
  }
  // Records under `net` that are not attempts (port_scan, inbound_summary): one each, like the service's index.
  for (const utcMs of netRecords) {
    const index = bucketIndex(utcMs);
    if (index >= 0 && index < 60) buckets[index].counts.set("net", (buckets[index].counts.get("net") ?? 0) + 1);
  }
  for (const [capability, fromClock, toClock] of blind) {
    for (let index = bucketIndex(at(fromClock)); index <= bucketIndex(at(toClock)); index += 1) buckets[index].counts.delete(capability);
  }
  if (downUntil !== null) {
    // Whole minutes before the start carry nothing; the minute of the start keeps what came after it.
    for (let index = 0; index < bucketIndex(downUntil); index += 1) buckets[index].counts.clear();
  }
  for (const [clock, level] of levels) buckets[bucketIndex(at(clock))][level] += 1;
  const order = CAPABILITY_TABLE.map((entry) => entry.capability);
  return {
    type: "activity", request: 0, from_utc_ms: WINDOW_FROM, bucket_ms: 60_000,
    buckets: buckets.map((bucket) => ({
      counts: [...bucket.counts.entries()]
        .sort((a, b) => order.indexOf(a[0]) - order.indexOf(b[0]))
        .map(([capability, count]) => ({ capability, count })),
      attention: bucket.attention, suspicious: bucket.suspicious,
    })),
    coverage,
    journal_start: journalStart,
    ...(downtime.length > 0 ? { downtime } : {}),
  };
}

// ------------------------------------------------------------------ programs

const BROWSER = app("C:\\Program Files\\Meridian\\meridian.exe", "program_files", { signer: "Meridian Software Ltd", version: "128.0.4.2" });
const POWERSHELL = app("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "system", { signer: "Microsoft Windows", version: "10.0.26100.5074" });
const EXPLORER = app("C:\\Windows\\explorer.exe", "system", { signer: "Microsoft Windows", version: "10.0.26100.5074" });
const NOTES = app("C:\\Users\\user\\AppData\\Local\\Notes\\Notes.exe", "user_profile", { version: "2.4.0" });
const LUMEN = app("C:\\Users\\user\\AppData\\Roaming\\Lumen\\lumen-helper.exe", "user_profile", { signer: "Lumen Labs Oy", version: "0.9.12" });
const QUICKKEYS = app("C:\\Program Files\\QuickKeys\\quickkeys.exe", "program_files", { version: "3.1.7" });
const ORBIT = app("C:\\Program Files\\Orbit Arena\\orbit.exe", "program_files", { signer: "Orbit Games Ltd", version: "1.18.0" });
const TABULA = app("C:\\Program Files\\Tabula\\tabula.exe", "program_files", { signer: "Tabula Office GmbH", version: "7.2.1" });
const PASTEL = app("C:\\Users\\user\\AppData\\Roaming\\Pastel\\pastel.exe", "user_profile", { signature: "unknown", sha256: null });

const K_EXPLORER = key(6120, at("09:02:44"));
const K_BROWSER = key(26140, at("11:02:17"));
const K_TABULA = key(11896, at("12:40:03"));
const K_POWERSHELL = key(29116, at("14:02:05"));
const K_NOTES = key(18844, at("13:59:40"));
const K_NOTES_2 = key(27032, at("14:05:12"));
const K_LUMEN_WEAK = key(9312, null);
const K_QUICKKEYS = key(15520, at("13:48:21"));
const K_ORBIT = key(22208, at("13:21:20"));
const K_PASTEL = key(24410, at("13:44:02"));

const RISK_POWERSHELL = risk(
  [["clipboard_read", 10], ["no_visible_window", 15], ["clipboard_to_shell", 30], ["signature_trusted", -15],
    ["signer_microsoft_windows", -10], ["system_path", -10], ["mitigation_cap", 10]],
  ["clipboard_manager", "password_manager", "remote_desktop_client", "office_app", "user_pasted_own_command"],
);
const RISK_NOTES = risk([["unsigned", 20], ["user_profile_path", 10]], []);
const RISK_NOTES_CUT = risk([["net_existing_connection_cut", 0], ["unsigned", 20], ["user_profile_path", 10]], []);
const RISK_LUMEN = risk(
  [["key_state_polling", 25], ["key_state_polling_heavy", 10], ["no_visible_window", 15], ["user_profile_path", 10], ["signature_trusted", -15]],
  ["game", "hotkey_utility"],
);
const RISK_QUICKKEYS = risk(
  [["kbd_hook_low_level", 30], ["unsigned", 20], ["program_files_path", -5]],
  ["hotkey_utility", "accessibility_tool", "game_overlay", "keyboard_layout_switcher"],
);
const RISK_PASTEL_READ = risk(
  [["clipboard_read", 10], ["signature_unknown", 20], ["user_profile_path", 10]],
  ["clipboard_manager", "password_manager", "remote_desktop_client", "office_app"],
);
const RISK_PASTEL_REWRITE = risk(
  [["clipper_suspect", 30], ["signature_unknown", 20], ["no_visible_window", 15], ["user_profile_path", 10],
    ["clipboard_write_suspected_rewrite", 5]],
  ["clipboard_cleared_by_another_program", "clipboard_manager", "remote_desktop_client"],
);
const RISK_ZERO = risk([["raw_input_foreground", 5], ["signature_trusted", -15], ["program_files_path", -5]], ["game", "media_keys_handler"]);
const RISK_MOUSE_HOOK = risk([["windows_hook_other", 0], ["signature_trusted", -15], ["program_files_path", -5]], []);
const RISK_BROWSER_WRITE = risk([["clipboard_write", 5], ["signature_trusted", -15], ["program_files_path", -5]], ["any_copy_action"]);
const RISK_BROWSER_RENDER = risk([["clipboard_write_render", 0], ["signature_trusted", -15], ["program_files_path", -5]], []);
const RISK_BROWSER_OWN = risk([["clipboard_read_own_data", 0], ["signature_trusted", -15], ["program_files_path", -5]], []);
const RISK_BROWSER_NET = risk([["signature_trusted", -15], ["program_files_path", -5]], []);
const RISK_ORBIT_DENIED = risk([["clipboard_write_denied", 0], ["signature_trusted", -15], ["program_files_path", -5]], []);

const processSeen = (utcMs, process, parent, image) =>
  observation(utcMs, "kernel_process", { type: "process_seen", process, parent, image, session: 1 });
const processStarted = (utcMs, process, parent, image, creator = parent) =>
  observation(utcMs, "kernel_process", { type: "process_started", process, parent, creator, image, session: 1 });

function net(process, image, remoteAddress, remotePort, options = {}) {
  return {
    type: "network_attempt", process, image, direction: options.direction ?? "outbound", protocol: options.protocol ?? 6,
    remote_address: remoteAddress, remote_port: remotePort, local_port: options.localPort ?? null,
    blocked: options.blocked ?? true, existing_connection: options.existing ?? false,
  };
}

// ------------------------------------------------------------------ scene: busy

/** The service was restarted for an update: stopped at 13:12:30, started again at 13:19:12. */
const BUSY_STOP = at("13:12:30");
const BUSY_START = at("13:19:12");
/** Quiet internet noise dropped by Windows' filters in the busy scenes: the source wfp_inbound works. */
const BUSY_QUIET = [["13:44:00", 2, 1], ["13:58:00", 1, 0, 1], ["14:11:00", 3, 2]];

function busyEntries() {
  return [
    ...quietSummaries(BUSY_QUIET),
    { utcMs: BUSY_STOP, body: { type: "service_stop", reason: "service.stop_scm" } },
    { utcMs: BUSY_START, body: { type: "service_start", version: "0.1.0", previous_run_closed_cleanly: true, gap_from_utc_ms: null } },
    processSeen(BUSY_START + 210, K_EXPLORER, key(5980, at("09:02:40")), EXPLORER.path),
    processSeen(BUSY_START + 220, K_BROWSER, K_EXPLORER, BROWSER.path),
    processSeen(BUSY_START + 230, K_TABULA, K_EXPLORER, TABULA.path),
    processStarted(at("13:21:20"), K_ORBIT, K_EXPLORER, ORBIT.path),
    observation(at("13:21:24"), "win32k_keyboard",
      { type: "raw_input_registration", process: K_ORBIT, usage_page: 1, usage: 6, flags: 0, windows: 1, visible_windows: 1, succeeded: true },
      { app: ORBIT, verdict: verdict("ask", "warn"), risk: RISK_ZERO }),
    observation(at("13:21:25"), "win32k_keyboard",
      { type: "windows_hook", process: K_ORBIT, hook_type: 14, module: null, succeeded: true },
      { app: ORBIT, verdict: null, risk: RISK_MOUSE_HOOK }),
    observation(at("13:22:05"), "wts", { type: "session_changed", session: 2, state: "active", remote: true, client_address: "198.51.100.17" }),
    observation(at("13:26:09"), "win32k_clipboard", { type: "clipboard_write", writer: K_BROWSER, class: "write", calls: 3 },
      { app: BROWSER, verdict: verdict("ask", "warn"), risk: RISK_BROWSER_WRITE }),
    observation(at("13:26:14"), "win32k_clipboard", { type: "clipboard_read", caller: K_BROWSER, owner: K_BROWSER, sequence: 7141, calls: 4 },
      { app: BROWSER, verdict: verdict("ask", "warn"), risk: RISK_BROWSER_OWN }),
    observation(at("13:31:47"), "wts", { type: "session_changed", session: 2, state: "disconnected", remote: true, client_address: null }),
    observation(at("13:40:12"), "wfp", net(K_BROWSER, ntPath(BROWSER.path), "2001:db8:40::17", 443, { blocked: false, localPort: 52114 }),
      { app: BROWSER, verdict: verdict("allow", "prevent_before", "rule", 4), risk: RISK_BROWSER_NET }),
    processStarted(at("13:44:02"), K_PASTEL, K_EXPLORER, PASTEL.path),
    // model v5: a new browser process started from an updated file; allow rule 4 is pinned to the old content
    {
      utcMs: at("13:46:10"),
      body: {
        type: "net_block_changed", app: BROWSER.key, sha256: sha("content:meridian-128.0.5.0"), blocked: true,
        reason: "content_changed", rule: 4, session: 1,
      },
    },
    processStarted(at("13:48:21"), K_QUICKKEYS, K_EXPLORER, QUICKKEYS.path),
    observation(at("13:48:30"), "win32k_keyboard",
      { type: "windows_hook", process: K_QUICKKEYS, hook_type: 13, module: "C:\\Program Files\\QuickKeys\\qkhook.dll", succeeded: true },
      { app: QUICKKEYS, verdict: verdict("ask", "warn"), risk: RISK_QUICKKEYS }),
    observation(at("13:57:10"), "win32k_keyboard",
      { type: "key_state_polling", process: K_LUMEN_WEAK, background_calls: 4200, ms_since_last_key: 15 },
      { app: LUMEN, verdict: verdict("ask", "warn"), risk: RISK_LUMEN }),
    processStarted(at("13:59:40"), K_NOTES, K_EXPLORER, NOTES.path),
    observation(at("14:01:46"), "wfp", net(K_NOTES, ntPath(NOTES.path), "203.0.113.80", 443, { existing: true, localPort: 50871 }),
      { app: NOTES, verdict: verdict("deny", "prevent_before"), risk: RISK_NOTES_CUT }),
    observation(at("14:01:47"), "wfp", net(K_NOTES, ntPath(NOTES.path), "203.0.113.24", 443),
      { app: NOTES, verdict: verdict("deny", "prevent_before"), risk: RISK_NOTES }),
    processStarted(at("14:02:05"), K_POWERSHELL, K_QUICKKEYS, POWERSHELL.path),
    observation(at("14:02:11"), "win32k_clipboard", { type: "clipboard_read", caller: K_POWERSHELL, owner: K_BROWSER, sequence: 7174, calls: 2 },
      { app: POWERSHELL, verdict: verdict("ask", "warn"), risk: RISK_POWERSHELL }),
    observation(at("14:02:11") + 6, "win32k_clipboard", { type: "clipboard_write", writer: K_BROWSER, class: "render", calls: 1 },
      { app: BROWSER, verdict: null, risk: RISK_BROWSER_RENDER }),
    observation(at("14:04:40"), "win32k_clipboard", { type: "clipboard_write", writer: K_BROWSER, class: "write", calls: 3 },
      { app: BROWSER, verdict: verdict("ask", "warn"), risk: RISK_BROWSER_WRITE }),
    observation(at("14:04:41"), "win32k_clipboard", { type: "clipboard_write", writer: K_TABULA, class: "synthesized_by_read", calls: 1 },
      { app: TABULA, verdict: null, risk: null, evidence: "derived" }),
    processStarted(at("14:05:12"), K_NOTES_2, K_EXPLORER, NOTES.path),
    observation(at("14:06:30"), "wfp", net(null, ntPath(NOTES.path), "203.0.113.24", 443),
      { app: NOTES, verdict: verdict("deny", "prevent_before"), risk: RISK_NOTES }),
    observation(at("14:08:19"), "win32k_clipboard", { type: "clipboard_read", caller: K_PASTEL, owner: K_BROWSER, sequence: 7190, calls: 1 },
      { app: PASTEL, verdict: verdict("ask", "warn"), risk: RISK_PASTEL_READ }),
    observation(at("14:08:20"), "win32k_clipboard",
      { type: "clipboard_write", writer: K_PASTEL, class: "suspected_rewrite", calls: 1,
        rewrite: { judged_by: K_BROWSER, sequence_before: 7190, sequence_after: 7191 } },
      { app: PASTEL, verdict: verdict("ask", "warn"), risk: RISK_PASTEL_REWRITE, evidence: "hypothesis" }),
    observation(at("14:10:00"), "win32k_clipboard", { type: "source_state_changed", source: "win32k_clipboard", from: "working", to: "unavailable", reason: "etw.session_stopped" }),
    observation(at("14:10:02"), "win32k_keyboard", { type: "source_state_changed", source: "win32k_keyboard", from: "working", to: "partial", reason: "etw.events_lost" }),
    observation(at("14:11:47"), "wts", { type: "source_state_changed", source: "wts", from: "working", to: "stale", reason: "selftest.overdue" }),
    observation(at("14:12:04"), "win32k_clipboard", { type: "source_state_changed", source: "win32k_clipboard", from: "unavailable", to: "working", reason: "ok" }),
    observation(at("14:12:04") + 1, "win32k_clipboard",
      { type: "coverage_gap", source: "win32k_clipboard", from_utc_ms: at("14:10:00"), to_utc_ms: at("14:12:04"), lost_events: null, reason: "etw.session_stopped" },
      { evidence: "derived" }),
    observation(at("14:12:40"), "win32k_clipboard", { type: "self_test", source: "win32k_clipboard", passed: true }),
  ];
}

function busySources() {
  return [
    sourceHealth("win32k_clipboard", "working", at("14:12:04"), at("14:12:59"), at("14:12:40")),
    sourceHealth("win32k_keyboard", "partial", at("14:10:02"), at("14:12:21"), at("14:12:38"), 37, "etw.events_lost"),
    sourceHealth("kernel_process", "working", BUSY_START, at("14:13:01"), at("14:12:42")),
    sourceHealth("wts", "stale", at("14:11:47"), at("13:31:47"), at("14:10:32"), 0, "selftest.overdue"),
    sourceHealth("wfp", "working", BUSY_START + 1000, at("14:12:59"), at("14:12:44")),
    sourceHealth("wfp_inbound", "working", BUSY_START + 1000, quietLastEvent(BUSY_QUIET), at("14:12:44")),
    sourceHealth("journal", "working", BUSY_START, at("14:13:01"), at("14:12:50")),
  ];
}

function busyActivity() {
  return activity({
    seed: 13,
    net: (index, random) => {
      const base = 6 + Math.floor(random() * 9);
      const burst = index >= 26 && index <= 30 ? [14, 26, 31, 22, 12][index - 26] : 0;
      return base + burst + (index === 47 ? 1 : 0);
    },
    marks: [
      ["13:21:24", "kbd.raw", 1],
      ["13:22:05", "remote", 1],
      ["13:26:09", "clip.write", 1], ["13:26:14", "clip.read", 2],
      ["13:31:47", "remote", 1],
      ["13:36:02", "clip.write", 2], ["13:36:05", "clip.read", 3],
      ["13:48:30", "kbd.hook", 1],
      ["13:52:44", "clip.write", 1], ["13:52:49", "clip.read", 1],
      ["13:57:10", "kbd.poll", 1],
      ["14:02:11", "clip.read", 1], ["14:02:11", "clip.write", 1],
      ["14:04:40", "clip.write", 1],
      ["14:08:19", "clip.read", 1], ["14:08:20", "clip.write", 1],
    ],
    levels: [
      ["13:48:30", "attention"], ["13:57:10", "attention"], ["14:01:47", "attention"], ["14:02:11", "attention"],
      ["14:06:30", "attention"], ["14:08:19", "attention"], ["14:08:20", "suspicious"],
    ],
    blind: [["clip.read", "14:10:00", "14:11:59"], ["clip.write", "14:10:00", "14:11:59"]],
    downUntil: BUSY_START,
    // model v5: the restart for the update was a clean stop the journal recorded
    downtime: [{ from_utc_ms: BUSY_STOP, to_utc_ms: BUSY_START, clean: true, reason: "service.stop_scm" }],
    netRecords: quietSummaries(BUSY_QUIET).map((entry) => entry.utcMs),
    coverage: [
      ...beforeStart(BUSY_START),
      { source: "win32k_clipboard", from_utc_ms: at("14:10:00"), to_utc_ms: at("14:12:04"), state: "unavailable" },
      { source: "win32k_keyboard", from_utc_ms: at("14:10:02"), to_utc_ms: T0, state: "partial" },
      { source: "wts", from_utc_ms: at("14:11:47"), to_utc_ms: T0, state: "stale" },
    ],
  });
}

const subjectOf = (identity) => ({ app: identity.key, sha256: identity.sha256, signer: null, service: null });
const recordOf = (records, type, pid, extra = () => true) => records.find((record) => record.body.type === "observation"
  && record.body.observation.kind.type === type
  && (record.body.observation.kind.process?.pid ?? record.body.observation.kind.caller?.pid ?? record.body.observation.kind.writer?.pid) === pid
  && extra(record.body.observation.kind));

/**
 * Prompt.scope (model v5): the scope the rule of THIS client's answer would have — "user" for an
 * account without administrator rights, "machine" for an elevated administrator. Every prompt a
 * client is sent has the same scope, so a scene picks one.
 */
function promptBefore(records, scope) {
  return {
    type: "prompt",
    prompt: {
      seq: recordOf(records, "network_attempt", K_NOTES.pid, (kind) => !kind.existing_connection).seq,
      nonce: "n1-7c0e5b2a94d14f6e8a31c5d2f0b97e44",
      expires_utc_ms: T0 + 252_000, policy_version: POLICY_VERSION, timing: "before", capability: "net",
      app: NOTES, subject: subjectOf(NOTES), risk: RISK_NOTES,
      offers: [
        { capability: "net", decision: "deny", term: { type: "forever" } },
        { capability: "net", decision: "allow", term: { type: "until", utc_ms: T0 + 600_000 - 2_000 } },
        { capability: "net", decision: "allow", term: { type: "forever" } },
      ],
      withheld: [],
      on_timeout: "deny",
      scope,
    },
  };
}

/** A denial the product cannot carry out for an observed-only capability (reason.rs OFFER_NOT_ENFORCEABLE). */
const notEnforceable = (capability) => ({ capability, decision: "deny", reason: "offer.not_enforceable" });

function promptAfter(records, scope) {
  return {
    type: "prompt",
    prompt: {
      seq: recordOf(records, "clipboard_read", K_POWERSHELL.pid).seq, nonce: "n2-0b6d3f9e1c8a47d2b5e60f7a3c91d258",
      expires_utc_ms: T0 + 107_000, policy_version: POLICY_VERSION, timing: "after", capability: "clip.read",
      app: POWERSHELL, subject: subjectOf(POWERSHELL), risk: RISK_POWERSHELL,
      offers: [
        { capability: "net", decision: "deny", term: { type: "forever" } },
        { capability: "clip.read", decision: "allow", term: { type: "forever" } },
      ],
      withheld: [notEnforceable("clip.read")],
      on_timeout: "ask",
      scope,
    },
  };
}

/**
 * What the busy service could not do since it started (model v5): three questions wait in the
 * digest (the per-minute prompt budget kept them back), one prompt could not be issued and two
 * observations were scored without the program's history.
 */
const BUSY_DIGEST = 3;
const BUSY_COUNTERS = Object.freeze({ ...NO_REFUSALS, dossier_skipped: 2, prompts_refused: 1 });

function sceneBusy() {
  const records = journal(busyEntries(), 46_021);
  const hb = heartbeat(records, busySources());
  return [
    welcome(hb),
    status(hb, BUSY_DIGEST, BUSY_COUNTERS),
    { type: "events", request: 0, records: [...records].reverse(), more: true },
    busyActivity(),
    promptBefore(records, "user"),
    promptAfter(records, "user"),
  ];
}

// ------------------------------------------------------------------ scene: queue (four prompts, one of each timing)

function sceneQueue() {
  const entries = busyEntries().concat([
    observation(at("14:12:50"), "win32k_keyboard", { type: "source_state_changed", source: "win32k_keyboard", from: "partial", to: "unavailable", reason: "etw.session_stopped" }),
  ]);
  const records = journal(entries, 46_021);
  const sources = busySources();
  sources[1] = sourceHealth("win32k_keyboard", "unavailable", at("14:12:50"), at("14:12:21"), at("14:12:38"), 37, "etw.session_stopped");
  const chart = busyActivity();
  const keyboard = chart.coverage.findIndex((span) => span.source === "win32k_keyboard" && span.state === "partial");
  chart.coverage[keyboard] = { source: "win32k_keyboard", from_utc_ms: at("14:10:02"), to_utc_ms: at("14:12:50"), state: "partial" };
  chart.coverage.push({ source: "win32k_keyboard", from_utc_ms: at("14:12:50"), to_utc_ms: T0, state: "unavailable" });
  const stateChange = records.find((record) => record.body.type === "observation"
    && record.body.observation.kind.type === "source_state_changed" && record.body.observation.kind.to === "unavailable"
    && record.body.observation.kind.source === "win32k_keyboard");
  // the queue is answered as an administrator: every rule its answers create is for every user (model v5)
  const hb = heartbeat(records, sources);
  return [
    welcome(hb),
    status(hb, BUSY_DIGEST, BUSY_COUNTERS),
    { type: "events", request: 0, records: [...records].reverse(), more: true },
    chart,
    promptBefore(records, "machine"),
    promptAfter(records, "machine"),
    {
      type: "prompt",
      prompt: {
        seq: recordOf(records, "clipboard_write", K_PASTEL.pid).seq, nonce: "n3-5a2e8c4b7f1d40939e6b2c8d1f07a3b6",
        expires_utc_ms: T0 + 421_000, policy_version: POLICY_VERSION, timing: "suspicion", capability: "clip.write",
        app: PASTEL, subject: subjectOf(PASTEL), risk: RISK_PASTEL_REWRITE,
        offers: [
          { capability: "net", decision: "deny", term: { type: "until_reboot", boot: BOOT } },
          { capability: "clip.write", decision: "allow", term: { type: "forever" } },
        ],
        withheld: [notEnforceable("clip.write")],
        on_timeout: "ask",
        scope: "machine",
      },
    },
    {
      type: "prompt",
      prompt: {
        seq: stateChange.seq, nonce: "n4-e19c7d0a3b5f42c68d7e1a9b4c2f6053",
        expires_utc_ms: T0 + 540_000, policy_version: POLICY_VERSION, timing: "protection_problem", capability: "kbd.poll",
        app: LUMEN, subject: subjectOf(LUMEN), risk: null,
        offers: [{ capability: "net", decision: "deny", term: { type: "until_reboot", boot: BOOT } }],
        // the keyboard source is down: restricting key polling is not possible now, for that reason
        withheld: [{ capability: "kbd.poll", decision: "deny", reason: "etw.session_stopped" }],
        on_timeout: "ask",
        scope: "machine",
      },
    },
  ];
}

/**
 * The queue's protection-problem question with nothing on offer (model v3:
 * Prompt.withheld with empty offers): the keyboard source is down, so the
 * service can honour no choice about key polling now. The card names the
 * withheld choice, disabled, with its reason, and offers no button.
 */
function sceneWithheld() {
  const queue = sceneQueue();
  const lumen = queue[queue.length - 1].prompt;
  return [
    ...queue.slice(0, 4),
    {
      type: "prompt",
      prompt: {
        ...lumen,
        nonce: "w1-6b0e3f9a2d7c4185b4a9e0c3d1f7b268",
        offers: [],
        withheld: [{ capability: "kbd.poll", decision: "deny", reason: "etw.session_stopped" }],
      },
    },
  ];
}

// ------------------------------------------------------------------ scene: calm

function sceneCalm() {
  const serviceStart = at("09:03:11"); // a minute after the Windows boot (BOOT_UTC)
  const quiet = [["13:36:00", 1, 1], ["14:08:00", 2, 1]];
  const entries = [
    ...quietSummaries(quiet),
    { utcMs: serviceStart, body: { type: "service_start", version: "0.1.0", previous_run_closed_cleanly: true, gap_from_utc_ms: null } },
    processSeen(serviceStart + 180, K_EXPLORER, key(5980, at("09:02:40")), EXPLORER.path),
    {
      utcMs: at("11:40:05"), policyVersion: POLICY_VERSION,
      body: {
        type: "policy",
        change: {
          type: "rule_added",
          rule: {
            id: 4, subject: subjectOf(BROWSER), capability: "net", decision: "allow", term: { type: "forever" },
            created_utc_ms: at("11:40:05"), created_by: { sid: DEMO_SID, session: 1, elevated: false },
            origin_seq: 31_877, note: null,
          },
        },
      },
    },
    processStarted(at("13:21:20"), K_ORBIT, K_EXPLORER, ORBIT.path),
    observation(at("13:21:24"), "win32k_keyboard",
      { type: "raw_input_registration", process: K_ORBIT, usage_page: 1, usage: 6, flags: 0, windows: 1, visible_windows: 1, succeeded: true },
      { app: ORBIT, verdict: verdict("ask", "warn"), risk: RISK_ZERO }),
    observation(at("13:21:25"), "win32k_keyboard",
      { type: "windows_hook", process: K_ORBIT, hook_type: 14, module: null, succeeded: true },
      { app: ORBIT, verdict: null, risk: RISK_MOUSE_HOOK }),
    observation(at("13:27:31"), "win32k_clipboard", { type: "clipboard_write", writer: K_BROWSER, class: "write", calls: 3 },
      { app: BROWSER, verdict: verdict("ask", "warn"), risk: RISK_BROWSER_WRITE }),
    observation(at("13:27:33"), "win32k_clipboard", { type: "clipboard_read", caller: K_BROWSER, owner: K_BROWSER, sequence: 7150, calls: 3 },
      { app: BROWSER, verdict: verdict("ask", "warn"), risk: RISK_BROWSER_OWN }),
    observation(at("13:41:20"), "win32k_clipboard", { type: "clipboard_write", writer: K_ORBIT, class: "denied", calls: 1 },
      { app: ORBIT, verdict: null, risk: RISK_ORBIT_DENIED }),
    observation(at("13:52:44"), "win32k_clipboard", { type: "clipboard_write", writer: K_TABULA, class: "synthesized_by_read", calls: 1 },
      { app: TABULA, verdict: null, risk: null, evidence: "derived" }),
    observation(at("14:06:10"), "wfp", net(K_BROWSER, ntPath(BROWSER.path), "2001:db8:40::17", 443, { blocked: false, localPort: 52240 }),
      { app: BROWSER, verdict: verdict("allow", "prevent_before", "rule", 4), risk: RISK_BROWSER_NET }),
    observation(at("14:12:40"), "win32k_clipboard", { type: "self_test", source: "win32k_clipboard", passed: true }),
  ];
  const records = journal(entries, 30_402, 0.42);
  const sources = [
    sourceHealth("win32k_clipboard", "working", serviceStart, at("14:12:58"), at("14:12:40")),
    sourceHealth("win32k_keyboard", "working", serviceStart, at("14:11:36"), at("14:12:38")),
    sourceHealth("kernel_process", "working", serviceStart, at("14:13:01"), at("14:12:42")),
    sourceHealth("wts", "working", serviceStart, at("09:03:14"), at("14:12:32")),
    sourceHealth("wfp", "working", serviceStart + 1000, at("14:13:00"), at("14:12:44")),
    sourceHealth("wfp_inbound", "working", serviceStart + 1000, quietLastEvent(quiet), at("14:12:44")),
    sourceHealth("journal", "working", serviceStart, at("14:13:01"), at("14:12:50")),
  ];
  const chart = activity({
    seed: 7,
    net: (index, random) => 2 + Math.floor(random() * 7) + (index >= 40 && index <= 42 ? [6, 11, 5][index - 40] : 0),
    marks: [
      ["13:21:24", "kbd.raw", 1],
      ["13:27:31", "clip.write", 1], ["13:27:33", "clip.read", 1],
      ["13:41:02", "clip.write", 1], ["13:41:09", "clip.read", 2],
      ["13:52:44", "clip.read", 1],
      ["14:05:15", "clip.write", 1], ["14:05:17", "clip.read", 1],
    ],
    levels: [],
    netRecords: quietSummaries(quiet).map((entry) => entry.utcMs),
    coverage: [],
  });
  const hb = heartbeat(records, sources, { beat: 22_250 });
  return [
    welcome(hb),
    status(hb),
    { type: "events", request: 0, records: [...records].reverse(), more: true },
    chart,
  ];
}

// ------------------------------------------------------------------ scene: hostile strings

function sceneHostile() {
  const serviceStart = at("12:58:40");
  const RLO = "\u202E";
  const ZWSP = "\u200B";
  const ZWJ = "\u200D";
  const invoice = app(`C:\\Users\\user\\Downloads\\invoice_${RLO}fdp.exe`, "user_profile", {});
  const fakeBrowser = app(`C:\\Users\\user\\AppData\\Roaming\\mer${ZWSP}idian${ZWJ}.exe`, "user_profile", { signature: "unknown", version: "1.0\n<b>" });
  const tagName = app("C:\\Users\\user\\Desktop\\<img src=x onerror=alert(1)>.exe", "user_profile", {});
  const deepDirs = Array.from({ length: 9 }, (unused, index) => `update-cache-${String(index + 1).padStart(2, "0")}-a1b2c3d4`).join("\\");
  const longPath = app(`C:\\ProgramData\\${deepDirs}\\svc-host-update.exe`, "program_data", { signature: "unknown", sha256: null });
  // Cyrillic letters inside Latin words: "Мicrosоft Windоws", "Windоws Defender".
  const lookalike = app("C:\\Program Files\\Wind\u043Ews Defender\\MsMpEng.exe", "program_files",
    { signer: "\u041Cicros\u043Eft Wind\u043Ews", version: "4.18.26010.7" });

  const K_INVOICE = key(30112, at("14:05:50"));
  const K_FAKE = key(28764, at("13:58:02"));
  const K_TAG = key(31220, at("14:07:31"));
  const K_LONG = key(7716, null);
  const K_LOOK = key(4488, at("13:20:10"));
  const quiet = [["14:10:00", 2, 2]];

  const riskInvoice = risk([["clipboard_read", 10], ["clipboard_read_many_calls", 10], ["unsigned", 20], ["user_profile_path", 10], ["no_visible_window", 15]],
    ["clipboard_manager", "password_manager", "remote_desktop_client", "office_app"]);
  const riskFake = risk(
    [["kbd_hook_low_level", 30], ["signature_unknown", 20], ["user_profile_path", 10], ["no_visible_window", 15], ["file_age_under_1_day", 15],
      ["reason_from_a_newer_service", 5]],
    ["hotkey_utility", "accessibility_tool", "explanation_from_a_newer_service"]);
  const riskTag = risk([["unsigned", 20], ["user_profile_path", 10], ["file_age_under_1_day", 15]], []);
  const riskLong = risk([["key_state_polling", 25], ["signature_unknown", 20], ["program_data_path", 10]], ["game", "hotkey_utility"]);
  const riskLook = risk([["raw_input_sink_hidden", 30], ["first_network_after_collection", 25], ["signature_trusted", -15], ["program_files_path", -5]],
    ["game", "media_keys_handler", "update_check", "cloud_sync", "unrelated_network_activity"]);
  const riskCbt = risk([["windows_hook_other", 0], ["signature_unknown", 20], ["user_profile_path", 10]], []);

  const entries = [
    ...quietSummaries(quiet),
    { utcMs: serviceStart, body: { type: "service_start", version: "0.1.0", previous_run_closed_cleanly: true, gap_from_utc_ms: null } },
    observation(at("13:20:14"), "win32k_keyboard",
      { type: "raw_input_registration", process: K_LOOK, usage_page: 1, usage: 6, flags: 0x100, windows: 1, visible_windows: 0, succeeded: true },
      { app: lookalike, verdict: verdict("ask", "warn"), risk: riskLook }),
    observation(at("13:44:40"), "win32k_keyboard",
      { type: "key_state_polling", process: K_LONG, background_calls: 640, ms_since_last_key: 220 },
      { app: longPath, verdict: verdict("ask", "warn"), risk: riskLong }),
    observation(at("13:58:07"), "win32k_keyboard",
      { type: "windows_hook", process: K_FAKE, hook_type: 13, module: `C:\\Users\\user\\AppData\\Local\\Temp\\hk${RLO}cod.dll`, succeeded: true },
      { app: fakeBrowser, verdict: verdict("ask", "warn"), risk: riskFake }),
    observation(at("13:58:09"), "win32k_keyboard",
      { type: "windows_hook", process: K_FAKE, hook_type: 5, module: `C:\\Users\\user\\AppData\\Local\\Temp\\hk${RLO}cod.dll`, succeeded: false },
      { app: fakeBrowser, verdict: null, risk: riskCbt }),
    observation(at("13:58:11"), "win32k_keyboard",
      { type: "windows_hook", process: K_FAKE, hook_type: 42, module: null, succeeded: false },
      { app: fakeBrowser, verdict: null, risk: riskCbt }),
    observation(at("14:03:19"), "wts", { type: "session_changed", session: 3, state: "active", remote: true, client_address: `203.0.113.9${RLO}` }),
    observation(at("14:05:50"), "kernel_process",
      { type: "process_started", process: K_INVOICE, parent: K_EXPLORER, creator: K_FAKE, image: invoice.path, session: 1 }),
    observation(at("14:05:58"), "win32k_clipboard", { type: "clipboard_read", caller: K_INVOICE, owner: null, sequence: 7201, calls: 140 },
      { app: invoice, verdict: verdict("ask", "warn"), risk: riskInvoice }),
    observation(at("14:07:40"), "wfp",
      net(K_TAG, ntPath(tagName.path), "2001:db8::bad:c0de", 53, { protocol: 17, localPort: 61022 }),
      { app: tagName, verdict: verdict("deny", "prevent_before"), risk: riskTag }),
  ];
  const records = journal(entries, 46_021);
  const sources = [
    sourceHealth("win32k_clipboard", "working", serviceStart, at("14:12:59"), at("14:12:40")),
    sourceHealth("win32k_keyboard", "partial", at("14:09:30"), at("14:12:21"), at("14:12:38"), 4, "etw.reason_from_a_newer_service"),
    sourceHealth("kernel_process", "working", serviceStart, at("14:13:01"), at("14:12:42")),
    sourceHealth("wts", "working", serviceStart, at("14:03:19"), at("14:12:32")),
    sourceHealth("wfp", "working", serviceStart + 1000, at("14:12:59"), at("14:12:44")),
    sourceHealth("wfp_inbound", "working", serviceStart + 1000, quietLastEvent(quiet), at("14:12:44")),
    sourceHealth("journal", "working", serviceStart, at("14:13:01"), at("14:12:50")),
  ];
  const chart = activity({
    seed: 99,
    net: (index, random) => 3 + Math.floor(random() * 8),
    marks: [
      ["13:20:14", "kbd.raw", 1], ["13:44:40", "kbd.poll", 1], ["13:58:07", "kbd.hook", 1],
      ["14:03:19", "remote", 1], ["14:05:58", "clip.read", 1],
    ],
    levels: [["13:20:14", "attention"], ["13:44:40", "attention"], ["13:58:07", "suspicious"], ["14:05:58", "suspicious"], ["14:07:40", "attention"]],
    netRecords: quietSummaries(quiet).map((entry) => entry.utcMs),
    coverage: [{ source: "win32k_keyboard", from_utc_ms: at("14:09:30"), to_utc_ms: T0, state: "partial" }],
  });
  const hb = heartbeat(records, sources, { mode: "strict" });
  return [
    welcome(hb),
    // nothing waits in the digest and nothing was refused (the busy, queue and flood scenes show both)
    status(hb),
    { type: "events", request: 0, records: [...records].reverse(), more: true },
    chart,
    {
      type: "prompt",
      prompt: {
        seq: recordOf(records, "windows_hook", K_FAKE.pid, (kind) => kind.hook_type === 13).seq, nonce: "h1-3d9a6f2c8e0b41d7a5c3e8f1b2d09c47",
        expires_utc_ms: T0 + 333_000, policy_version: POLICY_VERSION, timing: "suspicion", capability: "kbd.hook",
        app: fakeBrowser, subject: subjectOf(fakeBrowser), risk: riskFake,
        offers: [
          { capability: "net", decision: "deny", term: { type: "forever" } },
          { capability: "kbd.hook", decision: "allow", term: { type: "until_reboot", boot: BOOT } },
        ],
        withheld: [notEnforceable("kbd.hook")],
        on_timeout: "ask",
        scope: "user",
      },
    },
    {
      type: "prompt",
      prompt: {
        seq: recordOf(records, "clipboard_read", K_INVOICE.pid).seq, nonce: "h2-a40c7e1d9b3f4268c0e5d7a1f39b6e82",
        expires_utc_ms: T0 + 95_000, policy_version: POLICY_VERSION, timing: "after", capability: "clip.read",
        app: invoice, subject: subjectOf(invoice), risk: riskInvoice,
        offers: [
          { capability: "net", decision: "deny", term: { type: "forever" } },
          { capability: "clip.read", decision: "allow", term: { type: "forever" } },
        ],
        withheld: [notEnforceable("clip.read")],
        on_timeout: "ask",
        scope: "user",
      },
    },
  ];
}

// ------------------------------------------------------------------ scenes: inbound port scans (model v4)

/** The moment an administrator turned the scan events on (the scan scene). */
const SCAN_EVENTS_ON = at("13:20:05");
const LAN_SCANNER = "192.168.1.23";
const LAN_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5900, 8080];
const NET_SWEEPER = "203.0.113.77";
const NET_PORTS = [22, 23, 25, 80, 81, 443, 445, 1080, 1433, 2323, 3306, 3389, 5060, 5432, 5900, 6379, 7547, 8000, 8080, 8081,
  8443, 8888, 9200, 10000, 27017];
const NET_SLOW = "2001:db8:7::5";
const DEMO_ADMIN = { sid: DEMO_SID, session: 1, elevated: true };

const RISK_SCAN_LAN = risk([["net.scan_lan", 60]], ["device_discovery", "network_monitoring_tool", "owner_security_scan"]);
const RISK_SCAN_INTERNET = risk([["net.scan_internet", 0]], ["internet_background_scanning"]);
const RISK_INFO = risk([], []);

/** A PortScan finding: derived, about an address (no application, no session). */
function portScan(utcMs, remote, scope, protocols, ports, findings) {
  return observation(utcMs, "wfp_inbound", {
    type: "port_scan", remote_address: remote, scope, protocols, local_ports: ports,
    port_sweep: findings.sweep ?? null, scanner: findings.scanner ?? null,
  }, { evidence: "derived", session: null, risk: scope === "lan" ? RISK_SCAN_LAN : RISK_SCAN_INTERNET });
}

/**
 * A few InboundSummary records of quiet internet background noise, for scenes whose
 * wfp_inbound source works: [clock of the minute start, drops, of them by port-scanning
 * prevention, optionally of them reply-shaped]. The source's last event is the newest of
 * them (`quietLastEvent`).
 */
function quietSummaries(minutes) {
  return minutes.map(([clock, drops, scan, replyShaped = 0]) => observation(at(clock) + 60_000 + 400, "wfp_inbound", {
    type: "inbound_summary", from_utc_ms: at(clock), to_utc_ms: at(clock) + 60_000, drops,
    remotes: Math.min(drops, 2), lan_drops: 0, internet_drops: drops,
    scan_prevention_drops: scan, firewall_drops: drops - scan, suppressed_alerts: 0,
    ...replyShapedField(replyShaped),
  }, { evidence: "observed", session: null, risk: RISK_INFO }));
}

/**
 * InboundSummary.reply_shaped_drops (model v4b): a subset of `drops` that looked like late
 * replies to this computer's own connections. The service omits it when 0 (absent = 0), and
 * the contract test round-trips the demo strictly, so the generator omits it too.
 */
const replyShapedField = (n) => (n > 0 ? { reply_shaped_drops: n } : {});
const quietLastEvent = (minutes) => Math.max(...minutes.map(([clock]) => at(clock) + 60_000 + 400));

/**
 * One InboundSummary per whole minute that had drops, written just after the
 * minute ended. Internet background noise is random; `extra` adds drops to the
 * minute starting at a clock time: [clock, { lan, internet, scan, remotes }].
 * When the scan events are off (`scanOn(minuteStart)` false), drops by
 * port-scanning prevention are not reported at all: only firewall drops count.
 * About every fourth minute some of the background internet drops look like late
 * replies to this computer's own connections (`reply_shaped_drops`, model v4b); they
 * come from a stream of their own, so the other numbers do not move with them.
 */
function inboundSummaries({ seed, from, to, extra = [], scanOn, suppressed = [] }) {
  const random = rng(seed);
  const replies = rng(seed + 1000);
  const extras = new Map(extra.map(([clock, add]) => [at(clock), add]));
  const entries = [];
  for (let start = from; start + 60_000 <= to; start += 60_000) {
    const reported = scanOn(start);
    const add = extras.get(start) ?? { lan: 0, internet: 0, scan: 0, remotes: 0 };
    const backgroundFirewall = Math.floor(random() * 3);
    const backgroundScan = Math.floor(random() * 6);
    const backgroundRemotes = 1 + Math.floor(random() * 3);
    const replyRoll = replies();
    const replyCount = 1 + Math.floor(replies() * 3);
    const scan = reported ? backgroundScan + add.scan : 0;
    const firewall = backgroundFirewall + (add.lan + add.internet - add.scan);
    const drops = scan + firewall;
    if (drops === 0) continue;
    const lan = Math.min(drops, add.lan);
    const internet = drops - lan;
    // a subset of the background (never of a scanner's extra drops), so always within `internet`
    const background = (reported ? backgroundScan : 0) + backgroundFirewall;
    const replyShaped = replyRoll < 0.25 ? Math.min(background, replyCount) : 0;
    entries.push(observation(start + 60_000 + 400, "wfp_inbound", {
      type: "inbound_summary", from_utc_ms: start, to_utc_ms: start + 60_000, drops,
      remotes: Math.min(drops, backgroundRemotes + add.remotes), lan_drops: lan, internet_drops: internet,
      scan_prevention_drops: scan, firewall_drops: firewall,
      suppressed_alerts: suppressed.includes(start) ? 2 : 0,
      ...replyShapedField(replyShaped),
    }, { evidence: "observed", session: null, risk: RISK_INFO }));
  }
  return entries;
}

function scanBaseEntries(serviceStart) {
  return [
    { utcMs: serviceStart, body: { type: "service_start", version: "0.1.0", previous_run_closed_cleanly: true, gap_from_utc_ms: null } },
    processSeen(serviceStart + 180, K_EXPLORER, key(5980, at("09:02:40")), EXPLORER.path),
    observation(serviceStart + 1200, "wfp_inbound",
      { type: "source_state_changed", source: "wfp_inbound", from: "unavailable", to: "partial", reason: "wfp.scan_events_off" }),
    observation(at("13:27:31"), "win32k_clipboard", { type: "clipboard_write", writer: K_BROWSER, class: "write", calls: 3 },
      { app: BROWSER, verdict: verdict("ask", "warn"), risk: RISK_BROWSER_WRITE }),
    observation(at("13:27:33"), "win32k_clipboard", { type: "clipboard_read", caller: K_BROWSER, owner: K_BROWSER, sequence: 7150, calls: 3 },
      { app: BROWSER, verdict: verdict("ask", "warn"), risk: RISK_BROWSER_OWN }),
    observation(at("14:06:10"), "wfp", net(K_BROWSER, ntPath(BROWSER.path), "2001:db8:40::17", 443, { blocked: false, localPort: 52240 }),
      { app: BROWSER, verdict: verdict("allow", "prevent_before", "rule", 4), risk: RISK_BROWSER_NET }),
    observation(at("14:12:40"), "win32k_clipboard", { type: "self_test", source: "win32k_clipboard", passed: true }),
  ];
}

function scanSources(serviceStart, inbound) {
  return [
    sourceHealth("win32k_clipboard", "working", serviceStart, at("14:12:58"), at("14:12:40")),
    sourceHealth("win32k_keyboard", "working", serviceStart, at("14:11:36"), at("14:12:38")),
    sourceHealth("kernel_process", "working", serviceStart, at("14:13:01"), at("14:12:42")),
    sourceHealth("wts", "working", serviceStart, at("09:03:14"), at("14:12:32")),
    sourceHealth("wfp", "working", serviceStart + 1000, at("14:13:00"), at("14:12:44")),
    inbound,
    sourceHealth("journal", "working", serviceStart, at("14:13:01"), at("14:12:50")),
  ];
}

function sceneScan() {
  const serviceStart = at("09:03:11");
  const summaries = inboundSummaries({
    seed: 41, from: WINDOW_FROM, to: T0, scanOn: (start) => start >= SCAN_EVENTS_ON,
    extra: [
      ["13:37:00", { lan: 0, internet: 27, scan: 21, remotes: 1 }],
      ["13:52:00", { lan: 20, internet: 0, scan: 16, remotes: 1 }],
      ["14:04:00", { lan: 0, internet: 2, scan: 2, remotes: 1 }],
    ],
    suppressed: [at("13:45:00")],
  });
  const scans = [
    portScan(at("13:37:32"), NET_SWEEPER, "internet", [6, 17], NET_PORTS, { sweep: { ports: 25, window_ms: 12_000 } }),
    portScan(at("13:52:51"), LAN_SCANNER, "lan", [6], LAN_PORTS, { sweep: { ports: 18, window_ms: 41_000 } }),
    portScan(at("14:04:41"), NET_SLOW, "internet", [6], [22, 23, 80, 443, 3389, 5900, 8080, 8443, 9200],
      { scanner: { failed: 9, succeeded: 0, span_ms: 12_030_000 } }),
  ];
  const entries = [
    ...scanBaseEntries(serviceStart),
    {
      utcMs: SCAN_EVENTS_ON,
      body: { type: "system_setting_changed", setting: "wfp.net_event_keywords", before: "0x00000000", after: "0x00000020", by: DEMO_ADMIN },
    },
    observation(SCAN_EVENTS_ON + 600, "wfp_inbound",
      { type: "source_state_changed", source: "wfp_inbound", from: "partial", to: "working", reason: "ok" }),
    ...summaries,
    ...scans,
  ];
  const records = journal(entries, 30_402, 0.42);
  const sources = scanSources(serviceStart, sourceHealth("wfp_inbound", "working", SCAN_EVENTS_ON + 600, at("14:13:00"), at("14:12:44")));
  const chart = activity({
    seed: 7,
    net: (index, random) => 2 + Math.floor(random() * 7),
    marks: [["13:27:31", "clip.write", 1], ["13:27:33", "clip.read", 1]],
    levels: [["13:52:51", "suspicious"]],
    netRecords: [...summaries, ...scans].map((entry) => entry.utcMs),
    coverage: [{ source: "wfp_inbound", from_utc_ms: WINDOW_FROM, to_utc_ms: SCAN_EVENTS_ON + 600, state: "partial" }],
  });
  const hb = heartbeat(records, sources, { beat: 22_250 });
  return [
    welcome(hb),
    status(hb),
    { type: "events", request: 0, records: [...records].reverse(), more: true },
    chart,
  ];
}

function sceneScanOff() {
  const serviceStart = at("09:03:11");
  const summaries = inboundSummaries({ seed: 43, from: WINDOW_FROM, to: T0, scanOn: () => false });
  const records = journal([...scanBaseEntries(serviceStart), ...summaries], 30_402, 0.42);
  const sources = scanSources(serviceStart,
    sourceHealth("wfp_inbound", "partial", serviceStart + 1200, at("14:12:20"), at("14:12:44"), 0, "wfp.scan_events_off"));
  const chart = activity({
    seed: 7,
    net: (index, random) => 2 + Math.floor(random() * 7),
    marks: [["13:27:31", "clip.write", 1], ["13:27:33", "clip.read", 1]],
    levels: [],
    netRecords: summaries.map((entry) => entry.utcMs),
    coverage: [{ source: "wfp_inbound", from_utc_ms: WINDOW_FROM, to_utc_ms: T0, state: "partial" }],
  });
  const hb = heartbeat(records, sources, { beat: 22_250 });
  return [
    welcome(hb),
    status(hb),
    { type: "events", request: 0, records: [...records].reverse(), more: true },
    chart,
  ];
}

// ------------------------------------------------------------------ scene: flood (counts of four and more digits)

/** Records of the flood scene that need attention within the hour: a four-digit figure. */
const FLOOD_COUNT = 1_024;
const clockOf = (utcMs) => new Date(utcMs).toISOString().slice(11, 19);

/**
 * The busy hour, plus a helper that polls the keyboard state again and again: over a thousand records that need
 * attention in the hour, and a journal of over a million records. The giant figures must stay inside their
 * fields at every width (tools/ui/shots.mjs checks it). No question is open. The flood records carry no program
 * identity (Windows named only the process), which keeps the file small.
 */
function sceneFlood() {
  const start = at("13:20:00");
  const step = Math.floor((at("14:12:30") - start) / FLOOD_COUNT);
  const flood = [];
  for (let index = 0; index < FLOOD_COUNT; index += 1) {
    flood.push(observation(start + index * step, "win32k_keyboard",
      { type: "key_state_polling", process: K_LUMEN_WEAK, background_calls: 900 + (index % 7) * 50, ms_since_last_key: 15 + (index % 11) },
      { app: null, verdict: verdict("ask", "warn"), risk: risk([["key_state_polling", 25], ["key_state_polling_heavy", 10]], []) }));
  }
  const records = journal([...busyEntries(), ...flood], 1_283_100);
  const chart = busyActivity();
  for (const entry of flood) {
    const bucket = chart.buckets[bucketIndex(entry.utcMs)];
    const poll = bucket.counts.find((item) => item.capability === "kbd.poll");
    if (poll) poll.count += 1;
    else bucket.counts.push({ capability: "kbd.poll", count: 1 });
    bucket.attention += 1;
  }
  const order = CAPABILITY_TABLE.map((entry) => entry.capability);
  for (const bucket of chart.buckets) bucket.counts.sort((a, b) => order.indexOf(a.capability) - order.indexOf(b.capability));
  const hb = heartbeat(records, busySources(), { beat: 1_283_377 });
  // a four-digit digest and refusal counts: the figures must fit too
  return [
    welcome(hb),
    status(hb, 1_017, { ...NO_REFUSALS, lost_records: 12, prompts_refused: 1_009, digest_evicted: 2_048, dossier_skipped: 31 }),
    { type: "events", request: 0, records: [...records].reverse(), more: true },
    chart,
  ];
}

// ------------------------------------------------------------------ scene: first (model v5, the journal begins mid-hour)

/** The first record this installation ever wrote: nothing was recorded before it. */
const FIRST_START = at("13:41:07");

/**
 * A fresh installation: the journal begins at 13:41, inside the hour on screen. Before it the
 * service did not run on this computer at all; the window draws that time as plain paper with
 * «журнал начинается в 13:41», never as a hatched gap (nothing was lost: nothing existed). The
 * service reports it as `unavailable` coverage for every source, as it does before every start.
 */
function sceneFirst() {
  const quiet = [["13:52:00", 1, 1], ["14:08:00", 2, 1]];
  const entries = [
    ...quietSummaries(quiet),
    { utcMs: FIRST_START, body: { type: "service_start", version: "0.1.0", previous_run_closed_cleanly: true, gap_from_utc_ms: null } },
    processSeen(FIRST_START + 180, K_EXPLORER, key(5980, at("09:02:40")), EXPLORER.path),
    processSeen(FIRST_START + 190, K_BROWSER, K_EXPLORER, BROWSER.path),
    observation(at("13:52:44"), "win32k_clipboard", { type: "clipboard_write", writer: K_TABULA, class: "synthesized_by_read", calls: 1 },
      { app: TABULA, verdict: null, risk: null, evidence: "derived" }),
    observation(at("14:05:15"), "win32k_clipboard", { type: "clipboard_write", writer: K_BROWSER, class: "write", calls: 3 },
      { app: BROWSER, verdict: verdict("ask", "warn"), risk: RISK_BROWSER_WRITE }),
    observation(at("14:05:17"), "win32k_clipboard", { type: "clipboard_read", caller: K_BROWSER, owner: K_BROWSER, sequence: 7150, calls: 3 },
      { app: BROWSER, verdict: verdict("ask", "warn"), risk: RISK_BROWSER_OWN }),
    observation(at("14:12:40"), "win32k_clipboard", { type: "self_test", source: "win32k_clipboard", passed: true }),
  ];
  const records = journal(entries, 1, 0.42);
  const sources = [
    sourceHealth("win32k_clipboard", "working", FIRST_START, at("14:12:58"), at("14:12:40")),
    sourceHealth("win32k_keyboard", "working", FIRST_START, at("14:11:36"), at("14:12:38")),
    sourceHealth("kernel_process", "working", FIRST_START, at("14:13:01"), at("14:12:42")),
    sourceHealth("wts", "working", FIRST_START, at("13:41:09"), at("14:12:32")),
    sourceHealth("wfp", "working", FIRST_START + 1000, at("14:13:00"), at("14:12:44")),
    sourceHealth("wfp_inbound", "working", FIRST_START + 1000, quietLastEvent(quiet), at("14:12:44")),
    sourceHealth("journal", "working", FIRST_START, at("14:13:01"), at("14:12:50")),
  ];
  const chart = activity({
    seed: 21,
    net: (index, random) => 2 + Math.floor(random() * 6),
    marks: [["13:52:44", "clip.read", 1], ["14:05:15", "clip.write", 1], ["14:05:17", "clip.read", 1]],
    levels: [],
    downUntil: FIRST_START,
    netRecords: quietSummaries(quiet).map((entry) => entry.utcMs),
    coverage: beforeStart(FIRST_START),
    journalStart: { seq: records[0].seq, utc_ms: records[0].at.utc_ms },
  });
  const hb = heartbeat(records, sources, { beat: 1_910 });
  return [
    welcome(hb),
    status(hb),
    // the journal holds nothing older: the first page is the whole journal
    { type: "events", request: 0, records: [...records].reverse(), more: false },
    chart,
  ];
}

// ------------------------------------------------------------------ scene: crash (model v5, an unclean restart)

/** The last record of the run that ended without a stop record, and the start of the next run. */
const CRASH_LAST = at("13:30:12");
const CRASH_START = at("13:36:40");

/**
 * The service ran from the morning, ended at 13:30 without writing a stop record (a power cut, a
 * killed process), and started again at 13:36. That interval is a red gap: what happened in it is
 * unknown, and the journal cannot say why it ended (`service.unclean_stop`).
 */
function sceneCrash() {
  const morning = at("09:03:11");
  const quiet = [["13:20:00", 1, 1], ["13:58:00", 2, 1]];
  const entries = [
    ...quietSummaries(quiet),
    { utcMs: morning, body: { type: "service_start", version: "0.1.0", previous_run_closed_cleanly: true, gap_from_utc_ms: null } },
    processSeen(morning + 180, K_EXPLORER, key(5980, at("09:02:40")), EXPLORER.path),
    observation(at("13:27:31"), "win32k_clipboard", { type: "clipboard_write", writer: K_BROWSER, class: "write", calls: 3 },
      { app: BROWSER, verdict: verdict("ask", "warn"), risk: RISK_BROWSER_WRITE }),
    observation(CRASH_LAST, "win32k_clipboard", { type: "clipboard_read", caller: K_BROWSER, owner: K_BROWSER, sequence: 7150, calls: 3 },
      { app: BROWSER, verdict: verdict("ask", "warn"), risk: RISK_BROWSER_OWN }),
    {
      utcMs: CRASH_START,
      body: {
        type: "service_start", version: "0.1.0", previous_run_closed_cleanly: false, gap_from_utc_ms: CRASH_LAST,
        reason: "service.unclean_stop",
      },
    },
    processSeen(CRASH_START + 200, K_EXPLORER, key(5980, at("09:02:40")), EXPLORER.path),
    processSeen(CRASH_START + 210, K_BROWSER, K_EXPLORER, BROWSER.path),
    observation(at("14:06:10"), "wfp", net(K_BROWSER, ntPath(BROWSER.path), "2001:db8:40::17", 443, { blocked: false, localPort: 52240 }),
      { app: BROWSER, verdict: verdict("allow", "prevent_before", "rule", 4), risk: RISK_BROWSER_NET }),
    observation(at("14:12:40"), "win32k_clipboard", { type: "self_test", source: "win32k_clipboard", passed: true }),
  ];
  const records = journal(entries, 30_402, 0.42);
  const sources = [
    sourceHealth("win32k_clipboard", "working", CRASH_START, at("14:12:58"), at("14:12:40")),
    sourceHealth("win32k_keyboard", "working", CRASH_START, at("14:11:36"), at("14:12:38")),
    sourceHealth("kernel_process", "working", CRASH_START, at("14:13:01"), at("14:12:42")),
    sourceHealth("wts", "working", CRASH_START, at("13:36:42"), at("14:12:32")),
    sourceHealth("wfp", "working", CRASH_START + 1000, at("14:13:00"), at("14:12:44")),
    sourceHealth("wfp_inbound", "working", CRASH_START + 1000, quietLastEvent(quiet), at("14:12:44")),
    sourceHealth("journal", "working", CRASH_START, at("14:13:01"), at("14:12:50")),
  ];
  const everything = CAPABILITY_TABLE.map((entry) => entry.capability);
  const chart = activity({
    seed: 31,
    net: (index, random) => 2 + Math.floor(random() * 7),
    marks: [["13:27:31", "clip.write", 1], ["13:30:12", "clip.read", 1]],
    levels: [],
    // nothing was counted while the service did not run (the minutes it covers wholly)
    blind: everything.map((capability) => [capability, "13:31:00", "13:35:59"]),
    netRecords: quietSummaries(quiet).map((entry) => entry.utcMs),
    // the service reports the time it did not run as `unavailable` for every source
    coverage: SOURCES.map((source) => ({ source, from_utc_ms: CRASH_LAST, to_utc_ms: CRASH_START, state: "unavailable" })),
    downtime: [{ from_utc_ms: CRASH_LAST, to_utc_ms: CRASH_START, clean: false, reason: "service.unclean_stop" }],
  });
  const hb = heartbeat(records, sources, { beat: 2_380 });
  return [
    welcome(hb),
    status(hb),
    { type: "events", request: 0, records: [...records].reverse(), more: true },
    chart,
  ];
}

// ------------------------------------------------------------------ write

const FILES = {
  "busy.json": sceneBusy(),
  "calm.json": sceneCalm(),
  "hostile.json": sceneHostile(),
  "queue.json": sceneQueue(),
  "withheld.json": sceneWithheld(),
  "scan.json": sceneScan(),
  "scan-off.json": sceneScanOff(),
  "flood.json": sceneFlood(),
  "first.json": sceneFirst(),
  "crash.json": sceneCrash(),
};
/** Large files are written one record per line instead of indented. */
const COMPACT = new Set(["flood.json"]);

// Every non-ASCII character is written as a \uXXXX escape: the hostile scene contains direction
// overrides and look-alike letters, and a data file must not be able to mislead its own reader.
const escape = (text) => text.replace(/[\u0080-\uffff]/g, (ch) => "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0"));
const toJson = (messages) => escape(JSON.stringify(messages, null, 1)) + "\n";
const toCompactJson = (messages) => `[\n${messages.map((message) => {
  if (!Array.isArray(message.records)) return escape(JSON.stringify(message));
  const { records, ...rest } = message;
  const head = escape(JSON.stringify({ ...rest, records: [] })).replace(/\[\]\}$/, "");
  return `${head}[\n${records.map((record) => escape(JSON.stringify(record))).join(",\n")}\n]}`;
}).join(",\n")}\n]\n`;

await mkdir(OUT, { recursive: true });
for (const [name, messages] of Object.entries(FILES)) {
  await writeFile(resolve(OUT, name), COMPACT.has(name) ? toCompactJson(messages) : toJson(messages), "utf8");
  console.log(`${name}: ${messages.length} messages`);
}
