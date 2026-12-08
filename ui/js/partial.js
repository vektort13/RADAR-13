// RADAR-13 · a partial source is shown by the REASON of its partial state.
//
// A source in state `partial` sees, but not everything. Why matters:
//
//   quiet    a known, deliberate limit of the configuration; nothing was lost.
//            Today only `wfp.scan_events_off`: the computer-wide Windows
//            setting that makes Windows report drops by its port-scanning
//            prevention is off. Shown calm, as observation NARROWED by a
//            setting: the interface class "narrowed" (ink word, cobalt mark,
//            cobalt hatch), never the problem mark, the red word or the red
//            hatch. Still clearly «not everything is observed»: the word stays
//            «неполно» and the hatch stays (hatch = not observing, fully or
//            partly; its colour says whether that is a problem).
//   problem  anything else: events lost, a self-check that failed, a reason this
//            build does not know. Shown as before: problem mark, red word, red hatch.
//
// REASON_KINDS classifies EVERY reason code of the wire vocabulary
// (lab/results/catalog/vocabulary.json, generated from crates/r13-model): a
// code added there fails ui/tests/partial.test.mjs until this table decides
// it. Codes that never come with `partial` (link.*, pipe.*, journal.* …) are
// classified too, as "problem", so the decision is never left implicit. At
// run time a reason this table does not know is a problem.
//
// Coverage spans (the charts) carry a state but no reason; `narrowedSpanResolver`
// tells from the loaded records and the last heartbeat whether a partial span
// lies entirely inside a time the source was partial for a quiet reason.
//
// No DOM, no I/O.

/** @typedef {"quiet"|"problem"} PartialKind */

const QUIET = ["wfp.scan_events_off", "security.sampled", "security.sysmon_unavailable", "security.audit_unavailable"];

const PROBLEM = [
  "ok", "not_subscribed", "not_implemented", "stopped", "failed", "events_lost", "selftest.overdue", "selftest.failed",
  "integrity.unverified", "coverage.history_unknown",
  "service.not_running", "service.unclean_stop", "service.stop_requested", "service.stop_console", "service.stop_scm",
  "service.stop_system_shutdown", "service.stop_fatal", "offer.not_enforceable",
  "prompt.attribution_inexact", "prompt.own_component", "prompt.own_data",
  "etw.access_denied", "etw.session_exists", "etw.session_stopped", "etw.invalid_argument", "etw.os_error",
  "etw.consumer_thread", "etw.events_lost", "etw.schema_mismatch", "etw.decode_failed",
  "wfp.access_denied", "wfp.engine_unavailable", "wfp.net_events_disabled", "wfp.owned_by_another_session", "wfp.os_error",
  "wts.os_error",
  "journal.bad_schema", "journal.malformed_hash", "journal.hash_mismatch", "journal.seq_gap", "journal.prev_mismatch",
  "journal.unreadable_line", "journal.non_canonical_line", "journal.segment_name_mismatch", "journal.prune_anchor_unreadable",
  "journal.prune_anchor_mismatch", "journal.prune_leftover", "journal.tail_truncated", "journal.anchor_diverged",
  "journal.reanchored", "journal.local_anchor_unreadable", "journal.bad_anchor_file", "journal.wall_clock_backwards",
  "journal.monotonic_backwards", "journal.io", "journal.locked", "journal.writer_failed", "journal.record_too_large",
  "journal.seq_exhausted", "journal.too_many_segments", "journal.encode", "journal.invalid_config",
  "journal.checkpoint_body_reserved",
  "link.no_handshake", "link.challenge_mismatch", "link.challenge_reused", "link.challenge_unusable", "link.replay",
  "link.unverified_generation", "link.encode_failed", "link.held_overflow", "link.no_welcome", "link.random_failed",
  "link.refused", "link.ui_backlog", "link.undecodable_frames",
  "pipe.access_denied", "pipe.bad_frame", "pipe.busy", "pipe.closed", "pipe.connect_failed", "pipe.not_a_pipe",
  "pipe.not_found", "pipe.read_failed", "pipe.server_identity", "pipe.server_unverifiable", "pipe.write_failed",
  "security.log_unavailable", "security.partial", "security.query_failed", "security.watch_overflow",
  "security.access_denied", "security.not_available", "security.capacity",
];

/** Every reason code of the vocabulary to the kind of partial state it makes. */
export const REASON_KINDS = Object.freeze(Object.fromEntries([
  ...QUIET.map((code) => [code, "quiet"]),
  ...PROBLEM.map((code) => [code, "problem"]),
]));

/**
 * The kind of a partial state with this reason. A reason the table does not
 * know (a newer service, a malformed value) is a problem.
 * @param {unknown} reason
 * @returns {PartialKind}
 */
export function partialKind(reason) {
  return typeof reason === "string" && Object.hasOwn(REASON_KINDS, reason) ? REASON_KINDS[reason] : "problem";
}

/** Whether a source in this state for this reason is narrowed by a setting (a quiet partial). */
export function isNarrowed(state, reason, source = null) {
  // These codes describe confirmed configuration, only on their own source.
  // An absent optional channel stays unavailable; it never becomes working.
  if (reason === "security.sysmon_unavailable") return source === "system_monitor" && (state === "partial" || state === "unavailable");
  if (reason === "security.audit_unavailable") return source === "windows_security" && state === "partial";
  return state === "partial" && partialKind(reason) === "quiet";
}

/** A closed optional-channel gap is still missing coverage, without a failure claim. */
export function isNarrowedGap(kind) {
  return kind?.type === "coverage_gap" && !(kind.lost_events > 0) && isNarrowed("unavailable", kind.reason, kind.source);
}

/**
 * When each source was partial for a quiet reason, from the loaded
 * `source_state_changed` records and the last heartbeat. A change to `partial`
 * with a quiet reason opens a span; any other change of that source closes it
 * (the monitor writes a change at every change of reason, even when the state
 * stays `partial`). The heartbeat says whether the span is still open. A
 * loaded `coverage_gap` of the source (events lost) is never quiet.
 *
 * The heartbeat's `since_utc_ms` is when the source entered the STATE, not the
 * reason: a change of reason alone does not restart it (r13-journal health.rs),
 * so an episode of lost events inside a long quiet partial keeps the old
 * `since`. Without a loaded change record the quiet reason is therefore known
 * only back to the KNOWLEDGE HORIZON, the oldest loaded record (every change
 * after it is loaded): the open span starts at max(since, horizon), and before
 * it the reason is unknown.
 *
 * The answer for a span is true only when the WHOLE span lies inside such a
 * time (1 s of slack at the ends: the coverage and the records are written at
 * slightly different moments). When it is not known, the answer is false: a
 * partial span of unknown reason is shown as a problem.
 *
 * The returned function also has `openSince(source)`: where the quiet span the
 * heartbeat says is still open begins, or null when there is none.
 *
 * @param {object[]} records  journal records, any order
 * @param {object|null} heartbeat  the service's last word (the caller decides whether it may say "now")
 * @returns {((source: string, fromUtcMs: number, toUtcMs: number) => boolean) & { openSince: (source: string) => number|null }}
 */
export function narrowedSpanResolver(records, heartbeat) {
  /** @type {Map<string, { from: number, to: number, state: string }[]>} */
  const quiet = new Map();
  /** @type {Map<string, [number, number][]>} */
  const lost = new Map();
  /** @type {Map<string, number>} */
  const openFrom = new Map();
  const changes = new Map();
  const horizon = knowledgeHorizon(records);
  for (const record of records ?? []) {
    const body = record?.body;
    if (body?.type !== "observation") continue;
    const kind = body.observation?.kind;
    if (kind?.type === "source_state_changed" && typeof kind.source === "string") {
      if (!changes.has(kind.source)) changes.set(kind.source, []);
      changes.get(kind.source).push(record);
    } else if (kind?.type === "coverage_gap" && typeof kind.source === "string"
      && Number.isFinite(kind.from_utc_ms) && Number.isFinite(kind.to_utc_ms)) {
      if (!isNarrowedGap(kind)) {
        if (!lost.has(kind.source)) lost.set(kind.source, []);
        lost.get(kind.source).push([kind.from_utc_ms, kind.to_utc_ms]);
      }
    }
  }
  const beat = new Map();
  for (const health of heartbeat?.sources ?? []) if (!beat.has(health.source)) beat.set(health.source, health);

  for (const source of new Set([...changes.keys(), ...beat.keys()])) {
    const spans = [];
    let open = null;
    let openState = null;
    for (const record of (changes.get(source) ?? []).sort((a, b) => a.seq - b.seq)) {
      const kind = record.body.observation.kind;
      const at = record.at?.utc_ms ?? 0;
      const narrowed = isNarrowed(kind.to, kind.reason, source);
      if (open !== null && (!narrowed || kind.to !== openState)) {
        spans.push({ from: open, to: at, state: openState });
        open = null;
        openState = null;
      }
      if (narrowed && open === null) { open = at; openState = kind.to; }
    }
    const health = beat.get(source) ?? null;
    const since = Number.isFinite(health?.since_utc_ms) ? health.since_utc_ms : null;
    if (health && !(health.state === "unavailable" && health.lost_events > 0) && isNarrowed(health.state, health.reason, source)) {
      // no loaded change opened it: quiet only from the later of the state's start and the knowledge horizon
      const start = open !== null && openState === health.state ? open : Math.max(since ?? horizon, horizon);
      if (Number.isFinite(start)) {
        spans.push({ from: start, to: Infinity, state: health.state });
        openFrom.set(`${source}:${health.state}`, start);
      }
    } else if (open !== null) spans.push({ from: open, to: since !== null && since >= open ? since : Infinity, state: openState });
    if (spans.length > 0) quiet.set(source, spans);
  }

  const SLACK_MS = 1_000;
  const resolve = (source, fromUtcMs, toUtcMs, state = "partial") => {
    const spans = quiet.get(source);
    if (!spans || !(toUtcMs > fromUtcMs)) return false;
    if ((lost.get(source) ?? []).some(([from, to]) => from < toUtcMs && fromUtcMs < to)) return false;
    return spans.some((span) => span.state === state && span.from <= fromUtcMs + SLACK_MS && toUtcMs - SLACK_MS <= span.to);
  };
  resolve.openSince = (source, state = "partial") => openFrom.get(`${source}:${state}`) ?? null;
  return resolve;
}

/**
 * The knowledge horizon of a set of loaded records: the time of the oldest one
 * (Infinity when none is loaded). The page holds the newest records of the
 * journal, so every record after it is loaded, and before it nothing is known.
 * @param {object[]} records
 * @returns {number}
 */
export function knowledgeHorizon(records) {
  let horizon = Infinity;
  for (const record of records ?? []) {
    const at = record?.at?.utc_ms;
    if (Number.isFinite(at) && at < horizon) horizon = at;
  }
  return horizon;
}
