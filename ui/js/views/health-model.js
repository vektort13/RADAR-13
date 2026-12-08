// RADAR-13 · view 05 «Состояние защиты»: the pure part. No DOM, no clock.
//
// The view says how RADAR-13 observes, never how safe the computer is. What
// this file decides:
//
//   observationSummary  the cobalt field: how many sources work, which do not,
//                       the time of the last check. Only a fresh status has a
//                       number; otherwise the field is unknown and says how old
//                       the data is (rule c). There is no "all good" verdict:
//                       when everything works the field says exactly that.
//                       A source narrowed by a setting (a quiet partial,
//                       partial.js) is neither working nor impaired: it is
//                       listed apart (`narrowed`) and said calmly.
//   sourceLedger        one row per source in the fixed order (store.js
//                       sourceRows): state, since when, last event, last
//                       self-test, lost events, reason code. Not fresh: every
//                       row is unknown and the last known state is carried as old.
//   coverageLanes       per source, the last hour as runs of observed / narrowed
//                       / unconfirmed / partial (a problem) / hard gap / unknown
//                       (rule e: a gap is a gap, not silence; narrowed is
//                       hatched in cobalt, a problem partial in a lighter red).
//                       The time the service did not run is said by the
//                       service (model v5): before the journal (no hatch), a
//                       clean stop (the quiet cobalt hatch), an unclean end (red).
//   counterRows         what the service refused or could not do since it
//                       started (model v5, Status.counters): every counter,
//                       zero said calmly, or «не сообщает» from an older service.
//   capabilityRows      every capability with the enforcement the heartbeat
//                       reports (rule f) and the state of the sources it depends
//                       on; a capability whose sources do not all work is marked
//                       (a source narrowed by a setting does not mark it).

import { CAPABILITIES, ENFORCEMENTS, enforcementOf, enforcementRank, SERVICE_COUNTERS, SOURCES, sourcesOf } from "../model.js";
import { gapKindOf, serviceSpans, serviceTimeline, startupOf } from "../activity.js";
import { fmtClock, fmtDuration } from "../format.js";
import { isNarrowed, narrowedSpanResolver } from "../partial.js";
import { sourceRows } from "../store.js";

/** Link states as the host reports them (transport/envelope.js LINK_STATES). */
export const LINK_WORDS = Object.freeze(["connecting", "connected", "no_service", "untrusted_service", "protocol_mismatch", "lost"]);

/** Verdict reasons with a localised word: the host's FRESH_REASONS and the page's own watchdog. */
export const VERDICT_REASONS = Object.freeze(["ok", "no_heartbeat", "stale_heartbeat", "generation_changed", "challenge_failed", "disconnected", "watchdog"]);

// ---------------------------------------------------------------- the cobalt field

/**
 * @param {object} state store state
 * @param {{ fresh: boolean, ageMs: number|null }} status
 * @returns {{ known: boolean, total: number, working: number|null, impaired: { source: string, state: string|null }[],
 *             narrowed: { source: string, state: string }[],
 *             lastCheckUtcMs: number|null, newestSelftestUtcMs: number|null, oldestSelftestUtcMs: number|null }}
 *   working: the sources that work fully; impaired: those that do not work as they should;
 *   narrowed: those a setting narrows (partial for a quiet reason) — in neither list
 */
export function observationSummary(state, status) {
  const rows = sourceRows(state, status);
  const heartbeat = state.heartbeat;
  const selftests = (heartbeat?.sources ?? []).map((source) => source.last_selftest_utc_ms).filter((value) => typeof value === "number");
  const base = {
    total: rows.length,
    lastCheckUtcMs: typeof heartbeat?.utc_ms === "number" ? heartbeat.utc_ms : null,
    newestSelftestUtcMs: selftests.length > 0 ? Math.max(...selftests) : null,
    oldestSelftestUtcMs: selftests.length > 0 ? Math.min(...selftests) : null,
  };
  if (!status.fresh) return { ...base, known: false, working: null, impaired: [], narrowed: [] };
  const narrowed = rows.filter((row) => row.present === "narrowed").map((row) => ({ source: row.source, state: row.state }));
  const impaired = rows.filter((row) => row.state !== "working" && row.present !== "narrowed").map((row) => ({ source: row.source, state: row.state }));
  return { ...base, known: true, working: rows.length - impaired.length - narrowed.length, impaired, narrowed };
}

// ---------------------------------------------------------------- the sources ledger

/**
 * @returns {{ source: string, number: number, known: boolean, state: string|null, present: string, mark: string,
 *             health: object|null, sinceUtcMs: number|null, lastEventUtcMs: number|null, lastSelftestUtcMs: number|null,
 *             lost: number|null, reason: string|null }[]}
 */
export function sourceLedger(state, status) {
  return sourceRows(state, status).map((row) => {
    const health = row.lastKnown;
    const time = (value) => (typeof value === "number" ? value : null);
    return {
      source: row.source, number: row.number, known: row.known, state: row.state, present: row.present, mark: row.mark,
      health,
      sinceUtcMs: time(health?.since_utc_ms),
      lastEventUtcMs: time(health?.last_event_utc_ms),
      lastSelftestUtcMs: time(health?.last_selftest_utc_ms),
      lost: Number.isSafeInteger(health?.lost_events) ? health.lost_events : null,
      reason: typeof health?.reason === "string" ? health.reason : null,
    };
  });
}

/** Keep losses and unconfirmed states visible; a deliberate narrowing is shown separately. */
export function groupSources(rows) {
  const attention = [], narrowed = [], working = [];
  for (const row of rows) {
    if (!row.known || row.lost > 0 || row.state !== "working" && row.present !== "narrowed") attention.push(row);
    else if (row.present === "narrowed") narrowed.push(row);
    else working.push(row);
  }
  return { attention, narrowed, working };
}

// ---------------------------------------------------------------- coverage of the last hour

/**
 * Runs of one hour per source.
 *
 * Inputs: the coverage spans of the activity reply (intervals in which a
 * source did not work), the current state of each source from the heartbeat
 * (when the status is fresh: from `since_utc_ms` to now), and, when the status
 * is not fresh, "unknown" on every lane from the last confirmation to now.
 * The worse kind wins where they overlap: unknown > hard > partial > soft > integrity > narrowed.
 * "integrity" (integrity not verified) is not a gap — the source observed —
 * and is drawn with the problem mark, never hatched; it is not in `missingMs`.
 * "partial" is a problem partial (events lost, a failure, a reason not known):
 * the lighter problem hatch; "soft" is a source that did not confirm it works.
 * "narrowed" is a partial span of a quiet reason (partial.js: told from the
 * loaded records and the heartbeat; a span whose reason is not known is a
 * problem partial): hatched in cobalt, counted in `missingMs` and in `narrowedMs`.
 *
 * The time the service itself explains (model v5, activity.js `serviceSpans`) is the same on every lane
 * and wins over what the coverage spans say about it (only "unknown" wins over it): "before" — before
 * the journal's first record, not hatched and not a gap (`beforeMs`, not in `missingMs`); "stopped" — a
 * clean stop, the quiet cobalt hatch (`stoppedMs`, in `missingMs`); "hard" — an unclean or fatal end.
 * A source that comes up within SOURCE_STARTUP_MS of the start after a clean stop is "stopped" from the
 * start until it came up (activity.js `startupOf`): the tail of the stop, not a problem.
 *
 * @param {{ activity: object|null, heartbeat: object|null, status: { fresh: boolean, ageMs: number|null },
 *           nowUtcMs: number, sources?: string[], records?: object[] }} input
 * @returns {{ fromUtcMs: number, toUtcMs: number, journalStartUtcMs: number|null,
 *             lanes: { source: string, runs: { fromUtcMs: number, toUtcMs: number, kind: "ok"|"before"|"narrowed"|"stopped"|"integrity"|"soft"|"partial"|"hard"|"unknown" }[],
 *             missingMs: number, hardMs: number, partialMs: number, softMs: number, narrowedMs: number, stoppedMs: number, beforeMs: number,
 *             unknownMs: number, integrityMs: number }[] } | null}  null without an activity reply; journalStartUtcMs: where the
 *             journal begins when that lies inside the hour (the marker), otherwise null
 */
export function coverageLanes({ activity, heartbeat, status, nowUtcMs, sources, records = [] }) {
  if (!activity) return null;
  const from = activity.from_utc_ms;
  const to = Math.min(nowUtcMs, activity.from_utc_ms + activity.buckets.length * activity.bucket_ms);
  const order = sources ?? [...SOURCES, ...(heartbeat?.sources ?? []).map((entry) => entry.source).filter((id) => !SOURCES.includes(id))];
  const silentSince = !status.fresh ? (typeof status.ageMs === "number" ? nowUtcMs - status.ageMs : from) : null;
  // integrity (observed, but what it produced is not verified) is not a gap: any problem gap over it wins;
  // a narrowed stretch (not a problem) never hides it
  // "stopped" here is only the start-up after a clean stop (the stop itself is the service's own span)
  const rank = { ok: 0, narrowed: 1, stopped: 2, integrity: 3, soft: 4, partial: 5, hard: 6, unknown: 7 };
  const narrowedSpan = narrowedSpanResolver(Array.isArray(records) ? records : [], heartbeat);
  const kindOf = (state, narrowed = false) => (state === "integrity_unverified" ? "integrity" : gapKindOf(state, narrowed));
  const timeline = serviceTimeline(activity);
  const own = serviceSpans(timeline, from, to);
  const ownPoints = own.flatMap((span) => [span.fromUtcMs, span.toUtcMs]);

  const lanes = order.map((source) => {
    const spans = [];
    const add = (kind, a, b) => {
      const lo = Math.max(a, from);
      const hi = Math.min(b, to);
      if (hi > lo) spans.push({ kind, a: lo, b: hi });
    };
    for (const span of activity.coverage ?? []) {
      if (span.source !== source) continue;
      const kind = kindOf(span.state, ["partial", "unavailable"].includes(span.state) && narrowedSpan(source, span.from_utc_ms, span.to_utc_ms, span.state));
      if (!kind) continue;
      // the source coming up after a deliberate start is the tail of that stop (activity.js startupOf)
      const startup = startupOf(timeline, span);
      if (startup) {
        add(kind, span.from_utc_ms, Math.min(span.to_utc_ms, startup.toUtcMs));
        add("stopped", Math.max(span.from_utc_ms, startup.toUtcMs), span.to_utc_ms);
      } else {
        add(kind, span.from_utc_ms, span.to_utc_ms);
      }
    }
    const health = (heartbeat?.sources ?? []).find((entry) => entry.source === source) ?? null;
    if (status.fresh) {
      const since = typeof health?.since_utc_ms === "number" ? health.since_utc_ms : from;
      if (health && !(health.state === "unavailable" && health.lost_events > 0) && isNarrowed(health.state, health.reason, source)) {
        // since_utc_ms dates the state, not the reason: quiet only from where the loaded records say so
        // (partial.js, the knowledge horizon); before that the reason is not known, which is a problem
        const quietFrom = Math.max(since, narrowedSpan.openSince(source, health.state) ?? Infinity);
        add(kindOf(health.state, false), since, Math.min(quietFrom, to));
        if (quietFrom < to) add(kindOf(health.state, true), quietFrom, to);
      } else {
        const kind = health ? kindOf(health.state, false) : "hard";
        if (kind) add(kind, since, to);
      }
    } else {
      add("unknown", silentSince, to);
    }
    // sweep over the cut points
    const points = [...new Set([from, to, ...spans.flatMap((span) => [span.a, span.b]), ...ownPoints])].sort((x, y) => x - y);
    const runs = [];
    for (let index = 0; index + 1 < points.length; index += 1) {
      const a = points[index];
      const b = points[index + 1];
      let kind = "ok";
      for (const span of spans) if (span.a < b && span.b > a && rank[span.kind] > rank[kind]) kind = span.kind;
      // the service explains this stretch: before the journal, stopped, or not running (only "unknown" stays)
      const svc = own.find((span) => span.fromUtcMs < b && span.toUtcMs > a);
      if (svc && kind !== "unknown") kind = svc.kind;
      const last = runs[runs.length - 1];
      if (last && last.kind === kind) last.toUtcMs = b;
      else runs.push({ fromUtcMs: a, toUtcMs: b, kind });
    }
    const length = (kind) => runs.filter((run) => run.kind === kind).reduce((sum, run) => sum + run.toUtcMs - run.fromUtcMs, 0);
    // missingMs keeps every kind of gap; hardMs / partialMs / softMs / narrowedMs / stoppedMs tell "not observed"
    // from "observed incompletely, a problem" from "not confirmed" from "narrowed by a setting" from "the service
    // was stopped"; the time before the journal is no gap (nothing was promised) and has its own beforeMs
    return {
      source, runs, missingMs: length("hard") + length("partial") + length("soft") + length("narrowed") + length("stopped"),
      hardMs: length("hard"), partialMs: length("partial"), softMs: length("soft"),
      narrowedMs: length("narrowed"), stoppedMs: length("stopped"), beforeMs: length("before"),
      unknownMs: length("unknown"), integrityMs: length("integrity"),
    };
  });
  const start = timeline.journalStartUtcMs;
  return { fromUtcMs: from, toUtcMs: to, journalStartUtcMs: start !== null && start > from && start < to ? start : null, lanes };
}

/**
 * The word after a lane's name in the coverage of the hour: its gap, "unknown now" or "no gaps". A lane
 * whose only gap is partial observation says «неполно», not «пробел»: the source saw, but not everything;
 * a lane narrowed by a setting says «сужено настройкой». A problem word never hides a stop of the service
 * in the same hour: «пробел 17 с · остановка 54 мин» (`withStop` false: the worst word alone, for a label
 * that has no room for both).
 * @param {ReturnType<typeof coverageLanes>["lanes"][number]} lane
 * @param {ReturnType<typeof import("../i18n/index.js").createTranslator>} t
 * @param {{ withStop?: boolean }} [options]
 * @returns {string}
 */
export function laneGap(lane, t, { withStop = true } = {}) {
  const hardMs = lane.hardMs ?? lane.missingMs;
  const stoppedMs = lane.stoppedMs ?? 0;
  const andStop = (gap) => (withStop && stoppedMs > 0 ? t("health.cov.lane.and_stopped", { gap, d: fmtDuration(stoppedMs, t) }) : gap);
  if (hardMs > 0) return andStop(t("health.cov.lane.gap", { d: fmtDuration(hardMs, t) }));
  if ((lane.partialMs ?? 0) > 0) return andStop(t("health.cov.lane.partial", { d: fmtDuration(lane.partialMs, t) }));
  if ((lane.softMs ?? 0) > 0) return andStop(t("health.cov.lane.soft", { d: fmtDuration(lane.softMs, t) }));
  if (lane.integrityMs > 0) return andStop(t("health.cov.lane.integrity", { d: fmtDuration(lane.integrityMs, t) }));
  // the service stopped on purpose: not observed, said calmly
  if (stoppedMs > 0) return t("health.cov.lane.stopped", { d: fmtDuration(stoppedMs, t) });
  if ((lane.narrowedMs ?? 0) > 0) return t("health.cov.lane.narrowed", { d: fmtDuration(lane.narrowedMs, t) });
  if (lane.unknownMs > 0) return t("health.cov.lane.unknown");
  // before the journal nothing was promised: not «без пробелов», only since when there is a journal
  const before = lane.runs.find((run) => run.kind === "before");
  return before ? t("health.cov.lane.before", { time: fmtClock(before.toUtcMs, { seconds: false }) }) : t("health.cov.lane.ok");
}

// ---------------------------------------------------------------- what the service could not do

/**
 * The service's refusal counters (model v5, Status.counters) as rows for view 05: every counter in a
 * fixed order (SERVICE_COUNTERS), with whether it is above zero. `known` is false when the service does
 * not report them (an older service, or no status reply yet); `fresh` false when the numbers are the last
 * known ones, not the present (rule c).
 * @param {{ digestPending: number, counters: object|null, atUtcMs: number }|null} serviceStatus  store.serviceStatus
 * @param {{ fresh: boolean }} status
 * @returns {{ received: boolean, known: boolean, fresh: boolean, atUtcMs: number|null,
 *             rows: { name: string, value: number|null, nonzero: boolean, tone: "problem"|"attention" }[] }}
 *   received: a status reply has arrived; tone: how a counter above zero is marked — records the journal
 *   refused and questions that could not be issued are a problem, the rest needs attention
 */
export function counterRows(serviceStatus, status) {
  const counters = serviceStatus?.counters ?? null;
  const rows = SERVICE_COUNTERS.map((name) => {
    const value = counters && Number.isSafeInteger(counters[name]) ? counters[name] : null;
    return { name, value, nonzero: value !== null && value > 0, tone: PROBLEM_COUNTERS.includes(name) ? "problem" : "attention" };
  });
  return { received: serviceStatus !== null && serviceStatus !== undefined, known: counters !== null, fresh: status.fresh, atUtcMs: serviceStatus?.atUtcMs ?? null, rows };
}

/** Counters whose non-zero value means a record or a question is missing, not only less context. */
const PROBLEM_COUNTERS = Object.freeze(["lost_records", "prompts_refused"]);

// ---------------------------------------------------------------- capabilities

/**
 * Every capability in the fixed order, plus any the heartbeat reports that
 * this build does not know.
 *
 * @returns {{ capability: string, known: boolean, enforcement: string|null, lastKnown: string|null, rank: number,
 *             sources: { source: string, state: string|null, reason: string|null }[], impaired: boolean }[]}
 */
export function capabilityRows(heartbeat, status) {
  const reported = (heartbeat?.capabilities ?? []).map((entry) => entry.capability);
  const order = [...CAPABILITIES, ...reported.filter((id, index) => !CAPABILITIES.includes(id) && reported.indexOf(id) === index)];
  const health = new Map((heartbeat?.sources ?? []).map((entry) => [entry.source, entry]));
  return order.map((capability) => {
    const lastKnown = heartbeat ? enforcementOf(heartbeat, capability) : null;
    const sources = sourcesOf(heartbeat, capability).map((source) => ({
      source, state: health.get(source)?.state ?? null, reason: typeof health.get(source)?.reason === "string" ? health.get(source).reason : null,
    }));
    const known = status.fresh && heartbeat !== null;
    // Marked when what the capability depends on does not all work (a source not reported counts as not working);
    // a source narrowed by a setting is not a problem and does not mark it.
    const impaired = known && lastKnown !== "none" && sources.some((entry) => entry.state !== "working" && !isNarrowed(entry.state, entry.reason, entry.source));
    return {
      capability, known, enforcement: known ? lastKnown : null, lastKnown,
      rank: lastKnown === null ? 0 : enforcementRank(lastKnown), sources, impaired,
    };
  });
}

/** Steps of the enforcement ladder, weakest first, without "none". */
export const LADDER = Object.freeze(ENFORCEMENTS.slice(1));
