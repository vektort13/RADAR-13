// RADAR-13 · view 03 «История»: the pure part.
//
// No DOM and no clock: the timeline of the journal browser — filters, paging,
// day separators, gap bands and the service-record switch — is computed here
// and tested under Node (ui/tests/history.test.mjs).
//
// THE RULES THIS FILE GUARDS
//   * A gap is shown as a gap, not as silence (honesty rule e). Gaps come from
//     the journal itself: `coverage_gap` records (one source did not observe),
//     a `service_start` that names the end of an unclean run, and the time
//     between a `service_stop` and the next `service_start` (nothing was
//     observed at all). A source that is not observing NOW is an open gap at
//     the top of the list, from the heartbeat.
//   * A filter makes the service leave out every record that is not an
//     observation of that kind — gap records included. The bands of a
//     filtered list are therefore taken from the unfiltered records the page
//     already has, and the list says how far back that knowledge reaches.
//   * The page holds a bounded number of records: older pages are appended,
//     and the newest ones are let go when the bound is reached (the view says so).
//   * Partial observation is listed apart from the gaps and by its reason
//     (partial.js): narrowed by a setting, or incomplete (a problem).

import { capabilityOf, isStartupGap, riskRank, SERVICE_STOP_FATAL } from "../model.js";
import { isNarrowed, isNarrowedGap, knowledgeHorizon } from "../partial.js";
import { SECURITY_FAMILIES, securityFamilyOf } from "../security.js";

/** Records asked for per page. */
export const HISTORY_PAGE = 100;
/** Records the list keeps at most (DOM bound). */
export const HISTORY_CAP = 600;
export const LEVELS = Object.freeze(["info", "attention", "suspicious"]);

/** The filter of the list from the location hash: `#/history?cap=net&app=<key>&level=attention&svc=1`. */
export function parseHistoryHash(hash, capabilities) {
  const query = String(hash ?? "").split("?")[1] ?? "";
  const params = new URLSearchParams(query);
  const cap = params.get("cap");
  const app = params.get("app");
  const level = params.get("level");
  const security = params.get("security");
  return {
    capability: security === "all" || SECURITY_FAMILIES.includes(security) ? null : cap && capabilities.includes(cap) ? cap : null,
    app: app && app.length <= 4096 ? app : null,
    minLevel: level === "attention" || level === "suspicious" ? level : null,
    service: params.get("svc") === "1",
    ...(security === "all" ? { securityOnly: true } : SECURITY_FAMILIES.includes(security) ? { securityFamily: security } : {}),
  };
}

/** The location hash of a filter. */
export function historyHash(filter) {
  const params = new URLSearchParams();
  if (filter.capability) params.set("cap", filter.capability);
  if (filter.app) params.set("app", filter.app);
  if (filter.minLevel) params.set("level", filter.minLevel);
  if (filter.service) params.set("svc", "1");
  if (filter.securityFamily) params.set("security", filter.securityFamily);
  else if (filter.securityOnly) params.set("security", "all");
  const text = params.toString();
  return text ? `#/history?${text}` : "#/history";
}

/** Whether the service filter is narrowed at all (the service-record switch is not a service filter). */
export function isFiltered(filter) {
  return !!(filter.capability || filter.app || filter.minLevel || filter.securityFamily || filter.securityOnly);
}

/** The EventFilter of a request, exactly the model's fields. */
export function eventFilter(filter) {
  return { capability: filter.capability ?? null, app: filter.app ?? null, min_level: filter.minLevel ?? null,
    ...(filter.securityFamily ? { security_family: filter.securityFamily } : filter.securityOnly ? { security_only: true } : {}) };
}

/** A stable key of the service-side filter (the switch for service records is applied on the page). */
export function filterKey(filter) {
  return `${filter.capability ?? ""}|${filter.app ?? ""}|${filter.minLevel ?? ""}${filter.securityFamily || filter.securityOnly ? `|security:${filter.securityFamily ?? "all"}` : ""}`;
}

/**
 * Whether a record passes an EventFilter: the same rule the service applies
 * (crates/r13-ipc; ui/js/transport/demo.js `getEvents`). Used for records the
 * page receives by push while the list is open.
 */
export function matchesFilter(record, filter) {
  const body = record?.body;
  if (!body) return false;
  const securityFamily = body.type === "observation" ? securityFamilyOf(body.observation?.kind) : null;
  if ((filter.securityOnly || filter.securityFamily) && securityFamily === null) return false;
  if (filter.securityFamily && filter.securityFamily !== securityFamily) return false;
  if (filter.capability && (body.type !== "observation" || capabilityOf(body.observation?.kind) !== filter.capability)) return false;
  if (filter.app && (body.type !== "observation" || body.app?.key !== filter.app)) return false;
  if (filter.minLevel && (body.type !== "observation" || riskRank(body.risk?.level) < riskRank(filter.minLevel))) return false;
  return true;
}

/**
 * Service records: routine records that would bury the rest of the list. The
 * proof that the protection works (checkpoints, self-tests that passed) and the
 * per-minute counts of inbound drops (InboundSummary, written every minute that
 * had drops; view 04 charts them, and port-scan findings stay in the list).
 * Hidden unless the switch is on. A FAILED self-test is never routine and is
 * always shown.
 */
export function isServiceRecord(record) {
  const body = record?.body;
  if (body?.type === "checkpoint") return true;
  if (body?.type !== "observation") return false;
  const kind = body.observation?.kind;
  if (kind?.type === "inbound_summary") return true;
  return kind?.type === "self_test" && kind.passed === true;
}

/**
 * Appends an older page to the list (both newest first). Duplicates are
 * dropped. When the list grows past `cap`, the NEWEST records are let go:
 * the person is reading towards the past, the top is what they left behind.
 * @returns {{ records: object[], trimmedNewer: boolean }}
 */
export function mergeOlder(list, older, cap = HISTORY_CAP) {
  const seen = new Set(list.map((record) => record.seq));
  const merged = [...list];
  for (const record of older ?? []) {
    if (!seen.has(record.seq)) {
      seen.add(record.seq);
      merged.push(record);
    }
  }
  merged.sort((a, b) => b.seq - a.seq);
  if (merged.length <= cap) return { records: merged, trimmedNewer: false };
  return { records: merged.slice(merged.length - cap), trimmedNewer: true };
}

/**
 * Records that arrived after the newest one in the list and pass its filter,
 * newest first. They are offered, not inserted, so that the list never jumps.
 */
export function newerThan(storeRecords, list, filter) {
  const newest = list.length > 0 ? list[0].seq : null;
  if (newest === null) return [];
  return (storeRecords ?? []).filter((record) => record.seq > newest && matchesFilter(record, filter));
}

/**
 * Gaps the journal itself reports, newest first.
 *   kind "service"  the service did not run: from a service_stop to the next
 *                   service_start, or from the last record of an unclean run
 *                   (service_start.gap_from_utc_ms) to the start. `clean`: the
 *                   run ended with a stop record that is not a fatal stop — the
 *                   service was stopped on purpose (the quiet presentation);
 *                   `reason` is then the stop reason (`service.stop_*`)
 *   kind "source"   one source did not observe (a coverage_gap record).
 *                   `startup` (source gaps only): the seconds the source took
 *                   to connect after the service started (model.js
 *                   isStartupGap) — the quiet presentation, like a clean stop
 * @param {object[]} records   newest first, unfiltered
 * @returns {{ kind: "service"|"source", from: number, to: number, source: string|null, reason: string|null,
 *             lost: number|null, seq: number|null, startSeq: number|null, clean: boolean|null, startup?: boolean }[]}
 */
export function journalGaps(records) {
  const out = [];
  const list = records ?? [];
  for (let index = 0; index < list.length; index += 1) {
    const record = list[index];
    const body = record.body;
    if (body?.type === "service_start") {
      if (body.previous_run_closed_cleanly === false && typeof body.gap_from_utc_ms === "number") {
        out.push({ kind: "service", from: body.gap_from_utc_ms, to: record.at.utc_ms, source: null, reason: "service.unclean_stop",
          lost: null, seq: null, startSeq: record.seq, clean: false });
      } else if (body.previous_run_closed_cleanly === true) {
        // The next older record of the list must be the stop of the previous run; only the checkpoint a
        // stop writes after its stop record may stand between them. A fatal stop wrote its record too,
        // but the run did not end on purpose: that is no clean stop (model v5, ServiceDowntime).
        let older = index + 1;
        while (list[older]?.body?.type === "checkpoint") older += 1;
        const previous = list[older];
        if (previous?.body?.type === "service_stop") {
          const reason = typeof previous.body.reason === "string" && previous.body.reason !== "" ? previous.body.reason : "service.not_running";
          out.push({ kind: "service", from: previous.at.utc_ms, to: record.at.utc_ms, source: null, reason,
            lost: null, seq: null, startSeq: record.seq, clean: reason.split(" ")[0] !== SERVICE_STOP_FATAL });
        }
      }
    } else if (body?.type === "observation" && body.observation?.kind?.type === "coverage_gap") {
      const kind = body.observation.kind;
      if (typeof kind.from_utc_ms === "number" && typeof kind.to_utc_ms === "number") {
        out.push({ kind: "source", from: kind.from_utc_ms, to: kind.to_utc_ms, source: kind.source ?? null, reason: kind.reason ?? null,
          lost: kind.lost_events ?? null, seq: record.seq, startSeq: null, clean: null, startup: isStartupGap(kind),
          ...(isNarrowedGap(kind) ? { narrowed: true } : {}) });
      }
    }
  }
  // A coverage_gap of the service's own downtime says the same as the derived band: keep the record.
  return out.filter((gap) => gap.kind !== "service" || !out.some((other) => other.kind === "source" && other.reason === "service.not_running"
    && other.from <= gap.from + 1000 && other.to >= gap.to - 1000));
}

/**
 * The gaps that matter to a list narrowed to one capability: every service gap
 * (nothing was observed at all) and the gaps of the sources that observe that
 * capability. `sources` null: not known which sources matter, so all are kept.
 * @param {ReturnType<typeof journalGaps>} gaps
 * @param {string[]|null} sources
 */
export function relevantGaps(gaps, sources) {
  if (!Array.isArray(sources)) return gaps ?? [];
  return (gaps ?? []).filter((gap) => gap.kind === "service" || sources.includes(gap.source));
}

/**
 * The gaps of a stretch of the journal in numbers: how many, of which kind,
 * and the longest one. Lengths are never added up: gaps of different sources
 * overlap, and a sum would claim a time nobody measured.
 * @param {ReturnType<typeof journalGaps>} gaps
 * @returns {{ count: number, service: number, source: number, longestMs: number }}
 */
export function gapSummary(gaps) {
  const list = gaps ?? [];
  let longestMs = 0;
  for (const gap of list) longestMs = Math.max(longestMs, gap.to - gap.from);
  return {
    count: list.length,
    service: list.filter((gap) => gap.kind === "service").length,
    source: list.filter((gap) => gap.kind === "source").length,
    longestMs,
  };
}

/**
 * The fixed period of the History top band: the last 24 hours. Its numbers do
 * not depend on how far the list has been scrolled: the page loads the records
 * of the whole period, and until it has them the numbers are lower bounds.
 */
export const DAY_MS = 86_400_000;

/**
 * Whether records (newest first) reach back to `fromUtcMs`: the oldest one is
 * older, or the service said there is nothing older (`more === false`).
 */
export function reachesBack(records, more, fromUtcMs) {
  if (more === false) return true;
  const oldest = records.length > 0 ? records[records.length - 1].at?.utc_ms : null;
  return typeof oldest === "number" && oldest < fromUtcMs;
}

/** The gaps that touch the period from `fromUtcMs` on (a gap that began before it counts whole). */
export function gapsSince(gaps, fromUtcMs) {
  return (gaps ?? []).filter((gap) => gap.to > fromUtcMs);
}

/**
 * The times a source observed only partly (state `partial`: it sees, but not
 * everything — events were lost, or Windows does not report some of them), from
 * the source_state_changed records and, for the time since the last loaded
 * change, the heartbeat. Partial observation is not a gap (the source was not
 * blind), so it is listed apart from the gaps and never counted with them; but
 * it is never left out either: "no gaps" must not read as "observed fully".
 * Spans that end before `fromUtcMs` are dropped; one that began before counts
 * whole, like a gap. Without a fresh heartbeat the end of a span still open in
 * the loaded records is not known: it is reported open, up to now.
 *
 * A span is shown by the REASON of its partial state (partial.js): `narrowed`
 * when a setting narrowed the source (a quiet reason, nothing lost), otherwise
 * a problem. A change of reason that changes this kind ends one span and
 * begins the next (the monitor writes a change at every change of reason).
 * The heartbeat's `since_utc_ms` dates the state, not its reason: without a
 * loaded change, a quiet reason is believed only from the oldest loaded record
 * on (the knowledge horizon); the part before it is a span of unknown reason.
 * @param {object[]} records   any order, unfiltered
 * @returns {{ source: string, from: number, to: number, open: boolean, reason: string|null, narrowed: boolean }[]} newest end first
 */
export function partialSpans(records, heartbeat, fresh, fromUtcMs, nowUtcMs) {
  const changes = (records ?? [])
    .filter((record) => record?.body?.type === "observation" && record.body.observation?.kind?.type === "source_state_changed")
    .sort((a, b) => a.seq - b.seq);
  const open = new Map();
  const out = [];
  const close = (source, current, to, isOpen) =>
    out.push({ source, from: current.from, to, open: isOpen, reason: current.reason, narrowed: isNarrowed("partial", current.reason, source) });
  for (const record of changes) {
    const kind = record.body.observation.kind;
    const at = record.at?.utc_ms ?? 0;
    const current = open.get(kind.source);
    if (kind.to === "partial") {
      const reason = kind.reason ?? null;
      if (current && isNarrowed("partial", current.reason, kind.source) !== isNarrowed("partial", reason, kind.source)) {
        close(kind.source, current, at, false);
        open.set(kind.source, { from: at, reason });
      } else if (!current) open.set(kind.source, { from: at, reason });
    } else if (current) {
      close(kind.source, current, at, false);
      open.delete(kind.source);
    }
  }
  const sources = fresh ? heartbeat?.sources ?? [] : [];
  // since_utc_ms is when the source entered the STATE, not the reason (a change of reason alone does not restart
  // it): without a loaded change the reason is known only back to the oldest loaded record (partial.js)
  const horizon = knowledgeHorizon(records);
  for (const health of sources) {
    const current = open.get(health.source);
    const since = Number.isFinite(health.since_utc_ms) ? health.since_utc_ms : null;
    if (health.state === "partial") {
      const reason = health.reason ?? current?.reason ?? null;
      const narrowedNow = isNarrowed("partial", reason, health.source);
      if (current && isNarrowed("partial", current.reason, health.source) !== narrowedNow) {
        // the change of reason that made it this kind is not loaded: when it happened is not known, so the
        // whole stretch is one span whose reason is not known to be quiet (a problem)
        out.push({ source: health.source, from: current.from, to: nowUtcMs, open: true, reason: narrowedNow ? current.reason : reason, narrowed: false });
      } else if (current) {
        out.push({ source: health.source, from: current.from, to: nowUtcMs, open: true, reason, narrowed: narrowedNow });
      } else {
        const from = since ?? Math.min(horizon, nowUtcMs);
        const edge = Math.min(Math.max(from, horizon), nowUtcMs);
        if (narrowedNow && edge > from) {
          // partial since `from`, but quiet only since the horizon: before it the reason is not known
          out.push({ source: health.source, from, to: edge, open: false, reason: null, narrowed: false });
          if (nowUtcMs > edge) out.push({ source: health.source, from: edge, to: nowUtcMs, open: true, reason, narrowed: true });
        } else out.push({ source: health.source, from, to: nowUtcMs, open: true, reason, narrowed: narrowedNow });
      }
      open.delete(health.source);
    } else if (current && since !== null && since >= current.from) {
      // the change that ended it is not loaded; the heartbeat says since when the source is in its new state
      close(health.source, current, since, false);
      open.delete(health.source);
    }
  }
  for (const [source, current] of open) close(source, current, nowUtcMs, true);
  return out.filter((span) => span.to > fromUtcMs).sort((a, b) => b.to - a.to || a.source.localeCompare(b.source));
}

/**
 * Partial spans summed per source and kind, in the order of each one's newest
 * span (the readout names a source once per kind): total time, number of spans,
 * whether one of them is still going on, and whether a setting narrowed it.
 * @param {ReturnType<typeof partialSpans>} spans
 * @returns {{ source: string, ms: number, spans: number, open: boolean, narrowed: boolean }[]}
 */
export function partialBySource(spans) {
  const out = new Map();
  for (const span of spans ?? []) {
    const narrowed = span.narrowed === true;
    const key = `${span.source}|${narrowed}`;
    const entry = out.get(key) ?? { source: span.source, ms: 0, spans: 0, open: false, narrowed };
    entry.ms += Math.max(0, span.to - span.from);
    entry.spans += 1;
    entry.open = entry.open || span.open === true;
    out.set(key, entry);
  }
  return [...out.values()];
}

/**
 * Sources that are not observing right now (an open gap: its end is not known
 * yet, so the journal has no record of it). Only from a fresh heartbeat.
 */
export function openGaps(heartbeat, fresh, relevant = null) {
  if (!fresh || !heartbeat) return [];
  return (heartbeat.sources ?? [])
    .filter((source) => (source.state === "unavailable" || source.state === "stale") && (relevant === null || relevant.includes(source.source)))
    .map((source) => ({ source: source.source, state: source.state, since: source.since_utc_ms, reason: source.reason,
      ...(!(source.lost_events > 0) && isNarrowed(source.state, source.reason, source.source) ? { narrowed: true } : {}) }));
}

/** The calendar day of a moment in the display time zone, as "YYYY-MM-DD". */
export function dayKey(utcMs, timeZone) {
  const parts = {};
  for (const part of new Intl.DateTimeFormat("en-GB", { year: "numeric", month: "2-digit", day: "2-digit", timeZone }).formatToParts(new Date(utcMs))) {
    parts[part.type] = part.value;
  }
  return `${parts.year}-${parts.month}-${parts.day}`;
}

/** Whole days from day key `a` to day key `b` ("YYYY-MM-DD"). */
export function daysBetween(a, b) {
  const utc = (key) => {
    const [year, month, day] = key.split("-").map(Number);
    return Date.UTC(year, month - 1, day);
  };
  return Math.round((utc(b) - utc(a)) / 86_400_000);
}

/**
 * The timeline: day separators, record rows and gap bands, newest first.
 * @param {object} input
 * @param {object[]} input.records      the loaded list (newest first)
 * @param {boolean} input.showService    show self-tests that passed and checkpoints
 * @param {boolean} input.filtered       the list is narrowed by a service-side filter
 * @param {ReturnType<typeof journalGaps>} input.gaps   gaps to draw (from the list itself when not filtered)
 * @param {number|null} [input.gapsKnownFrom]  for a filtered list: the time from which the gaps are known
 * @param {boolean} [input.trimmedNewer] the newest records were let go: bands newer than the list are not shown
 * @param {string} [input.timeZone]
 * @returns {{ items: object[], hidden: number, shown: number }}
 */
export function buildTimeline(input) {
  const records = input.records ?? [];
  const entries = [];
  let hidden = 0;
  let shown = 0;
  const gapSeqs = new Set();
  for (const gap of input.gaps ?? []) if (gap.seq !== null) gapSeqs.add(gap.seq);
  for (const record of records) {
    if (!input.showService && isServiceRecord(record)) {
      hidden += 1;
      continue;
    }
    // A coverage_gap record IS a band: it is drawn once, as the band.
    if (!input.filtered && gapSeqs.has(record.seq)) continue;
    shown += 1;
    entries.push({ kind: "row", at: record.at?.utc_ms ?? 0, order: record.seq, record });
  }
  const oldest = records.length > 0 ? records[records.length - 1].at?.utc_ms ?? 0 : null;
  const newest = records.length > 0 ? records[0].at?.utc_ms ?? 0 : null;
  for (const gap of input.gaps ?? []) {
    // only bands that touch the loaded range; a band older than the list waits for the next page
    if (oldest === null || gap.to < oldest) continue;
    if (input.trimmedNewer && newest !== null && gap.from > newest) continue;
    // The band hangs at its end: under the record that ended it (and every record of that
    // moment, even the coverage_gap record written just after the recovery), above everything older.
    entries.push({ kind: "gap", at: gap.to, order: -Number.MAX_SAFE_INTEGER, gap });
  }
  if (input.filtered && typeof input.gapsKnownFrom === "number" && oldest !== null && oldest < input.gapsKnownFrom) {
    // Below this point the page has no unfiltered records: gaps there are not known to it.
    entries.push({ kind: "unknown_gaps", at: input.gapsKnownFrom, order: -Infinity });
  }
  entries.sort((a, b) => (b.at - a.at) || (b.order - a.order));

  const items = [];
  let day = null;
  for (const entry of entries) {
    const key = dayKey(entry.at, input.timeZone);
    if (key !== day) {
      day = key;
      items.push({ kind: "day", key, at: entry.at });
    }
    items.push(entry);
  }
  return { items, hidden, shown };
}

/** The journal source of a heartbeat and what the view may say about the chain. */
export function journalIntegrity(heartbeat, fresh) {
  const source = (heartbeat?.sources ?? []).find((item) => item.source === "journal") ?? null;
  if (!fresh) return { state: "unknown", source, lastKnown: source?.state ?? null };
  if (!source) return { state: "not_reported", source: null, lastKnown: null };
  return { state: source.state, source, lastKnown: source.state };
}
