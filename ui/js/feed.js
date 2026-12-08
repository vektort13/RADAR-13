// RADAR-13 · the feed of significant events and the "what happened" numbers.
// Pure: built from journal records and a translator, no DOM and no clock.

import { describeRecord } from "./sentences.js";

/** The window of the Overview answers and chart: 60 minutes. */
export const WINDOW_MS = 60 * 60 * 1000;

/**
 * @typedef {object} FeedRow
 * @property {number} seq                 sequence number of the newest record of the row (opens the detail view)
 * @property {number[]} seqs              every record folded into the row, newest first
 * @property {import("./model.js").JournalRecord} record      the newest record
 * @property {import("./sentences.js").Described} described   wording of the newest record
 * @property {{ from: number, to: number }} span              time covered by the whole row
 * @property {number} count               number of folded records
 * @property {number|null} pin            number that ties the row to the chart, 1 = newest; null outside the chart window
 */

function groupKey(record, described) {
  const body = record.body;
  if (body?.type !== "observation") return null;
  const kind = body.observation?.kind ?? {};
  // Protection records are never folded: every gap is its own row.
  if (kind.type === "coverage_gap" || kind.type === "source_state_changed" || kind.type === "self_test") return null;
  if (kind.type === "session_changed") return `session:${kind.session}:${kind.remote}:${kind.state}`;
  // inbound findings are about an address, not a program: repeats from one address fold
  if (kind.type === "port_scan") return `scan:${kind.remote_address}:${described.state}`;
  if (kind.type === "inbound_summary") return "inbound_summary";
  if (kind.type === "security") return kind.event?.incident_id ? `security:${record.boot}:${record.generation}:${kind.event.incident_id}` : null;
  const app = body.app?.key ?? `pid:${kind.process?.pid ?? kind.caller?.pid ?? kind.writer?.pid ?? "?"}`;
  return `${described.variant}|${described.state}|${app}`;
}

/**
 * Builds the feed: the significant records, newest first, with repeats of
 * the same action by the same program folded into one row.
 *
 * A source that went down and has since been covered by a coverage-gap
 * record is shown once, as the gap. A source that is down right now is shown
 * by its newest "stopped observing" record.
 *
 * @param {import("./model.js").JournalRecord[]} records newest first
 * @param {ReturnType<typeof import("./i18n/index.js").createTranslator>} t
 * @param {import("./sentences.js").WordingContext} ctx
 * @param {{ limit?: number, windowFromUtcMs?: number }} [options]
 * @returns {FeedRow[]}
 */
export function buildFeed(records, t, ctx, options = {}) {
  const limit = options.limit ?? 8;
  const windowFrom = options.windowFromUtcMs ?? ctx.nowUtcMs - WINDOW_MS;
  const rows = [];
  const sourceSeen = new Set();
  const incidents = new Map();

  for (const record of records) {
    const described = describeRecord(record, t, ctx);
    const kind = record.body?.type === "observation" ? record.body.observation?.kind ?? {} : {};
    if (kind.type === "source_state_changed" || kind.type === "coverage_gap") {
      // Newest first: the first record seen for a source tells its latest state.
      const first = !sourceSeen.has(kind.source);
      sourceSeen.add(kind.source);
      if (kind.type === "source_state_changed" && !(first && described.significant)) continue;
    }
    if (!described.significant) continue;

    const key = groupKey(record, described);
    if (kind.type === "security" && key !== null && incidents.has(key)) {
      const incident = incidents.get(key);
      incident.seqs.push(record.seq);
      incident.count += 1;
      incident.span.from = Math.min(incident.span.from, described.span.from);
      continue;
    }
    const last = rows[rows.length - 1];
    if (key !== null && last && last.key === key) {
      last.seqs.push(record.seq);
      last.count += 1;
      last.span = { from: Math.min(last.span.from, described.span.from), to: Math.max(last.span.to, described.span.to) };
      continue;
    }
    if (rows.length >= limit) break;
    rows.push({
      key, seq: record.seq, seqs: [record.seq], record, described,
      span: { ...described.span }, count: 1, pin: null,
    });
    if (kind.type === "security" && key !== null) incidents.set(key, rows[rows.length - 1]);
  }

  let pin = 0;
  for (const row of rows) {
    if (row.span.to >= windowFrom) {
      pin += 1;
      row.pin = pin;
    }
  }
  return rows.map(({ key, ...row }) => row);
}

/**
 * Counts the records of the window that need attention, by kind.
 * A record needs attention when the service gave it the level "attention"
 * or "suspicious". The four kinds (facts, suspicions, prevented, protection
 * problems) add up to the total; a protection problem is never counted as a
 * fact.
 *
 * The window ends at the page's "now". A record the service stamped LATER
 * than the page's clock (the two clocks disagree) is not dropped: it is
 * counted and reported in `ahead`, so the reader can be told that the clocks
 * differ instead of silently losing the newest records.
 *
 * `complete` (passed in by the caller, who knows what was requested) is
 * false when the loaded records may not cover the whole window: the total is
 * then a lower bound and must be worded as "at least".
 *
 * The total counts what the chart beside it can show: a record about an action
 * with a lane on the chart (model.js familyOf), or a protection problem (drawn
 * as the hatch). A record that needs attention but has no lane (a window hook
 * that cannot see keystrokes, a process start) is counted apart in `other`:
 * the field names those in a line of their own, and the feed lists them.
 *
 * @returns {{ total: number, facts: number, suspicions: number, prevented: number, problems: number,
 *             other: number, ahead: number, complete: boolean, newestUtcMs: number|null }}
 */
export function attentionSummary(records, t, ctx, options = {}) {
  const windowFrom = options.windowFromUtcMs ?? ctx.nowUtcMs - WINDOW_MS;
  const out = { total: 0, facts: 0, suspicions: 0, prevented: 0, problems: 0, other: 0, ahead: 0, complete: options.complete ?? true, newestUtcMs: null };
  const incidents = new Set();
  for (const record of records) {
    const at = record.at?.utc_ms;
    if (typeof at !== "number" || !Number.isFinite(at) || at < windowFrom) continue;
    const described = describeRecord(record, t, ctx);
    if (!described.needsAttention) continue;
    const incident = record.body?.observation?.kind?.type === "security" ? record.body.observation.kind.event?.incident_id : null;
    if (incident) {
      const key = `${record.boot}:${record.generation}:${incident}`;
      if (incidents.has(key)) continue;
      incidents.add(key);
    }
    if (described.state !== "problem" && (described.family ?? null) === null && !described.securityFamily) {
      out.other += 1;
      continue;
    }
    out.total += 1;
    if (at > ctx.nowUtcMs) out.ahead += 1;
    out.newestUtcMs = Math.max(out.newestUtcMs ?? 0, at);
    if (described.state === "prevented") out.prevented += 1;
    else if (described.state === "attention") out.suspicions += 1;
    else if (described.state === "problem") out.problems += 1;
    else out.facts += 1;
  }
  return out;
}
