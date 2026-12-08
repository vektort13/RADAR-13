// RADAR-13 · the model behind the activity chart. Pure: no DOM, no clock.
//
// Input is the `activity` reply of the service (counts per capability in
// equal buckets, plus the intervals in which a source was NOT working) and
// the capability table of the heartbeat. Output is what the chart draws.
//
// THE RULE THIS FILE GUARDS (honesty rule e): an interval without
// observation is a gap, not silence. A bucket that overlaps a coverage span
// of a source that feeds the chart is marked `gap` and is drawn hatched; a
// bucket is a "quiet zero" only when its count is zero AND nothing says the
// observation was impaired (`isQuietZero`).
//
// TIME THE SERVICE DID NOT RUN (model v5: the reply's `journal_start` and
// `downtime`; `serviceTimeline`, `serviceSpans`). Three cases, one rule each:
//   * before the journal's first record nothing was recorded and nothing was
//     promised: RADAR-13 was not there. Kind "before": no hatch, and the chart
//     marks where the journal begins. Still not a quiet zero.
//   * between a clean stop (a ServiceStop record that is not
//     `service.stop_fatal`) and the next start: not observed, but known and
//     deliberate. Kind "stopped": the quiet cobalt hatch, with the stop time
//     and reason in the readout. The sources come up a few seconds after the
//     start: a source that was `unavailable` from the start until at most
//     SOURCE_STARTUP_MS after it is the tail of that stop (`startupOf`), said
//     as the stop; one down longer stays a problem for its whole span.
//   * after an unclean or fatal end: kind "hard", the red problem hatch, with
//     the reason. Any other gap keeps the kind of its coverage span.
// Inside the service's own spans the coverage spans of the sources (which the
// service reports as `unavailable` for that time) are replaced by one entry
// of the source "service": the reason is the service, not each source.

import { CAPABILITIES, enforcementOf, MAX_DOWNTIMES, SERVICE_STOP_FATAL, SOURCE_STARTUP_MS, sourcesOf } from "./model.js";
import { narrowedSpanResolver } from "./partial.js";

/**
 * @typedef {"hard"|"partial"|"soft"|"narrowed"|"stopped"|"before"} GapKind
 *   hard: the source did not observe (unavailable, or a state this build does not know); also the time
 *         after an unclean or fatal end of the service
 *   (integrity unverified is not a gap: the source observed; it is shown by its problem mark)
 *   partial: the source observed, but not everything, and not for a quiet reason: events lost, a
 *         failure, or a reason that is not known (partial.js: a problem partial). A problem: the
 *         problem hatch, lighter than «not observed»
 *   soft: the source did not confirm that it works (stale), or the service itself was silent:
 *         unknown, the grey hatch
 *   narrowed: the source was partial for a quiet reason the whole span (a setting narrows what it
 *         sees, partial.js): still not everything observed — hatched, in cobalt — but not a problem.
 *         The coverage span carries no reason: the loaded records and the heartbeat tell
 *         (`narrowedSpanResolver`); when they cannot, the span is a problem partial.
 *   stopped: the service was stopped on purpose (a clean ServiceStop): not observed, known and deliberate —
 *         the quiet cobalt hatch, as narrowed
 *   before: before the journal's first record: nothing was recorded at all — no hatch, a neutral marker
 *   Worst first: hard, partial, soft, stopped, narrowed, before.
 *
 * @typedef {object} ServiceStop   one interval in which the service did not run (ServiceDowntime)
 * @property {number} fromUtcMs
 * @property {number} toUtcMs
 * @property {boolean} clean       stopped on purpose: the reply says clean and the reason is not a fatal stop
 * @property {string|null} reason  the stop reason, `service.unclean_stop`, or null
 *
 * @typedef {object} ServiceTimeline
 * @property {number|null} journalStartUtcMs   the time of the journal's first record; null when not reported
 * @property {ServiceStop[]} downtimes          oldest first, at most MAX_DOWNTIMES
 *
 * @typedef {object} ServiceSpan   a stretch of a window the service itself explains
 * @property {number} fromUtcMs
 * @property {number} toUtcMs
 * @property {"before"|"stopped"|"hard"} kind
 * @property {ServiceStop|null} stop          the downtime; null before the journal
 *
 * @typedef {object} BucketModel
 * @property {number} index
 * @property {number} fromUtcMs
 * @property {number} toUtcMs
 * @property {number} total                          sum of the lane counts
 * @property {Record<string, number>} counts         count per lane capability
 * @property {number} attention
 * @property {number} suspicious
 * @property {GapKind|null} gap                      worst gap over every source that feeds the chart
 * @property {Record<string, GapKind>} laneGaps      gap per lane capability
 * @property {{ source: string, state: string, kind: GapKind, stop?: ServiceStop|null }[]} gapSources
 *           the source "service" stands for the time the service did not run or before the journal
 * @property {boolean} future                        the bucket starts after "now"
 * @property {boolean} current                       "now" is inside the bucket: the count is not final
 *
 * @typedef {object} ActivityModel
 * @property {number} fromUtcMs
 * @property {number} toUtcMs
 * @property {number} bucketMs
 * @property {number} nowUtcMs
 * @property {string[]} lanes            observed capabilities, in the fixed order
 * @property {string[]} unobserved       capabilities this build does not observe at all
 * @property {BucketModel[]} buckets
 * @property {number} max                largest bucket total
 * @property {number} peakIndex          index of that bucket, -1 when everything is zero
 * @property {number} sum                total over the window
 * @property {boolean} anyGap
 * @property {{ source: string, state: string, kind: GapKind, fromUtcMs: number, toUtcMs: number, lanes: string[] }[]} spans
 * @property {null|{ counts: (number|null)[], gaps: (GapKind|null)[], gapSources: { source: string, state: string, kind: GapKind }[][], max: number, sum: number, partial: boolean }} inbound
 *           the lane of inbound drops (model v4), outside the totals; null when the service does not report it
 * @property {{ journalStartUtcMs: number|null, spans: ServiceSpan[] }} service
 *           where the journal begins (for the marker; null when the reply does not say or it lies outside the
 *           window) and the window's stretches the service explains
 */

/**
 * Gap kind of a source state, or null when the source observed: "working",
 * and "integrity_unverified" — the source works but what it produced cannot
 * be verified. That is a problem with its own mark (the problem square on a
 * solid problem line), never the hatch, which means only «not observing».
 * A partial span known to lie wholly in a time of a quiet reason (`narrowed`)
 * is "narrowed"; any other partial span is a problem partial ("partial").
 * @param {string} state
 * @param {boolean} [narrowed]
 */
export function gapKindOf(state, narrowed = false) {
  if (state === "working" || state === "integrity_unverified") return null;
  if (narrowed && state === "unavailable") return "narrowed";
  if (state === "partial") return narrowed ? "narrowed" : "partial";
  if (state === "stale") return "soft";
  return "hard";
}

const GAP_RANK = { before: 1, narrowed: 2, stopped: 3, soft: 4, partial: 5, hard: 6 };

/** The worse of two gap kinds (hard, partial, soft, stopped, narrowed, before); null when neither is a gap. */
export function worseGap(a, b) {
  const rank = (kind) => (kind === null || kind === undefined ? 0 : GAP_RANK[kind] ?? GAP_RANK.hard);
  return rank(b) > rank(a) ? b : a ?? null;
}
const worse = worseGap;

/**
 * What the reply says about the time the service did not run (model v5).
 * An older service sends neither field: no journal start, no downtime, and
 * every gap keeps the kind of its coverage span. A downtime counts as clean
 * only when the reply says so AND its reason is not a fatal stop; an empty or
 * reversed interval is ignored; at most MAX_DOWNTIMES are read (the newest).
 * @param {import("./model.js").ActivityMessage|null} activity
 * @returns {ServiceTimeline}
 */
export function serviceTimeline(activity) {
  const start = activity?.journal_start;
  const journalStartUtcMs = start && Number.isFinite(start.utc_ms) ? start.utc_ms : null;
  const list = Array.isArray(activity?.downtime) ? activity.downtime.slice(-MAX_DOWNTIMES) : [];
  const downtimes = list
    .filter((down) => down && Number.isFinite(down.from_utc_ms) && Number.isFinite(down.to_utc_ms) && down.to_utc_ms > down.from_utc_ms)
    .map((down) => ({
      fromUtcMs: down.from_utc_ms, toUtcMs: down.to_utc_ms,
      clean: down.clean === true && down.reason !== SERVICE_STOP_FATAL,
      reason: typeof down.reason === "string" ? down.reason : null,
    }))
    .sort((a, b) => a.fromUtcMs - b.fromUtcMs);
  return { journalStartUtcMs, downtimes };
}

/**
 * How long the sources may take to come up after the service started again from a clean stop and still
 * count as part of that stop (model.js, shared with the wording of start-up gaps). A deliberate start
 * brings every source up a few seconds after the service start record (measured live: 4 to 8 s): that
 * time is the tail of the stop, not a protection problem. A source still down after this long is a
 * problem for the whole of its span after the start.
 */
export { SOURCE_STARTUP_MS };

/**
 * The clean stop whose start-up a coverage span is, or null: the span says the source did not observe
 * (`unavailable`), it reaches past the stop's end (the next service start) and began no later than one
 * second after it, and it ends at most SOURCE_STARTUP_MS after that end. Only the part of the span after
 * the stop's end is the start-up; whatever came before it keeps its own kind.
 * @param {ServiceTimeline} timeline
 * @param {{ state: string, from_utc_ms: number, to_utc_ms: number }} span
 * @returns {ServiceStop|null}
 */
export function startupOf(timeline, span) {
  if (span?.state !== "unavailable") return null;
  return timeline.downtimes.find((stop) => stop.clean && span.from_utc_ms <= stop.toUtcMs + 1000
    && span.to_utc_ms > stop.toUtcMs && span.to_utc_ms - stop.toUtcMs <= SOURCE_STARTUP_MS) ?? null;
}

/**
 * The stretches of [fromUtcMs, toUtcMs) the service itself explains: the time
 * before the journal's first record ("before") and every downtime ("stopped"
 * after a clean stop, "hard" otherwise). Oldest first.
 * @param {ServiceTimeline} timeline
 * @returns {ServiceSpan[]}
 */
export function serviceSpans(timeline, fromUtcMs, toUtcMs) {
  const out = [];
  const start = timeline.journalStartUtcMs;
  if (start !== null && start > fromUtcMs) {
    const end = Math.min(start, toUtcMs);
    if (end > fromUtcMs) out.push({ fromUtcMs, toUtcMs: end, kind: "before", stop: null });
  }
  for (const stop of timeline.downtimes) {
    const a = Math.max(stop.fromUtcMs, fromUtcMs, start ?? -Infinity);
    const b = Math.min(stop.toUtcMs, toUtcMs);
    if (b > a) out.push({ fromUtcMs: a, toUtcMs: b, kind: stop.clean ? "stopped" : "hard", stop });
  }
  return out;
}

/**
 * The parts of [a, b) that none of the service's own spans covers. A coverage
 * span keeps its own kind only there: inside a service span the reason for
 * the gap is the service (the sources report `unavailable` for that time).
 * @param {ServiceSpan[]} own
 * @returns {[number, number][]}
 */
export function outsideService(own, a, b) {
  let parts = b > a ? [[a, b]] : [];
  for (const span of own) {
    parts = parts.flatMap(([x, y]) => {
      if (span.toUtcMs <= x || span.fromUtcMs >= y) return [[x, y]];
      const out = [];
      if (span.fromUtcMs > x) out.push([x, span.fromUtcMs]);
      if (span.toUtcMs < y) out.push([span.toUtcMs, y]);
      return out;
    });
  }
  return parts;
}

/** Whether two gap-source entries say the same: same source, state, kind and downtime. */
const sameGapSource = (a, b) => a.source === b.source && a.state === b.state && a.kind === b.kind && (a.stop ?? null) === (b.stop ?? null);

/**
 * The request for the chart window: `count` whole buckets ending with the
 * bucket that contains `nowUtcMs`. Aligned to the bucket size, so that the
 * buckets do not slide between two refreshes.
 */
export function activityWindow(nowUtcMs, count = 60, bucketMs = 60_000) {
  const to = Math.floor(nowUtcMs / bucketMs) * bucketMs + bucketMs;
  return { from_utc_ms: to - count * bucketMs, to_utc_ms: to, bucket_ms: bucketMs };
}

/**
 * Builds the chart model.
 *
 * @param {object} input
 * @param {import("./model.js").ActivityMessage} input.activity
 * @param {import("./model.js").Heartbeat|null} input.heartbeat   capability table; null = unknown
 * @param {number} input.nowUtcMs
 * @param {number|null} [input.silentSinceUtcMs]  when the status is not fresh: the wall-clock time of the last
 *        confirmed heartbeat. Everything after it is unknown and is marked as a soft gap on every lane.
 * @param {object[]|null} [input.records]  loaded journal records: the inbound summaries, and the state changes
 *        that tell a narrowed partial span from a problem one
 * @returns {ActivityModel}
 */
export function buildActivityModel({ activity, heartbeat, nowUtcMs, silentSinceUtcMs = null, records = null, recordsFromUtcMs = null }) {
  const narrowedSpan = narrowedSpanResolver(Array.isArray(records) ? records : [], heartbeat);
  const model = buildCapabilityModel({ activity, heartbeat, nowUtcMs, silentSinceUtcMs, narrowedSpan });
  model.inbound = activity.category ? null : inboundLane(model, { activity, heartbeat, records, recordsFromUtcMs, nowUtcMs, silentSinceUtcMs, narrowedSpan });
  return model;
}

/** Gap kind of a coverage span: its state, and for `partial` whether its reason is known to be quiet. */
function spanKind(span, narrowedSpan) {
  return gapKindOf(span.state, ["partial", "unavailable"].includes(span.state) && narrowedSpan(span.source, span.from_utc_ms, span.to_utc_ms, span.state));
}

/**
 * The lane «Входящие отказы» (model v4): packets that Windows' own filters
 * dropped, per minute, from the InboundSummary records (source wfp_inbound).
 * It is not a capability lane and is not added to the column totals (the
 * activity reply counts a summary as one `net` record, not its packets).
 *
 * A minute without a summary record is a zero only while the source was
 * observing; a minute covered by a wfp_inbound or journal gap is a gap, and a
 * minute older than the oldest loaded record is not known (`null`).
 * Returns null when the service does not report the source at all (a service
 * older than model v4) and no summary arrived.
 *
 * @returns {null | { counts: (number|null)[], gaps: (GapKind|null)[], gapSources: { source: string, state: string, kind: GapKind }[][],
 *                    max: number, sum: number, partial: boolean }}
 */
function inboundLane(model, { activity, heartbeat, records, recordsFromUtcMs, nowUtcMs, silentSinceUtcMs, narrowedSpan }) {
  const reported = !!heartbeat?.sources?.some((source) => source?.source === "wfp_inbound");
  const summaries = (Array.isArray(records) ? records : [])
    .map((record) => record?.body?.type === "observation" ? record.body.observation?.kind : null)
    .filter((kind) => kind?.type === "inbound_summary" && Number.isFinite(kind.from_utc_ms));
  if (!reported && summaries.length === 0) return null;
  const { fromUtcMs: from, bucketMs, buckets } = model;
  const counts = buckets.map((bucket) => (typeof recordsFromUtcMs === "number" && bucket.fromUtcMs < recordsFromUtcMs ? null : 0));
  for (const kind of summaries) {
    const index = Math.floor((kind.from_utc_ms - from) / bucketMs);
    if (index < 0 || index >= counts.length || counts[index] === null) continue;
    counts[index] += Math.max(0, Number(kind.drops) || 0);
  }
  const spans = [];
  const timeline = serviceTimeline(activity);
  for (const span of activity.coverage ?? []) {
    if (span.source !== "wfp_inbound" && span.source !== "journal") continue;
    const kind = spanKind(span, narrowedSpan);
    if (kind === null) continue;
    const startup = startupOf(timeline, span);
    for (const [a, b] of outsideService(model.service.spans, span.from_utc_ms, span.to_utc_ms)) {
      if (startup && a >= startup.toUtcMs) {
        spans.push({ kind: "stopped", source: "service", state: "unavailable", fromUtcMs: a, toUtcMs: b, stop: startup });
      } else {
        spans.push({ kind, source: span.source, state: span.state, fromUtcMs: a, toUtcMs: b });
      }
    }
  }
  // the time the service did not run, or before the journal: the same on this lane as on every other
  for (const span of model.service.spans) {
    spans.push({ kind: span.kind, source: "service", state: "unavailable", fromUtcMs: span.fromUtcMs, toUtcMs: span.toUtcMs, stop: span.stop });
  }
  if (typeof silentSinceUtcMs === "number") {
    spans.push({ kind: "soft", source: "service", state: "stale", fromUtcMs: silentSinceUtcMs, toUtcMs: Math.max(nowUtcMs, silentSinceUtcMs) });
  }
  const touching = (bucket) => spans.filter((span) => span.toUtcMs > bucket.fromUtcMs && span.fromUtcMs < bucket.toUtcMs);
  const gaps = buckets.map((bucket) => touching(bucket).reduce((gap, span) => worse(gap, span.kind), null));
  // which sources the gap of a minute comes from: the table and the tooltip name them with the other lanes'
  const gapSources = buckets.map((bucket) => touching(bucket).reduce((list, span) =>
    (list.some((item) => sameGapSource(item, span))
      ? list : [...list, { source: span.source, state: span.state, kind: span.kind, stop: span.stop ?? null }]), []));
  const known = counts.filter((value) => value !== null);
  return {
    counts, gaps, gapSources,
    max: Math.max(0, ...known),
    sum: known.reduce((total, value) => total + value, 0),
    partial: gaps.some((gap) => gap !== null) || known.length < counts.length,
  };
}

function buildCapabilityModel({ activity, heartbeat, nowUtcMs, silentSinceUtcMs = null, narrowedSpan = () => false }) {
  const bucketMs = activity.bucket_ms;
  const from = activity.from_utc_ms;
  const count = activity.buckets.length;
  const to = from + count * bucketMs;

  // Lanes: capabilities the service observes. Without a heartbeat the table is unknown and the
  // lanes are whatever the reply contains.
  const seen = new Set();
  for (const bucket of activity.buckets) for (const entry of bucket.counts) seen.add(entry.capability);
  let lanes;
  let unobserved;
  if (heartbeat) {
    lanes = CAPABILITIES.filter((capability) => enforcementOf(heartbeat, capability) !== "none");
    unobserved = CAPABILITIES.filter((capability) => enforcementOf(heartbeat, capability) === "none");
  } else {
    lanes = CAPABILITIES.filter((capability) => seen.has(capability));
    unobserved = [];
  }
  for (const capability of seen) if (!lanes.includes(capability)) lanes.push(capability);

  // Which lanes a source feeds. The journal feeds every lane: without it nothing is recorded.
  // A source that feeds no lane (for example the sensor of an unobserved capability) does not
  // hatch the chart; that capability is listed as unobserved instead.
  const lanesOfSource = (source) => {
    if (source === "journal" || !heartbeat) return lanes;
    return lanes.filter((capability) => sourcesOf(heartbeat, capability).includes(source));
  };

  // The time the service did not run, and the time before the journal, are explained by the service on
  // every lane (whatever the coverage spans of the sources say about it).
  const timeline = serviceTimeline(activity);
  const own = serviceSpans(timeline, from, to);
  const spans = [];
  for (const span of activity.coverage) {
    const kind = spanKind(span, narrowedSpan);
    if (kind === null) continue;
    const fed = lanesOfSource(span.source);
    if (fed.length === 0) continue;
    const startup = startupOf(timeline, span);
    for (const [spanFrom, spanTo] of outsideService(own, Math.max(span.from_utc_ms, from), Math.min(span.to_utc_ms, to))) {
      if (startup && spanFrom >= startup.toUtcMs) {
        // the source coming up after a deliberate start: the tail of the stop, said as the stop
        spans.push({ source: "service", state: "unavailable", kind: "stopped", fromUtcMs: spanFrom, toUtcMs: spanTo, lanes: fed, stop: startup });
      } else {
        spans.push({ source: span.source, state: span.state, kind, fromUtcMs: spanFrom, toUtcMs: spanTo, lanes: fed });
      }
    }
  }
  for (const span of own) {
    spans.push({ source: "service", state: "unavailable", kind: span.kind, fromUtcMs: span.fromUtcMs, toUtcMs: span.toUtcMs, lanes, stop: span.stop });
  }
  if (typeof silentSinceUtcMs === "number" && silentSinceUtcMs < Math.min(nowUtcMs, to)) {
    spans.push({
      source: "service", state: "stale", kind: "soft",
      fromUtcMs: Math.max(silentSinceUtcMs, from), toUtcMs: Math.min(Math.max(nowUtcMs, silentSinceUtcMs), to), lanes,
    });
  }

  const buckets = [];
  let max = 0;
  let peakIndex = -1;
  let sum = 0;
  let anyGap = false;
  for (let index = 0; index < count; index += 1) {
    const raw = activity.buckets[index];
    const bucketFrom = from + index * bucketMs;
    const bucketTo = bucketFrom + bucketMs;
    const counts = {};
    let total = 0;
    for (const lane of lanes) counts[lane] = 0;
    for (const entry of raw.counts) {
      if (!(entry.capability in counts)) continue;
      counts[entry.capability] += entry.count;
      total += entry.count;
    }
    let gap = null;
    const laneGaps = {};
    const gapSources = [];
    for (const span of spans) {
      if (span.toUtcMs <= bucketFrom || span.fromUtcMs >= bucketTo) continue;
      gap = worse(gap, span.kind);
      if (!gapSources.some((item) => sameGapSource(item, span))) {
        gapSources.push({ source: span.source, state: span.state, kind: span.kind, stop: span.stop ?? null });
      }
      for (const lane of span.lanes) laneGaps[lane] = worse(laneGaps[lane] ?? null, span.kind);
    }
    if (gap !== null) anyGap = true;
    const future = bucketFrom > nowUtcMs;
    const current = nowUtcMs >= bucketFrom && nowUtcMs < bucketTo;
    if (total > max) {
      max = total;
      peakIndex = index;
    }
    sum += total;
    buckets.push({
      index, fromUtcMs: bucketFrom, toUtcMs: bucketTo, total, counts,
      attention: raw.attention, suspicious: raw.suspicious, gap, laneGaps, gapSources, future, current,
    });
  }

  const start = timeline.journalStartUtcMs;
  return {
    fromUtcMs: from, toUtcMs: to, bucketMs, nowUtcMs, lanes, unobserved, buckets, max, peakIndex, sum, anyGap, spans,
    service: { journalStartUtcMs: start !== null && start > from && start < to ? start : null, spans: own },
  };
}

/** Whether a bucket may be read as "nothing happened": zero AND fully observed AND already over. */
export function isQuietZero(bucket) {
  return bucket.total === 0 && bucket.gap === null && !bucket.future && !bucket.current;
}

/**
 * A "nice" upper bound for the value axis: 1, 2, 5 times a power of ten, at
 * least 4 so that a quiet hour does not look dramatic.
 */
export function niceMax(value) {
  if (!(value > 4)) return 4;
  const power = 10 ** Math.floor(Math.log10(value));
  for (const step of [1, 2, 4, 5, 10]) if (value <= step * power) return step * power;
  return 10 * power;
}

/**
 * Index of the last bucket that is over (the newest complete minute), or -1.
 * The bucket that contains "now" is still being counted and is not final.
 */
export function lastCompleteIndex(model) {
  for (let index = model.buckets.length - 1; index >= 0; index -= 1) {
    const bucket = model.buckets[index];
    if (!bucket.future && !bucket.current) return index;
  }
  return -1;
}

/**
 * Lays out numbered pins on one line so that they do not overlap, keeping
 * each as close to its own position as possible (least squares). Order is
 * preserved. A crowd of pins is centred on its minutes rather than pushed to
 * one side, so no pin drifts further than half its crowd.
 *
 * With y_i = x_i - i * size the spacing rule becomes "y does not decrease":
 * an isotonic fit (pool adjacent violators), then clamped to the bounds,
 * which is the exact optimum for bounds that hold for the whole row.
 * @param {{ x: number }[]} pins sorted by x
 * @param {number} size width of a pin plus the gap
 * @param {number} min left bound
 * @param {number} max right bound
 * @returns {number[]} x positions
 */
export function spreadPins(pins, size, min, max) {
  /** @type {{ sum: number, count: number }[]} */
  const blocks = [];
  pins.forEach((pin, index) => {
    blocks.push({ sum: pin.x - index * size, count: 1 });
    while (blocks.length > 1) {
      const last = blocks[blocks.length - 1];
      const before = blocks[blocks.length - 2];
      if (before.sum / before.count <= last.sum / last.count) break;
      before.sum += last.sum;
      before.count += last.count;
      blocks.pop();
    }
  });
  const lo = min;
  const hi = max - (pins.length - 1) * size;
  const out = [];
  for (const block of blocks) {
    // a row longer than the room is centred in it (both ends overflow alike)
    const y = hi < lo ? (lo + hi) / 2 : Math.min(Math.max(block.sum / block.count, lo), hi);
    for (let k = 0; k < block.count; k += 1) out.push(y + out.length * size);
  }
  return out;
}
