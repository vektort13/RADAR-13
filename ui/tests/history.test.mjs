// RADAR-13 · view 03 «История»: filters and the hash, paging with a bound,
// gaps taken from the journal itself and drawn as bands, the service-record
// switch, day separators, and what the view may say about the chain.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  buildTimeline, dayKey, daysBetween, eventFilter, filterKey, gapSummary, HISTORY_CAP, historyHash, isFiltered, isServiceRecord,
  journalGaps, journalIntegrity, matchesFilter, mergeOlder, newerThan, openGaps, parseHistoryHash, relevantGaps,
} from "../js/views/history-model.js";
import { CAPABILITIES } from "../js/model.js";
import { DemoService } from "../js/transport/demo.js";
import { checkPageClientMessage, checkServerMessage } from "../js/transport/envelope.js";

const load = (name) => JSON.parse(readFileSync(new URL(`../demo/${name}.json`, import.meta.url), "utf8"));

const MIN = 60_000;
const T = Date.UTC(2026, 11, 6, 14, 0, 0);
const record = (seq, utcMs, body) => ({ seq, at: { utc_ms: utcMs, mono_ns: "0" }, body });
const observation = (seq, utcMs, kind, extra = {}) => record(seq, utcMs, {
  type: "observation", app: { key: extra.app ?? "c:\\x\\a.exe" }, observation: { kind }, risk: { level: extra.level ?? "info", score: 0 },
});
const net = { type: "network_attempt" };
const clip = { type: "clipboard_read" };

// ---------------------------------------------------------------- filters

test("the filter round-trips through the hash; unknown values are dropped", () => {
  const filter = { capability: "net", app: "c:\\users\\user\\a.exe", minLevel: "attention", service: true };
  assert.deepEqual(parseHistoryHash(historyHash(filter), CAPABILITIES), filter);
  assert.equal(historyHash({ capability: null, app: null, minLevel: null, service: false }), "#/history");
  assert.deepEqual(parseHistoryHash("#/history?cap=teleport&level=loud&svc=yes", CAPABILITIES), { capability: null, app: null, minLevel: null, service: false });
  assert.equal(isFiltered({ service: true }), false, "the service switch is applied on the page, not by the service");
  assert.equal(isFiltered({ app: "a" }), true);
  assert.deepEqual(eventFilter({ capability: "net" }), { capability: "net", app: null, min_level: null });
  assert.equal(filterKey({ capability: "net", service: true }), filterKey({ capability: "net", service: false }));
});

test("a record passes a filter the way the service decides it", () => {
  const a = observation(1, T, net, { app: "a", level: "attention" });
  const b = observation(2, T, clip, { app: "b", level: "info" });
  const start = record(3, T, { type: "service_start", previous_run_closed_cleanly: true });
  assert.equal(matchesFilter(start, {}), true);
  assert.equal(matchesFilter(start, { capability: "net" }), false, "a filter leaves out everything that is not such an observation");
  assert.equal(matchesFilter(a, { capability: "net" }), true);
  assert.equal(matchesFilter(b, { capability: "net" }), false);
  assert.equal(matchesFilter(a, { app: "a" }), true);
  assert.equal(matchesFilter(b, { app: "a" }), false);
  assert.equal(matchesFilter(a, { minLevel: "attention" }), true);
  assert.equal(matchesFilter(b, { minLevel: "attention" }), false);
  assert.deepEqual(newerThan([observation(5, T, net), observation(4, T, clip), a], [a], { capability: "net" }).map((item) => item.seq), [5]);
  assert.deepEqual(newerThan([a], [], {}), [], "an empty list offers nothing");
});

test("service records: checkpoints and passed self-tests; a failed self-test is never routine", () => {
  assert.equal(isServiceRecord(record(1, T, { type: "checkpoint" })), true);
  assert.equal(isServiceRecord(observation(2, T, { type: "self_test", passed: true })), true);
  assert.equal(isServiceRecord(observation(3, T, { type: "self_test", passed: false })), false);
  assert.equal(isServiceRecord(observation(4, T, net)), false);
  // a minute summary of inbound drops is routine bookkeeping: one per minute would flood the list
  assert.equal(isServiceRecord(observation(5, T, { type: "inbound_summary", drops: 3 })), true);
  assert.equal(isServiceRecord(observation(6, T, { type: "port_scan" })), false, "a scan is an event, not bookkeeping");
});

test("partial observation is listed apart from the gaps: from the state changes, closed by the next one, open from the heartbeat", async () => {
  const { partialSpans } = await import("../js/views/history-model.js");
  const change = (seq, utcMs, source, to, reason = null) => observation(seq, utcMs, { type: "source_state_changed", source, from: "working", to, reason });
  const NOW = T + 60 * MIN;
  const records = [
    change(1, T + 5 * MIN, "win32k_keyboard", "partial", "etw.lost_events"),
    change(2, T + 15 * MIN, "win32k_keyboard", "working"),
    change(3, T + 40 * MIN, "wfp_inbound", "partial", "wfp.scan_events_off"),
    change(4, T - 30 * MIN, "win32k_clipboard", "partial"),
    change(5, T - 20 * MIN, "win32k_clipboard", "working"),
  ];
  const heartbeat = { sources: [
    { source: "wfp_inbound", state: "partial", since_utc_ms: T + 40 * MIN, reason: "wfp.scan_events_off" },
    { source: "win32k_keyboard", state: "working", since_utc_ms: T + 15 * MIN, reason: null },
  ] };
  const spans = partialSpans(records, heartbeat, true, T, NOW);
  assert.deepEqual(spans.map((span) => [span.source, span.from - T, span.to - T, span.open]), [
    ["wfp_inbound", 40 * MIN, 60 * MIN, true],
    ["win32k_keyboard", 5 * MIN, 15 * MIN, false],
  ], "newest end first; a span that ended before the window is dropped");
  assert.equal(spans[0].reason, "wfp.scan_events_off");
  // without a fresh heartbeat the end of a span still open in the records is unknown: open up to now
  const stale = partialSpans(records, heartbeat, false, T, NOW);
  assert.deepEqual(stale.map((span) => [span.source, span.open]), [["wfp_inbound", true], ["win32k_keyboard", false]]);
  // a source partial now with no loaded change starts at the heartbeat's `since`
  const fromBeat = partialSpans([], { sources: [{ source: "wfp", state: "partial", since_utc_ms: T + 50 * MIN, reason: null }] }, true, T, NOW);
  assert.deepEqual(fromBeat.map((span) => [span.source, span.from - T, span.open]), [["wfp", 50 * MIN, true]]);
  // the change that ended it is not loaded, the heartbeat says since when the source is in its new state
  const ended = partialSpans([change(6, T + 10 * MIN, "wfp", "partial")], { sources: [{ source: "wfp", state: "working", since_utc_ms: T + 12 * MIN, reason: null }] }, true, T, NOW);
  assert.deepEqual(ended.map((span) => [span.from - T, span.to - T, span.open]), [[10 * MIN, 12 * MIN, false]]);
});

test("the readout names a source once: its partial time summed, «ongoing» when one span is still open", async () => {
  const { partialBySource } = await import("../js/views/history-model.js");
  const spans = [
    { source: "win32k_keyboard", from: 50, to: 60, open: true, reason: null },
    { source: "wfp", from: 30, to: 45, open: false, reason: null },
    { source: "win32k_keyboard", from: 10, to: 14, open: false, reason: null },
  ];
  assert.deepEqual(partialBySource(spans), [
    { source: "win32k_keyboard", ms: 14, spans: 2, open: true, narrowed: false },
    { source: "wfp", ms: 15, spans: 1, open: false, narrowed: false },
  ]);
  assert.deepEqual(partialBySource([]), []);
});

test("partial time is told by its reason: narrowed by a setting apart from incomplete, split where the kind of reason changes", async () => {
  const { partialBySource, partialSpans } = await import("../js/views/history-model.js");
  const change = (seq, utcMs, source, from, to, reason = null) => observation(seq, utcMs, { type: "source_state_changed", source, from, to, reason });
  const NOW = T + 60 * MIN;
  const records = [
    change(1, T + 5 * MIN, "wfp_inbound", "unavailable", "partial", "wfp.scan_events_off"),
    // events lost while the setting was off: the monitor writes the change of reason, the state stays partial
    change(2, T + 20 * MIN, "wfp_inbound", "partial", "partial", "events_lost"),
    change(3, T + 22 * MIN, "wfp_inbound", "partial", "partial", "wfp.scan_events_off"),
  ];
  const heartbeat = { sources: [{ source: "wfp_inbound", state: "partial", since_utc_ms: T + 22 * MIN, reason: "wfp.scan_events_off" }] };
  const spans = partialSpans(records, heartbeat, true, T, NOW);
  assert.deepEqual(spans.map((span) => [span.from - T, span.to - T, span.open, span.narrowed]), [
    [22 * MIN, 60 * MIN, true, true],
    [20 * MIN, 22 * MIN, false, false],
    [5 * MIN, 20 * MIN, false, true],
  ]);
  assert.deepEqual(partialBySource(spans), [
    { source: "wfp_inbound", ms: 53 * MIN, spans: 2, open: true, narrowed: true },
    { source: "wfp_inbound", ms: 2 * MIN, spans: 1, open: false, narrowed: false },
  ]);
  // the change of reason is not loaded: when the reason became quiet is not known (`since` dates the state,
  // not the reason), so the stretch is one span not known to be quiet
  const beat = partialSpans([change(1, T + 5 * MIN, "wfp_inbound", "working", "partial", "etw.events_lost")],
    { sources: [{ source: "wfp_inbound", state: "partial", since_utc_ms: T + 30 * MIN, reason: "wfp.scan_events_off" }] }, true, T, NOW);
  assert.deepEqual(beat.map((span) => [span.from - T, span.to - T, span.narrowed]), [[5 * MIN, 60 * MIN, false]]);
  // no change of the source loaded: quiet only from the knowledge horizon (the oldest loaded record) on
  const other = observation(9, T + 40 * MIN, { type: "self_test", source: "wts", passed: true });
  const horizon = partialSpans([other], { sources: [{ source: "wfp_inbound", state: "partial", since_utc_ms: T + 10 * MIN, reason: "wfp.scan_events_off" }] }, true, T, NOW);
  assert.deepEqual(horizon.map((span) => [span.from - T, span.to - T, span.open, span.narrowed]), [[40 * MIN, 60 * MIN, true, true], [10 * MIN, 40 * MIN, false, false]]);
  const blind = partialSpans([], { sources: [{ source: "wfp_inbound", state: "partial", since_utc_ms: T + 10 * MIN, reason: "wfp.scan_events_off" }] }, true, T, NOW);
  assert.deepEqual(blind.map((span) => [span.from - T, span.to - T, span.narrowed]), [[10 * MIN, 60 * MIN, false]], "nothing loaded: nothing known to be quiet");
});

// ---------------------------------------------------------------- paging

test("older pages are appended without duplicates; past the bound the newest are let go", () => {
  const page = (from, to) => Array.from({ length: from - to + 1 }, (_, index) => observation(from - index, T - index * 1000, net));
  const first = mergeOlder([], page(100, 51), 120);
  assert.equal(first.records.length, 50);
  const second = mergeOlder(first.records, page(60, 11), 120);
  assert.equal(second.records.length, 90, "the overlap is dropped");
  assert.deepEqual([second.records[0].seq, second.records.at(-1).seq], [100, 11]);
  assert.equal(second.trimmedNewer, false);
  const third = mergeOlder(second.records, page(10, -40), 60);
  assert.equal(third.records.length, 60);
  assert.equal(third.trimmedNewer, true);
  assert.equal(third.records.at(-1).seq, -40, "the oldest stay: the reader is going back in time");
  assert.equal(HISTORY_CAP, 600);
});

// ---------------------------------------------------------------- gaps

test("gaps come from the journal: an unclean start, a stop/start pair, a coverage gap", () => {
  const records = [
    record(10, T, { type: "service_start", previous_run_closed_cleanly: false, gap_from_utc_ms: T - 20 * MIN }),
    observation(9, T - 25 * MIN, net),
    record(8, T - 30 * MIN, { type: "service_start", previous_run_closed_cleanly: true }),
    record(7, T - 40 * MIN, { type: "service_stop" }),
    observation(6, T - 50 * MIN, { type: "coverage_gap", source: "win32k_keyboard", from_utc_ms: T - 70 * MIN, to_utc_ms: T - 55 * MIN, reason: "x", lost_events: 12 }),
    record(5, T - 80 * MIN, { type: "service_start", previous_run_closed_cleanly: true }),
  ];
  const gaps = journalGaps(records);
  assert.equal(gaps.length, 3, "a clean start with no stop before it is no gap");
  assert.deepEqual(gaps[0], { kind: "service", from: T - 20 * MIN, to: T, source: null, reason: "service.unclean_stop", lost: null, seq: null, startSeq: 10, clean: false });
  assert.deepEqual([gaps[1].kind, gaps[1].from, gaps[1].to, gaps[1].clean, gaps[1].startSeq], ["service", T - 40 * MIN, T - 30 * MIN, true, 8]);
  assert.deepEqual([gaps[2].kind, gaps[2].source, gaps[2].lost, gaps[2].seq], ["source", "win32k_keyboard", 12, 6]);

  assert.deepEqual(gapSummary(gaps), { count: 3, service: 2, source: 1, longestMs: 20 * MIN });
  assert.deepEqual(gapSummary([]), { count: 0, service: 0, source: 0, longestMs: 0 });
});

test("a stop the journal recorded is a clean gap that keeps its reason; a fatal stop is not clean (model v5)", () => {
  const records = [
    record(6, T, { type: "service_start", previous_run_closed_cleanly: true }),
    record(5, T - 5 * MIN, { type: "service_stop", reason: "service.stop_fatal" }),
    record(4, T - 20 * MIN, { type: "service_start", previous_run_closed_cleanly: true }),
    record(3, T - 30 * MIN, { type: "service_stop", reason: "service.stop_scm" }),
  ];
  const gaps = journalGaps(records);
  assert.equal(gaps.length, 2);
  const byStart = new Map(gaps.map((gap) => [gap.startSeq, gap]));
  assert.deepEqual([byStart.get(4).clean, byStart.get(4).reason, byStart.get(4).seq], [true, "service.stop_scm", null]);
  assert.deepEqual([byStart.get(6).clean, byStart.get(6).reason], [false, "service.stop_fatal"], "a contained fault is not a deliberate stop");
  // a stop without a reason (an older journal) is still clean, with the general reason
  const old = journalGaps([record(2, T, { type: "service_start", previous_run_closed_cleanly: true }), record(1, T - MIN, { type: "service_stop" })]);
  assert.deepEqual([old[0].clean, old[0].reason], [true, "service.not_running"]);
});

test("the checkpoint a stop writes after its stop record does not hide the clean stop", () => {
  // The live journal: service_stop, then the closing checkpoint, then the next run's service_start.
  const records = [
    record(4, T, { type: "service_start", previous_run_closed_cleanly: true }),
    record(3, T - 54 * MIN, { type: "checkpoint", records: 3, head: "ab" }),
    record(2, T - 54 * MIN, { type: "service_stop", reason: "service.stop_requested" }),
    record(1, T - 60 * MIN, { type: "service_start", previous_run_closed_cleanly: true }),
  ];
  const gaps = journalGaps(records);
  assert.equal(gaps.length, 1);
  assert.deepEqual([gaps[0].kind, gaps[0].from, gaps[0].to, gaps[0].clean, gaps[0].reason, gaps[0].startSeq],
    ["service", T - 54 * MIN, T, true, "service.stop_requested", 4]);
  // Any other record in between still means the list does not hold the stop next to the start.
  const other = journalGaps([
    record(5, T, { type: "service_start", previous_run_closed_cleanly: true }),
    observation(4, T - 10 * MIN, net),
    ...records.slice(1),
  ]);
  assert.equal(other.length, 0);
});

test("the seconds a source took to connect after a start are a quiet gap; a longer wait or another reason is not", () => {
  const records = [
    observation(4, T - MIN + 8_000, { type: "coverage_gap", source: "wts", from_utc_ms: T - MIN, to_utc_ms: T - MIN + 8_000, reason: "not_subscribed" }),
    observation(3, T - MIN + 40_000, { type: "coverage_gap", source: "wfp", from_utc_ms: T - MIN, to_utc_ms: T - MIN + 40_000, reason: "not_subscribed" }),
    observation(2, T - MIN + 8_000, { type: "coverage_gap", source: "win32k_keyboard", from_utc_ms: T - MIN, to_utc_ms: T - MIN + 8_000, reason: "events_lost", lost_events: 5 }),
    record(1, T - MIN, { type: "service_start", previous_run_closed_cleanly: true }),
  ];
  const gaps = journalGaps(records);
  assert.deepEqual(gaps.map((gap) => [gap.seq, gap.startup]), [[4, true], [3, false], [2, false]]);
  assert.equal(gapSummary(gaps).count, 3, "a start-up gap is still a gap: it is shown, quietly");
});

test("a list narrowed to one capability keeps service gaps and the gaps of its own sources", () => {
  const gaps = [
    { kind: "service", source: null }, { kind: "source", source: "wfp" }, { kind: "source", source: "win32k_clipboard" },
  ];
  assert.deepEqual(relevantGaps(gaps, ["wfp"]).map((gap) => gap.source), [null, "wfp"]);
  assert.equal(relevantGaps(gaps, null).length, 3, "unknown sources: every gap stays");
  assert.deepEqual(relevantGaps(gaps, []).map((gap) => gap.kind), ["service"]);
});

test("a coverage gap that reports the service's own downtime replaces the derived band", () => {
  const records = [
    observation(4, T, { type: "coverage_gap", source: "journal", from_utc_ms: T - 10 * MIN, to_utc_ms: T - 2 * MIN, reason: "service.not_running" }),
    record(3, T - 2 * MIN, { type: "service_start", previous_run_closed_cleanly: true }),
    record(2, T - 10 * MIN, { type: "service_stop" }),
  ];
  const gaps = journalGaps(records);
  assert.equal(gaps.length, 1);
  assert.equal(gaps[0].kind, "source");
});

test("open gaps come only from a fresh heartbeat, narrowed to the sources of a capability", () => {
  const heartbeat = { sources: [
    { source: "wfp", state: "working", since_utc_ms: T, reason: "ok" },
    { source: "wts", state: "stale", since_utc_ms: T - MIN, reason: "self_test.overdue" },
    { source: "win32k_keyboard", state: "unavailable", since_utc_ms: T - 2 * MIN, reason: "x" },
  ] };
  assert.deepEqual(openGaps(heartbeat, true).map((gap) => gap.source), ["wts", "win32k_keyboard"]);
  assert.deepEqual(openGaps(heartbeat, true, ["wts"]).map((gap) => gap.source), ["wts"]);
  assert.deepEqual(openGaps(heartbeat, false), [], "a stale heartbeat claims nothing about now");
});

// ---------------------------------------------------------------- the timeline

test("the timeline: day separators, the band under the record that ended it, service records behind the switch", () => {
  const day1 = Date.UTC(2026, 11, 5, 23, 50, 0);
  const records = [
    observation(6, T, net),
    record(5, T - 10 * MIN, { type: "checkpoint" }),
    record(4, T - 20 * MIN, { type: "service_start", previous_run_closed_cleanly: true }),
    record(3, T - 30 * MIN, { type: "service_stop" }),
    observation(2, T - 40 * MIN, { type: "coverage_gap", source: "wts", from_utc_ms: T - 50 * MIN, to_utc_ms: T - 40 * MIN }),
    observation(1, day1, clip),
  ];
  const gaps = journalGaps(records);
  const timeline = buildTimeline({ records, showService: false, filtered: false, gaps, timeZone: "UTC" });
  const shape = timeline.items.map((item) => (item.kind === "row" ? `r${item.record.seq}` : item.kind === "gap" ? `g:${item.gap.kind}` : item.kind === "day" ? `d:${item.key}` : item.kind));
  assert.deepEqual(shape, ["d:2026-12-06", "r6", "r4", "g:service", "r3", "g:source", "d:2026-12-05", "r1"]);
  assert.equal(timeline.hidden, 1, "the checkpoint waits behind the switch");
  assert.equal(timeline.shown, 4, "the coverage_gap record is drawn once, as its band");

  const withService = buildTimeline({ records, showService: true, filtered: false, gaps, timeZone: "UTC" });
  assert.equal(withService.hidden, 0);
  assert.ok(withService.items.some((item) => item.kind === "row" && item.record.seq === 5));
});

test("a band sits under the recovery that ended it, even when its record was written after", () => {
  const records = [
    observation(11, T, { type: "coverage_gap", source: "win32k_clipboard", from_utc_ms: T - 2 * MIN, to_utc_ms: T }),
    observation(10, T, { type: "source_state", source: "win32k_clipboard" }),
    observation(9, T - 5 * MIN, net),
  ];
  const timeline = buildTimeline({ records, showService: false, filtered: false, gaps: journalGaps(records), timeZone: "UTC" });
  assert.deepEqual(timeline.items.filter((item) => item.kind !== "day").map((item) => (item.kind === "row" ? item.record.seq : item.kind)), [10, "gap", 9]);
});

test("a filtered list draws the gaps the page knows and marks where that knowledge ends", () => {
  const known = [
    observation(9, T, net),
    observation(8, T - 5 * MIN, { type: "coverage_gap", source: "wfp", from_utc_ms: T - 9 * MIN, to_utc_ms: T - 6 * MIN }),
    observation(7, T - 10 * MIN, net),
  ];
  const filtered = [observation(9, T, net), observation(7, T - 10 * MIN, net), observation(3, T - 60 * MIN, net)];
  const timeline = buildTimeline({ records: filtered, showService: false, filtered: true, gaps: journalGaps(known), gapsKnownFrom: T - 10 * MIN, timeZone: "UTC" });
  const kinds = timeline.items.filter((item) => item.kind !== "day").map((item) => item.kind);
  assert.deepEqual(kinds, ["row", "gap", "row", "unknown_gaps", "row"]);
  const none = buildTimeline({ records: filtered, showService: false, filtered: true, gaps: [], gapsKnownFrom: null, timeZone: "UTC" });
  assert.ok(!none.items.some((item) => item.kind === "unknown_gaps"), "knowledge that reaches the start needs no marker");
});

test("bands outside the loaded range wait: older than the list, or newer than a trimmed list", () => {
  const records = [observation(5, T - 30 * MIN, net), observation(4, T - 40 * MIN, net)];
  const old = { kind: "source", from: T - 90 * MIN, to: T - 80 * MIN, source: "wfp", reason: null, lost: null, seq: 1, startSeq: null, clean: null };
  const newer = { ...old, from: T - 10 * MIN, to: T - 5 * MIN, seq: 9 };
  assert.ok(!buildTimeline({ records, showService: false, filtered: true, gaps: [old], timeZone: "UTC" }).items.some((item) => item.kind === "gap"));
  assert.ok(!buildTimeline({ records, showService: false, filtered: true, gaps: [newer], trimmedNewer: true, timeZone: "UTC" }).items.some((item) => item.kind === "gap"));
  assert.ok(buildTimeline({ records, showService: false, filtered: true, gaps: [newer], timeZone: "UTC" }).items.some((item) => item.kind === "gap"));
});

test("days: keys in a time zone and whole days between them", () => {
  assert.equal(dayKey(Date.UTC(2026, 11, 5, 23, 30), "UTC"), "2026-12-05");
  assert.equal(dayKey(Date.UTC(2026, 11, 5, 23, 30), "Europe/Kyiv"), "2026-12-06");
  assert.equal(daysBetween("2026-12-05", "2026-12-06"), 1);
  assert.equal(daysBetween("2025-12-06", "2026-12-06"), 365);
});

// ---------------------------------------------------------------- the chain

test("the chain: unknown when stale, not reported, or the journal source state", () => {
  const working = { sources: [{ source: "journal", state: "working", since_utc_ms: T, reason: "ok" }] };
  const broken = { sources: [{ source: "journal", state: "integrity_unverified", since_utc_ms: T, reason: "journal.chain_mismatch" }] };
  assert.equal(journalIntegrity(working, true).state, "working");
  assert.equal(journalIntegrity(broken, true).state, "integrity_unverified");
  assert.deepEqual(journalIntegrity(broken, false), { state: "unknown", source: broken.sources[0], lastKnown: "integrity_unverified" });
  assert.equal(journalIntegrity({ sources: [] }, true).state, "not_reported");
  assert.equal(journalIntegrity(null, false).state, "unknown");
});

// ---------------------------------------------------------------- the demo service

test("demo get_events pages back with before_seq to the start, with valid requests and replies", () => {
  const messages = ["busy", "apps-busy", "history-busy", "apps", "history", "remote", "health"].flatMap((name) => load(name));
  const service = new DemoService(messages);
  const seen = new Set();
  let before = null;
  let pages = 0;
  for (;;) {
    const request = { type: "get_events", request: pages + 1, before_seq: before, limit: 100, filter: { capability: null, app: null, min_level: null } };
    assert.equal(checkPageClientMessage(request).ok, true);
    const reply = service.handle(request, 0);
    assert.equal(checkServerMessage(reply).ok, true);
    pages += 1;
    for (const item of reply.records) {
      assert.ok(!seen.has(item.seq), "no record twice");
      if (before !== null) assert.ok(item.seq < before);
      seen.add(item.seq);
    }
    if (!reply.more) break;
    before = reply.records.at(-1).seq;
    assert.ok(pages < 50);
  }
  assert.equal(seen.size, service.records.length);
  assert.ok(pages >= 3, "the busy journal takes several pages");
  assert.ok(journalGaps(service.records).length > 0, "the busy journal has gaps to draw");

  const filtered = service.handle({ type: "get_events", request: 99, before_seq: null, limit: 100, filter: { capability: "net", app: null, min_level: null } }, 0);
  assert.ok(filtered.records.length > 0 && filtered.records.every((item) => matchesFilter(item, { capability: "net" })));
});

test("the tampered scene reports a journal whose chain did not verify", () => {
  const messages = ["journal-tampered", "busy", "apps-busy", "history-busy"].flatMap((name) => load(name));
  const welcome = messages.find((message) => message.type === "welcome");
  assert.equal(checkServerMessage(welcome).ok, true);
  assert.equal(journalIntegrity(welcome.heartbeat, true).state, "integrity_unverified");
});
