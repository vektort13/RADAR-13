// RADAR-13 · activity.js: buckets, gaps and the "quiet zero".
//
// Honesty rule e: an interval in which a source did not observe is a gap and
// is never presented as "nothing happened".
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  activityWindow, buildActivityModel, gapKindOf, isQuietZero, lastCompleteIndex, niceMax, outsideService, serviceSpans, serviceTimeline,
  SOURCE_STARTUP_MS, spreadPins, startupOf, worseGap,
} from "../js/activity.js";
import { MAX_DOWNTIMES } from "../js/model.js";

const MIN = 60_000;
const FROM = Date.UTC(2026, 11, 6, 13, 14, 0);
const NOW = FROM + 59 * MIN + 2_000; // inside the last bucket

const HEARTBEAT = {
  capabilities: [
    { capability: "net", enforcement: "prevent_before", sources: ["wfp"] },
    { capability: "clip.read", enforcement: "warn", sources: ["win32k_clipboard"] },
    { capability: "clip.write", enforcement: "warn", sources: ["win32k_clipboard"] },
    { capability: "kbd.hook", enforcement: "warn", sources: ["win32k_keyboard"] },
    { capability: "remote", enforcement: "observe", sources: ["wts"] },
    { capability: "screen", enforcement: "none", sources: [] },
    { capability: "cam", enforcement: "none", sources: ["camera_probe"] },
  ],
};

function activity(counts = {}, coverage = []) {
  const buckets = Array.from({ length: 60 }, (_, index) => ({
    counts: Object.entries(counts[index] ?? {}).map(([capability, count]) => ({ capability, count })),
    attention: 0, suspicious: 0,
  }));
  return { type: "activity", request: 0, from_utc_ms: FROM, bucket_ms: MIN, buckets, coverage };
}
const span = (source, fromMin, toMin, state) => ({ source, from_utc_ms: FROM + fromMin * MIN, to_utc_ms: FROM + toMin * MIN, state });

test("gap kinds: unavailable is hard, a problem partial partial, stale soft; working and integrity-unverified are not gaps", () => {
  assert.equal(gapKindOf("working"), null);
  // U1: a partial of a problem reason (or one not known) is a problem: the lighter red hatch, never the grey
  assert.equal(gapKindOf("partial"), "partial");
  assert.equal(gapKindOf("stale"), "soft");
  assert.equal(worseGap("partial", "soft"), "partial");
  assert.equal(worseGap("soft", "partial"), "partial");
  assert.equal(worseGap("partial", "hard"), "hard");
  assert.equal(worseGap("narrowed", "partial"), "partial");
  assert.equal(gapKindOf("unavailable"), "hard");
  // the source observed; what it produced is not verified: a problem mark, never the hatch of «not observing»
  assert.equal(gapKindOf("integrity_unverified"), null);
  assert.equal(gapKindOf("from_the_future"), "hard", "an unknown state is treated as the worst");
});

test("a journal whose integrity is not verified does not hatch the chart", () => {
  const model = buildActivityModel({ activity: activity({}, [span("journal", 6, 9, "integrity_unverified")]), heartbeat: HEARTBEAT, nowUtcMs: NOW });
  assert.equal(model.anyGap, false);
  assert.equal(model.buckets[7].gap, null);
});

test("lanes are the observed capabilities in the fixed order; the rest is listed as unobserved", () => {
  const model = buildActivityModel({ activity: activity({ 3: { net: 2, "clip.read": 1 } }), heartbeat: HEARTBEAT, nowUtcMs: NOW });
  assert.deepEqual(model.lanes, ["net", "clip.read", "clip.write", "kbd.hook", "remote"]);
  assert.deepEqual(model.unobserved, ["kbd.raw", "kbd.poll", "screen", "cam", "mic", "autorun"]);
  assert.equal(model.buckets[3].total, 3);
  assert.equal(model.sum, 3);
  assert.equal(model.peakIndex, 3);
  // without a heartbeat the lanes are whatever the reply contains
  const unknown = buildActivityModel({ activity: activity({ 1: { remote: 1, net: 4 } }), heartbeat: null, nowUtcMs: NOW });
  assert.deepEqual(unknown.lanes, ["net", "remote"]);
  assert.deepEqual(unknown.unobserved, []);
});

test("a source that did not work hatches exactly the buckets it overlaps, on the lanes it feeds", () => {
  const model = buildActivityModel({
    activity: activity({}, [span("win32k_clipboard", 10, 12.5, "unavailable"), span("wfp", 20, 22, "partial")]),
    heartbeat: HEARTBEAT, nowUtcMs: NOW,
  });
  const gaps = model.buckets.map((bucket) => bucket.gap);
  assert.equal(gaps[9], null);
  assert.equal(gaps[10], "hard");
  assert.equal(gaps[12], "hard", "a partly covered bucket is a gap");
  assert.equal(gaps[13], null);
  assert.equal(gaps[20], "partial");
  assert.equal(gaps[22], null, "a span ending on the boundary does not touch the next bucket");
  assert.deepEqual(model.buckets[10].laneGaps, { "clip.read": "hard", "clip.write": "hard" });
  assert.deepEqual(model.buckets[20].laneGaps, { net: "partial" });
  assert.deepEqual(model.buckets[10].gapSources, [{ source: "win32k_clipboard", state: "unavailable", kind: "hard", stop: null }]);
  assert.equal(model.anyGap, true);
});

test("the worst gap wins; the journal feeds every lane; working spans are not gaps", () => {
  const model = buildActivityModel({
    activity: activity({}, [span("win32k_keyboard", 5, 8, "partial"), span("journal", 6, 7, "unavailable"), span("wfp", 30, 40, "working")]),
    heartbeat: HEARTBEAT, nowUtcMs: NOW,
  });
  assert.equal(model.buckets[5].gap, "partial");
  assert.equal(model.buckets[6].gap, "hard");
  assert.deepEqual(Object.keys(model.buckets[6].laneGaps).sort(), [...model.lanes].sort());
  assert.equal(model.buckets[6].laneGaps["kbd.hook"], "hard");
  assert.equal(model.buckets[35].gap, null);
  assert.equal(model.spans.length, 2);
});

test("a source that feeds no observed lane does not hatch the chart", () => {
  const model = buildActivityModel({ activity: activity({}, [span("camera_probe", 0, 60, "unavailable")]), heartbeat: HEARTBEAT, nowUtcMs: NOW });
  assert.equal(model.anyGap, false);
  assert.ok(model.unobserved.includes("cam"));
});

test("a quiet zero needs zero, full observation, and a finished bucket", () => {
  const model = buildActivityModel({
    activity: activity({ 2: { net: 1 } }, [span("wfp", 4, 5, "unavailable")]), heartbeat: HEARTBEAT, nowUtcMs: NOW,
  });
  assert.equal(isQuietZero(model.buckets[1]), true);
  assert.equal(isQuietZero(model.buckets[2]), false, "not zero");
  assert.equal(isQuietZero(model.buckets[4]), false, "zero inside a gap is not quiet");
  assert.equal(model.buckets[59].current, true);
  assert.equal(isQuietZero(model.buckets[59]), false, "the current minute is not final");
  assert.equal(lastCompleteIndex(model), 58);
  // never a quiet zero inside any gap
  for (const bucket of model.buckets) if (bucket.gap !== null) assert.equal(isQuietZero(bucket), false);
});

test("after the last confirmed heartbeat everything is unknown: a soft gap on every lane", () => {
  const silentSince = FROM + 50 * MIN + 30_000;
  const model = buildActivityModel({ activity: activity(), heartbeat: HEARTBEAT, nowUtcMs: NOW, silentSinceUtcMs: silentSince });
  assert.equal(model.buckets[49].gap, null);
  for (let index = 50; index < 60; index += 1) {
    assert.equal(model.buckets[index].gap, "soft", `bucket ${index}`);
    assert.equal(isQuietZero(model.buckets[index]), false);
    assert.deepEqual(Object.keys(model.buckets[index].laneGaps), model.lanes);
  }
  assert.ok(model.spans.some((item) => item.source === "service"));
});

const demoScene = (name) => JSON.parse(readFileSync(new URL(`../demo/${name}.json`, import.meta.url), "utf8"));
const demoModel = (name) => {
  const scene = demoScene(name);
  const heartbeat = scene.find((message) => message.type === "welcome").heartbeat;
  return buildActivityModel({ activity: scene.find((message) => message.type === "activity"), heartbeat, nowUtcMs: heartbeat.utc_ms });
};

test("a clean stop of the service is a quiet «stopped» gap, never a quiet zero (the busy restart)", () => {
  const model = demoModel("busy");
  const restart = model.buckets.filter((bucket) => bucket.gap === "stopped");
  assert.ok(restart.length >= 5, `restart gap of ${restart.length} buckets`);
  assert.equal(restart[0].index, 0, "the window opens inside the restart");
  for (const bucket of restart) {
    assert.equal(isQuietZero(bucket), false);
    assert.deepEqual(Object.keys(bucket.laneGaps).sort(), [...model.lanes].sort(), "the restart hatches every lane");
    // the reason is the service, with its stop: not seven sources «unavailable»
    assert.deepEqual(bucket.gapSources.map((item) => item.source), ["service"]);
    assert.equal(bucket.gapSources[0].stop.clean, true);
    assert.equal(bucket.gapSources[0].stop.reason, "service.stop_scm");
  }
  assert.equal(model.service.journalStartUtcMs, null, "the journal begins long before the window: no marker");
  // the observed minutes after the restart are counted, not hatched
  assert.ok(model.buckets.slice(restart.length).some((bucket) => bucket.gap === null && bucket.total > 0));
});

test("before the journal's first record: no hatch, no quiet zero, and the chart knows where the journal begins", () => {
  const model = demoModel("first");
  const start = model.service.journalStartUtcMs;
  assert.ok(start > model.fromUtcMs && start < model.toUtcMs, "the journal begins inside the window");
  const before = model.buckets.filter((bucket) => bucket.toUtcMs <= start);
  assert.ok(before.length >= 20);
  for (const bucket of before) {
    assert.equal(bucket.gap, "before");
    assert.equal(isQuietZero(bucket), false, "nothing was recorded: not a quiet zero either");
    assert.deepEqual(bucket.gapSources.map((item) => item.source), ["service"]);
  }
  // the minute in which the journal begins: still «before», as the worse of its parts is before + nothing else
  assert.equal(model.buckets.find((bucket) => bucket.fromUtcMs < start && start < bucket.toUtcMs).gap, "before");
  assert.ok(model.buckets.some((bucket) => bucket.fromUtcMs >= start && bucket.gap === null), "after it the minutes are observed");
  assert.deepEqual(model.service.spans.map((item) => item.kind), ["before"]);
});

test("an unclean end of the service is a hard gap with its reason, whatever the sources said (the crash scene)", () => {
  const model = demoModel("crash");
  const down = model.buckets.filter((bucket) => bucket.gap === "hard");
  assert.ok(down.length >= 6, `${down.length} buckets`);
  for (const bucket of down) {
    assert.equal(isQuietZero(bucket), false);
    const entry = bucket.gapSources.find((item) => item.source === "service");
    assert.ok(entry, "the service names the gap");
    assert.equal(entry.stop.clean, false);
    assert.equal(entry.stop.reason, "service.unclean_stop");
  }
  assert.equal(model.buckets.filter((bucket) => bucket.gap === "stopped").length, 0);
});

test("serviceTimeline: a fatal stop is never clean; reversed or empty intervals are dropped; at most MAX_DOWNTIMES are read", () => {
  const timeline = serviceTimeline({
    journal_start: { seq: 1, utc_ms: FROM - MIN },
    downtime: [
      { from_utc_ms: FROM + 30 * MIN, to_utc_ms: FROM + 31 * MIN, clean: true, reason: "service.stop_fatal" },
      { from_utc_ms: FROM + 10 * MIN, to_utc_ms: FROM + 12 * MIN, clean: true, reason: "service.stop_console" },
      { from_utc_ms: FROM + 40 * MIN, to_utc_ms: FROM + 40 * MIN, clean: true, reason: null },
      { from_utc_ms: FROM + 50 * MIN, to_utc_ms: FROM + 45 * MIN, clean: false, reason: null },
    ],
  });
  assert.equal(timeline.journalStartUtcMs, FROM - MIN);
  assert.deepEqual(timeline.downtimes.map((down) => [down.fromUtcMs - FROM, down.clean]), [[10 * MIN, true], [30 * MIN, false]], "oldest first");
  // an older service: no fields, no spans
  assert.deepEqual(serviceTimeline({}), { journalStartUtcMs: null, downtimes: [] });
  assert.deepEqual(serviceTimeline(null), { journalStartUtcMs: null, downtimes: [] });
  // the cap: only the newest MAX_DOWNTIMES of a reply that sends more
  const many = Array.from({ length: MAX_DOWNTIMES + 5 }, (_, index) => ({ from_utc_ms: index * 10, to_utc_ms: index * 10 + 5, clean: true, reason: null }));
  const capped = serviceTimeline({ downtime: many });
  assert.equal(capped.downtimes.length, MAX_DOWNTIMES);
  assert.equal(capped.downtimes[0].fromUtcMs, 50, "the oldest five were dropped");
});

test("serviceSpans and outsideService: the service's own stretches, clipped to the window, cut out of the sources' spans", () => {
  const timeline = serviceTimeline({
    journal_start: { seq: 1, utc_ms: FROM + 5 * MIN },
    downtime: [
      { from_utc_ms: FROM - 10 * MIN, to_utc_ms: FROM + 2 * MIN, clean: true, reason: "service.stop_scm" },
      { from_utc_ms: FROM + 20 * MIN, to_utc_ms: FROM + 25 * MIN, clean: false, reason: "service.unclean_stop" },
    ],
  });
  const spans = serviceSpans(timeline, FROM, FROM + 60 * MIN);
  // a downtime before the journal's start is inside «before»: the journal cannot have recorded it
  assert.deepEqual(spans.map((item) => [item.kind, (item.fromUtcMs - FROM) / MIN, (item.toUtcMs - FROM) / MIN]),
    [["before", 0, 5], ["hard", 20, 25]]);
  assert.deepEqual(outsideService(spans, FROM, FROM + 30 * MIN).map(([a, b]) => [(a - FROM) / MIN, (b - FROM) / MIN]), [[5, 20], [25, 30]]);
  assert.deepEqual(outsideService(spans, FROM + 21 * MIN, FROM + 22 * MIN), [], "wholly inside: nothing is left");
  assert.deepEqual(outsideService([], FROM, FROM), [], "an empty interval has no parts");
  // a sources' unavailable span inside the downtime is replaced by the service's own entry
  const model = buildActivityModel({
    activity: { ...activity({}, [span("win32k_clipboard", 18, 27, "unavailable")]), journal_start: { seq: 1, utc_ms: FROM - MIN },
      downtime: [{ from_utc_ms: FROM + 20 * MIN, to_utc_ms: FROM + 25 * MIN, clean: true, reason: "service.stop_requested" }] },
    heartbeat: HEARTBEAT, nowUtcMs: NOW,
  });
  assert.equal(model.buckets[19].gap, "hard", "the clipboard before the stop");
  assert.equal(model.buckets[22].gap, "stopped");
  assert.deepEqual(model.buckets[22].gapSources.map((item) => item.source), ["service"]);
  assert.equal(model.buckets[26].gap, "hard", "the clipboard after the start");
});

test("the seconds the sources take to come up after a clean restart are the tail of the stop, not a red minute", () => {
  const stop = { from_utc_ms: FROM + 20 * MIN, to_utc_ms: FROM + 25 * MIN + 30_000, clean: true, reason: "service.stop_requested" };
  const up = stop.to_utc_ms + 4_000; // measured live: about 4 s
  const coverage = [
    { source: "win32k_clipboard", from_utc_ms: stop.from_utc_ms, to_utc_ms: up, state: "unavailable" },
    { source: "wfp", from_utc_ms: stop.to_utc_ms - 20, to_utc_ms: up + 1_000, state: "unavailable" },
  ];
  const base = { ...activity({}, coverage), journal_start: { seq: 1, utc_ms: FROM - MIN }, downtime: [stop] };
  const model = buildActivityModel({ activity: base, heartbeat: HEARTBEAT, nowUtcMs: NOW });
  assert.equal(model.buckets[25].gap, "stopped", "the minute of the start is quiet");
  assert.ok(model.buckets[25].gapSources.every((item) => item.source === "service" && item.stop?.reason === "service.stop_requested"),
    "the readout names the stop, not the sources");
  assert.equal(model.buckets[26].gap, null);
  assert.equal(startupOf(serviceTimeline(base), coverage[0])?.reason, "service.stop_requested");
  // a source still down after SOURCE_STARTUP_MS is a problem for its whole span after the start
  const late = { source: "win32k_clipboard", from_utc_ms: stop.from_utc_ms, to_utc_ms: stop.to_utc_ms + SOURCE_STARTUP_MS + 1, state: "unavailable" };
  const slow = buildActivityModel({ activity: { ...base, coverage: [late] }, heartbeat: HEARTBEAT, nowUtcMs: NOW });
  assert.equal(slow.buckets[25].gap, "hard");
  // after an unclean end, and for a span that began well after the start, nothing changes
  const unclean = { ...base, downtime: [{ ...stop, clean: false, reason: "service.unclean_stop" }] };
  assert.equal(buildActivityModel({ activity: unclean, heartbeat: HEARTBEAT, nowUtcMs: NOW }).buckets[25].gap, "hard");
  const later = { source: "wfp", from_utc_ms: stop.to_utc_ms + 2_000, to_utc_ms: stop.to_utc_ms + 5_000, state: "unavailable" };
  assert.equal(startupOf(serviceTimeline(base), later), null);
  assert.equal(startupOf(serviceTimeline(base), { ...coverage[0], state: "partial" }), null, "only a source that did not observe");
});

test("the chart window is aligned to whole buckets and ends with the current one", () => {
  const window = activityWindow(NOW);
  assert.equal(window.bucket_ms, MIN);
  assert.equal(window.to_utc_ms, FROM + 60 * MIN);
  assert.equal(window.from_utc_ms, FROM);
  assert.equal(window.from_utc_ms % MIN, 0);
  // the same request for every second of one minute
  assert.deepEqual(activityWindow(NOW + 50_000), window);
  assert.deepEqual(activityWindow(FROM + 59 * MIN), window);
  assert.notDeepEqual(activityWindow(FROM + 60 * MIN), window);
});

test("value axis bounds and pin spreading", () => {
  assert.equal(niceMax(0), 4);
  assert.equal(niceMax(3), 4);
  assert.equal(niceMax(7), 10);
  assert.equal(niceMax(18), 20);
  assert.equal(niceMax(36), 40);
  assert.equal(niceMax(41), 50);
  assert.equal(niceMax(101), 200);
  // a crowd is centred on its minutes, then kept inside the bounds
  assert.deepEqual(spreadPins([{ x: 100 }, { x: 100 }, { x: 100 }], 20, 0, 400), [80, 100, 120]);
  assert.deepEqual(spreadPins([{ x: 10 }, { x: 12 }, { x: 14 }], 20, 0, 400), [0, 20, 40]);
  // pins far apart stay where they are; only the crowd moves
  assert.deepEqual(spreadPins([{ x: 50 }, { x: 200 }, { x: 205 }, { x: 350 }], 20, 0, 400), [50, 192.5, 212.5, 350]);
  assert.deepEqual(spreadPins([{ x: 390 }, { x: 395 }], 20, 0, 400), [380, 400]);
  assert.deepEqual(spreadPins([{ x: -5 }], 20, 0, 400), [0]);
  const crowded = spreadPins(Array.from({ length: 5 }, () => ({ x: 100 })), 24, 0, 1000);
  for (let index = 1; index < crowded.length; index += 1) assert.ok(crowded[index] - crowded[index - 1] >= 24);
});

test("the inbound lane: a gap of wfp_inbound or the journal is a gap of the lane, named by its source; a capability lane's gap is not", () => {
  const beat = { ...HEARTBEAT, sources: [{ source: "wfp_inbound", state: "working", since_utc_ms: FROM, reason: null }] };
  const summary = (fromMin, drops) => ({
    seq: 100 + fromMin, at: { utc_ms: FROM + (fromMin + 1) * MIN },
    body: { type: "observation", observation: { kind: {
      type: "inbound_summary", from_utc_ms: FROM + fromMin * MIN, to_utc_ms: FROM + (fromMin + 1) * MIN, drops, remotes: 1,
      lan_drops: 0, internet_drops: drops, scan_prevention_drops: 0, firewall_drops: drops, suppressed_alerts: 0,
    } } },
  });
  const model = buildActivityModel({
    activity: activity({}, [
      span("wfp_inbound", 10, 12, "partial"),
      span("journal", 20, 21, "unavailable"),
      span("win32k_clipboard", 30, 31, "unavailable"),
    ]),
    heartbeat: beat, nowUtcMs: NOW, records: [summary(5, 7), summary(11, 2)], recordsFromUtcMs: FROM,
  });
  const lane = model.inbound;
  assert.equal(lane.counts[5], 7);
  assert.equal(lane.counts[11], 2, "a count inside a partial span is still what was seen");
  assert.equal(lane.gaps[11], "partial");
  assert.deepEqual(lane.gapSources[11], [{ source: "wfp_inbound", state: "partial", kind: "partial", stop: null }], "a partial span of unknown reason is a problem partial");
  assert.equal(lane.gaps[20], "hard");
  assert.deepEqual(lane.gapSources[20], [{ source: "journal", state: "unavailable", kind: "hard", stop: null }]);
  assert.equal(lane.gaps[30], null, "the clipboard's gap is not this lane's");
  assert.deepEqual(lane.gapSources[30], []);
  assert.equal(lane.counts[0], 0, "a minute without a summary while the source observed is a zero");
  assert.equal(lane.partial, true);
  // without a summary and without the source in the heartbeat (a service older than v4) there is no lane
  assert.equal(buildActivityModel({ activity: activity(), heartbeat: HEARTBEAT, nowUtcMs: NOW, records: [] }).inbound, null);
});

test("a partial span inside a time of a quiet reason is narrowed: hatched in cobalt, still a gap, never a quiet zero", () => {
  assert.equal(gapKindOf("partial", true), "narrowed");
  assert.equal(gapKindOf("stale", true), "soft", "only a partial span can be narrowed");
  assert.equal(gapKindOf("unavailable", true), "narrowed", "verified optional-source absence stays a gap, shown calmly");
  const change = (seq, atMin, to, reason) => ({
    seq, at: { utc_ms: FROM + atMin * MIN, mono_ns: "1" },
    body: { type: "observation", observation: { source: "wfp_inbound", evidence: "observed",
      kind: { type: "source_state_changed", source: "wfp_inbound", from: "unavailable", to, reason } } },
  });
  // scan events off from minute -30 (before the window) to minute 40, then working
  const beat = { ...HEARTBEAT, sources: [{ source: "wfp_inbound", state: "working", since_utc_ms: FROM + 40 * MIN, reason: "ok" }] };
  const model = buildActivityModel({
    activity: activity({}, [span("wfp_inbound", -30, 40, "partial"), span("win32k_keyboard", 45, 46, "partial")]),
    heartbeat: beat, nowUtcMs: NOW, records: [change(1, -30, "partial", "wfp.scan_events_off"), change(2, 40, "working", "ok")],
    recordsFromUtcMs: null,
  });
  assert.equal(model.inbound.gaps[10], "narrowed");
  assert.deepEqual(model.inbound.gapSources[10], [{ source: "wfp_inbound", state: "partial", kind: "narrowed", stop: null }]);
  assert.equal(model.inbound.gaps[41], null);
  assert.equal(model.inbound.partial, true, "narrowed minutes are not fully observed");
  assert.equal(model.buckets[45].gap, "partial", "the keyboard's partial span has no quiet reason: a problem partial");
  // the journal unavailable inside the narrowed time: the worse kind wins
  const worse = buildActivityModel({
    activity: activity({}, [span("wfp_inbound", -30, 40, "partial"), span("journal", 20, 21, "unavailable")]),
    heartbeat: beat, nowUtcMs: NOW, records: [change(1, -30, "partial", "wfp.scan_events_off"), change(2, 40, "working", "ok")],
  });
  assert.equal(worse.inbound.gaps[20], "hard");
  assert.equal(worse.inbound.gaps[19], "narrowed");
  // without the records that tell the reason, the same span is a problem partial
  const unknown = buildActivityModel({ activity: activity({}, [span("wfp_inbound", -30, 40, "partial")]), heartbeat: beat, nowUtcMs: NOW, records: [] });
  assert.equal(unknown.inbound.gaps[10], "partial");
});
