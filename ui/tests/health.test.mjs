// RADAR-13 · view 05 «Состояние защиты»: the pure decisions of health-model.js.
//
// The view says how RADAR-13 observes, never that the computer is safe.
// Rule c: a status that is not fresh has no number and no present-tense state.
// Rule e: time without observation is a gap. Rule f: what RADAR-13 can do comes
// from the heartbeat, and a capability whose sources do not all work is marked.
import { test } from "node:test";
import assert from "node:assert/strict";

import { CAPABILITIES, SERVICE_COUNTERS, SOURCES } from "../js/model.js";
import {
  capabilityRows, counterRows, coverageLanes, groupSources, LADDER, laneGap, observationSummary, sourceLedger,
} from "../js/views/health-model.js";
import { createTranslator } from "../js/i18n/index.js";

const MIN = 60_000;
const NOW = Date.UTC(2026, 11, 6, 14, 13, 2);
const FROM = NOW - 59 * MIN - 2_000; // the window of the activity reply: 60 one-minute buckets
const FRESH = { fresh: true, ageMs: 300 };
const STALE = { fresh: false, ageMs: 12_000 };

const health = (source, state, extra = {}) => ({
  source, state, since_utc_ms: NOW - 10 * MIN, last_event_utc_ms: NOW - 3_000, last_selftest_utc_ms: NOW - 20_000,
  lost_events: 0, reason: null, ...extra,
});

function heartbeat(overrides = {}, capabilities = null) {
  const states = { ...Object.fromEntries(SOURCES.map((source) => [source, "working"])), ...overrides };
  return {
    utc_ms: NOW - 300,
    sources: Object.entries(states).filter(([, state]) => state !== null).map(([source, state], index) => health(source, state, {
      last_selftest_utc_ms: NOW - 20_000 - index * 1000,
    })),
    capabilities: capabilities ?? [
      { capability: "net", enforcement: "prevent_before", sources: ["wfp"] },
      { capability: "clip.read", enforcement: "warn", sources: ["win32k_clipboard"] },
      { capability: "kbd.hook", enforcement: "warn", sources: ["win32k_keyboard"] },
      { capability: "remote", enforcement: "observe", sources: ["wts"] },
      { capability: "screen", enforcement: "none", sources: [] },
    ],
  };
}
const stateOf = (hb) => ({ heartbeat: hb });

test("source groups keep losses, missing confirmations and integrity failures ahead of healthy sources", () => {
  const hb = heartbeat();
  hb.sources[0].lost_events = 2;
  hb.sources[1] = health("win32k_keyboard", "partial", { reason: "setting.keyboard_disabled" });
  hb.sources[3] = health("wts", "stale", { reason: "selftest.overdue" });
  hb.sources[6] = health("journal", "integrity_unverified");
  const rows = sourceLedger(stateOf(hb), FRESH);
  const groups = groupSources(rows);
  assert.ok(groups.attention.some((row) => row.source === "win32k_clipboard" && row.state === "working" && row.lost === 2));
  assert.ok(groups.attention.some((row) => row.source === "wts"));
  assert.ok(groups.attention.some((row) => row.state === "integrity_unverified"));
  assert.equal(groups.working.some((row) => row.lost > 0 || !row.known), false);
  assert.equal(groups.attention.length + groups.working.length + groups.narrowed.length, rows.length);
  const stale = groupSources(sourceLedger(stateOf(hb), STALE));
  assert.equal(stale.working.length, 0);
  assert.equal(stale.narrowed.length, 0);
  assert.equal(stale.attention.length, rows.length);
  const deliberate = { known: true, state: "partial", present: "narrowed", lost: 0 };
  assert.deepEqual(groupSources([deliberate]), { attention: [], narrowed: [deliberate], working: [] });
  assert.equal(groupSources([{ ...deliberate, lost: 1 }]).attention.length, 1, "a setting must not hide reported losses");
});

// ---------------------------------------------------------------- the cobalt field

test("observationSummary: every source working is said as it is, with the time of the check", () => {
  const summary = observationSummary(stateOf(heartbeat()), FRESH);
  assert.equal(summary.known, true);
  assert.equal(summary.total, SOURCES.length);
  assert.equal(summary.working, SOURCES.length);
  assert.deepEqual(summary.impaired, []);
  assert.equal(summary.lastCheckUtcMs, NOW - 300);
  assert.equal(summary.newestSelftestUtcMs, NOW - 20_000);
  assert.equal(summary.oldestSelftestUtcMs, NOW - 20_000 - (SOURCES.length - 1) * 1000);
});

test("observationSummary: impaired sources are listed; a source not reported counts as not working", () => {
  const summary = observationSummary(stateOf(heartbeat({ win32k_keyboard: "partial", wts: "stale", journal: null })), FRESH);
  assert.equal(summary.total, SOURCES.length, "all model sources, including Windows security");
  assert.equal(summary.working, SOURCES.length - 3);
  assert.deepEqual(summary.impaired, [
    { source: "win32k_keyboard", state: "partial" },
    { source: "wts", state: "stale" },
    { source: "journal", state: null },
  ]);
});

test("observationSummary: not fresh, there is no number and nothing is impaired or working", () => {
  const summary = observationSummary(stateOf(heartbeat({ wts: "stale" })), STALE);
  assert.equal(summary.known, false);
  assert.equal(summary.working, null);
  assert.deepEqual(summary.impaired, []);
  assert.equal(summary.lastCheckUtcMs, NOW - 300, "the last check is still told, as the age of the data");
  const empty = observationSummary(stateOf(null), FRESH);
  assert.equal(empty.lastCheckUtcMs, null);
  assert.equal(empty.oldestSelftestUtcMs, null);
});

// ---------------------------------------------------------------- the ledger

test("sourceLedger: the fixed order, the facts of each source, unknown codes kept as codes", () => {
  const hb = heartbeat();
  hb.sources[1] = health("win32k_keyboard", "partial", { lost_events: 37, reason: "etw.reason_from_a_newer_service", last_event_utc_ms: null });
  hb.sources.push(health("camera_probe", "unavailable"));
  const rows = sourceLedger(stateOf(hb), FRESH);
  assert.deepEqual(rows.map((row) => row.source), [...SOURCES, "camera_probe"]);
  assert.deepEqual(rows.map((row) => row.number), Array.from({ length: SOURCES.length + 1 }, (_, index) => index + 1));
  assert.equal(rows[5].source, "wfp_inbound", "the inbound drops are source 6, before the journal");
  const keyboard = rows[1];
  assert.equal(keyboard.known, true);
  assert.equal(keyboard.state, "partial");
  assert.equal(keyboard.lost, 37);
  assert.equal(keyboard.reason, "etw.reason_from_a_newer_service");
  assert.equal(keyboard.lastEventUtcMs, null);
  assert.equal(keyboard.sinceUtcMs, NOW - 10 * MIN);
});

test("sourceLedger: not fresh, every row is unknown and the last report is carried as old", () => {
  const rows = sourceLedger(stateOf(heartbeat()), STALE);
  assert.ok(rows.every((row) => !row.known && row.state === null && row.present === "unknown"));
  assert.equal(rows[0].health.state, "working");
  const missing = sourceLedger(stateOf(heartbeat({ wfp: null })), FRESH).find((row) => row.source === "wfp");
  assert.equal(missing.known, false);
  assert.equal(missing.health, null);
  assert.equal(missing.lost, null);
});

// ---------------------------------------------------------------- coverage of the hour

function activity(coverage = []) {
  return { type: "activity", request: 0, from_utc_ms: FROM, bucket_ms: MIN, buckets: Array.from({ length: 60 }, () => ({ counts: [], attention: 0, suspicious: 0 })), coverage };
}

test("coverageLanes: null without an activity reply", () => {
  assert.equal(coverageLanes({ activity: null, heartbeat: heartbeat(), status: FRESH, nowUtcMs: NOW }), null);
});

test("coverageLanes: runs per source from the coverage spans and the current state", () => {
  const model = coverageLanes({
    activity: activity([
      { source: "wfp", from_utc_ms: FROM + 5 * MIN, to_utc_ms: FROM + 10 * MIN, state: "unavailable" },
      { source: "wfp", from_utc_ms: FROM + 8 * MIN, to_utc_ms: FROM + 12 * MIN, state: "partial" },
    ]),
    heartbeat: heartbeat({ win32k_keyboard: "partial" }), status: FRESH, nowUtcMs: NOW,
  });
  assert.equal(model.fromUtcMs, FROM);
  assert.equal(model.toUtcMs, NOW, "the window ends now, not at the end of the last bucket");
  assert.deepEqual(model.lanes.map((lane) => lane.source), SOURCES);
  const wfp = model.lanes.find((lane) => lane.source === "wfp");
  assert.deepEqual(wfp.runs.map((run) => [run.kind, run.fromUtcMs - FROM, run.toUtcMs - FROM]), [
    ["ok", 0, 5 * MIN], ["hard", 5 * MIN, 10 * MIN], ["partial", 10 * MIN, 12 * MIN], ["ok", 12 * MIN, NOW - FROM],
  ]);
  assert.equal(wfp.missingMs, 7 * MIN);
  // «not observed» and «observed incompletely» are told apart: the lane label never calls a partial span a gap
  assert.equal(wfp.hardMs, 5 * MIN);
  assert.equal(wfp.partialMs, 2 * MIN, "a partial span of unknown reason is a problem partial (U1)");
  assert.equal(wfp.softMs, 0);
  const keyboard = model.lanes.find((lane) => lane.source === "win32k_keyboard");
  assert.deepEqual(keyboard.runs.map((run) => run.kind), ["ok", "partial"], "partial since 10 minutes: a problem partial up to now");
  assert.equal(keyboard.runs[1].fromUtcMs, NOW - 10 * MIN);
  assert.equal(keyboard.hardMs, 0);
  assert.equal(keyboard.partialMs, 10 * MIN);
  assert.equal(keyboard.softMs, 0);
  // a source that did not confirm it works (stale) stays the grey "not confirmed"
  const stale = coverageLanes({ activity: activity(), heartbeat: heartbeat({ wts: "stale" }), status: FRESH, nowUtcMs: NOW });
  const wts = stale.lanes.find((lane) => lane.source === "wts");
  assert.deepEqual(wts.runs.map((run) => run.kind), ["ok", "soft"]);
  assert.equal(wts.softMs, 10 * MIN);
  assert.equal(wts.partialMs, 0);
  const clipboard = model.lanes.find((lane) => lane.source === "win32k_clipboard");
  assert.deepEqual(clipboard.runs, [{ fromUtcMs: FROM, toUtcMs: NOW, kind: "ok" }]);
  assert.equal(clipboard.missingMs, 0);
});

test("coverageLanes: integrity not verified is its own run, not a gap; a gap over it still wins", () => {
  const model = coverageLanes({
    activity: activity([{ source: "journal", from_utc_ms: NOW - 6 * MIN, to_utc_ms: NOW - 5 * MIN, state: "unavailable" }]),
    heartbeat: heartbeat({ journal: "integrity_unverified" }), status: FRESH, nowUtcMs: NOW,
  });
  const journal = model.lanes.find((lane) => lane.source === "journal");
  assert.deepEqual(journal.runs.map((run) => run.kind), ["ok", "integrity", "hard", "integrity"]);
  assert.equal(journal.missingMs, MIN, "only the unavailable minute is missing");
  assert.equal(journal.integrityMs, 9 * MIN);
});

test("coverageLanes: a source the heartbeat does not report is a hard gap, not silence", () => {
  const model = coverageLanes({ activity: activity(), heartbeat: heartbeat({ journal: null }), status: FRESH, nowUtcMs: NOW });
  const journal = model.lanes.find((lane) => lane.source === "journal");
  assert.deepEqual(journal.runs, [{ fromUtcMs: FROM, toUtcMs: NOW, kind: "hard" }]);
});

test("coverageLanes: not fresh, everything after the last confirmation is unknown on every lane", () => {
  const model = coverageLanes({
    activity: activity([{ source: "wts", from_utc_ms: NOW - 20 * MIN, to_utc_ms: NOW, state: "unavailable" }]),
    heartbeat: heartbeat(), status: STALE, nowUtcMs: NOW,
  });
  for (const lane of model.lanes) {
    const last = lane.runs.at(-1);
    assert.equal(last.kind, "unknown", lane.source);
    assert.equal(last.fromUtcMs, NOW - 12_000);
    assert.equal(lane.unknownMs, 12_000);
  }
  const wts = model.lanes.find((lane) => lane.source === "wts");
  assert.deepEqual(wts.runs.map((run) => run.kind), ["ok", "hard", "unknown"], "unknown wins over the hard gap where they overlap");
});

// model v5: the time the service itself explains is the same on every lane
const withService = (coverage, { journalStart = null, downtime = [] } = {}) => ({
  ...activity(coverage),
  ...(journalStart === null ? {} : { journal_start: { seq: 1, utc_ms: journalStart } }),
  ...(downtime.length ? { downtime } : {}),
});

test("coverageLanes: before the journal's first record nothing is hatched and nothing is missing; the marker sits at its start", () => {
  const start = FROM + 20 * MIN;
  const model = coverageLanes({
    // the sources were not running before the service started: their spans say unavailable
    activity: withService(SOURCES.map((source) => ({ source, from_utc_ms: FROM, to_utc_ms: start, state: "unavailable" })), { journalStart: start }),
    heartbeat: heartbeat(), status: FRESH, nowUtcMs: NOW,
  });
  assert.equal(model.journalStartUtcMs, start);
  for (const lane of model.lanes) {
    assert.deepEqual(lane.runs.map((run) => [run.kind, run.fromUtcMs - FROM]), [["before", 0], ["ok", 20 * MIN]], lane.source);
    assert.equal(lane.beforeMs, 20 * MIN);
    assert.equal(lane.missingMs, 0, "the time before the journal is no gap: nothing was promised");
    assert.equal(lane.hardMs, 0);
  }
  // a journal that began before the hour has no marker in it
  const older = coverageLanes({ activity: withService([], { journalStart: FROM - MIN }), heartbeat: heartbeat(), status: FRESH, nowUtcMs: NOW });
  assert.equal(older.journalStartUtcMs, null);
  assert.ok(older.lanes.every((lane) => lane.beforeMs === 0 && lane.runs.length === 1));
});

test("coverageLanes: a clean stop is the quiet 'stopped' run on every lane; an unclean or fatal end stays a hard gap", () => {
  const down = { from_utc_ms: FROM + 30 * MIN, to_utc_ms: FROM + 34 * MIN, clean: true, reason: "service.stop_scm" };
  const spans = SOURCES.map((source) => ({ source, from_utc_ms: down.from_utc_ms, to_utc_ms: down.to_utc_ms, state: "unavailable" }));
  const clean = coverageLanes({ activity: withService(spans, { downtime: [down] }), heartbeat: heartbeat(), status: FRESH, nowUtcMs: NOW });
  for (const lane of clean.lanes) {
    assert.deepEqual(lane.runs.map((run) => [run.kind, run.fromUtcMs - FROM, run.toUtcMs - FROM]),
      [["ok", 0, 30 * MIN], ["stopped", 30 * MIN, 34 * MIN], ["ok", 34 * MIN, NOW - FROM]], lane.source);
    assert.equal(lane.stoppedMs, 4 * MIN);
    assert.equal(lane.missingMs, 4 * MIN, "a stop is still time not observed");
    assert.equal(lane.hardMs, 0, "the sources' unavailable spans inside the stop are explained by it");
  }
  for (const end of [{ clean: false, reason: "service.unclean_stop" }, { clean: true, reason: "service.stop_fatal" }]) {
    const model = coverageLanes({ activity: withService(spans, { downtime: [{ ...down, ...end }] }), heartbeat: heartbeat(), status: FRESH, nowUtcMs: NOW });
    for (const lane of model.lanes) {
      assert.deepEqual(lane.runs.map((run) => run.kind), ["ok", "hard", "ok"], `${end.reason} on ${lane.source}`);
      assert.equal(lane.hardMs, 4 * MIN);
      assert.equal(lane.stoppedMs, 0);
    }
  }
  // not fresh: what is not known now still wins over a stop
  const stale = coverageLanes({ activity: withService([], { downtime: [{ ...down, to_utc_ms: NOW }] }), heartbeat: heartbeat(), status: STALE, nowUtcMs: NOW });
  assert.ok(stale.lanes.every((lane) => lane.runs.at(-1).kind === "unknown" && lane.runs.at(-2).kind === "stopped"));
});

test("coverageLanes and laneGap: the sources coming up after a clean restart belong to the stop, and a problem never hides the stop", () => {
  const T = createTranslator("ru");
  const down = { from_utc_ms: FROM + 30 * MIN, to_utc_ms: FROM + 34 * MIN, clean: true, reason: "service.stop_requested" };
  // every source came up 4 s after the start (measured live)
  const spans = SOURCES.map((source) => ({ source, from_utc_ms: down.from_utc_ms, to_utc_ms: down.to_utc_ms + 4_000, state: "unavailable" }));
  const model = coverageLanes({ activity: withService(spans, { downtime: [down] }), heartbeat: heartbeat(), status: FRESH, nowUtcMs: NOW });
  for (const lane of model.lanes) {
    assert.deepEqual(lane.runs.map((run) => run.kind), ["ok", "stopped", "ok"], lane.source);
    assert.deepEqual([lane.hardMs, lane.stoppedMs], [0, 4 * MIN + 4_000], lane.source);
    assert.match(laneGap(lane, T), /^служба остановлена 4\sмин 0?4\sс$/);
  }
  // a real gap in the same hour is said first, and the stop is still said beside it
  const broken = [...spans, { source: "wts", from_utc_ms: FROM + 5 * MIN, to_utc_ms: FROM + 5 * MIN + 17_000, state: "unavailable" }];
  const both = coverageLanes({ activity: withService(broken, { downtime: [down] }), heartbeat: heartbeat(), status: FRESH, nowUtcMs: NOW });
  const wts = both.lanes.find((lane) => lane.source === "wts");
  assert.match(laneGap(wts, T), /^пробел 17\sс · остановка 4\sмин 0?4\sс$/);
  assert.match(laneGap(wts, createTranslator("en")), /^gap 17\ss · stopped 4\smin 0?4\ss$/);
});

// ---------------------------------------------------------------- what the service refused

test("counterRows: every counter in the fixed order; above zero is marked, lost records and refused questions as problems", () => {
  const none = counterRows(null, FRESH);
  assert.equal(none.received, false);
  assert.equal(none.known, false);
  assert.deepEqual(none.rows.map((row) => row.name), SERVICE_COUNTERS);
  assert.ok(none.rows.every((row) => row.value === null && !row.nonzero));
  // an older service: a status reply without counters
  const older = counterRows({ digestPending: 0, counters: null, atUtcMs: NOW }, FRESH);
  assert.equal(older.received, true);
  assert.equal(older.known, false);
  const counters = { lost_records: 12, dossier_skipped: 31, prompts_refused: 0, digest_evicted: 2_048, processes_refused: 0 };
  const model = counterRows({ digestPending: 3, counters, atUtcMs: NOW - 1_000 }, FRESH);
  assert.equal(model.known, true);
  assert.equal(model.atUtcMs, NOW - 1_000);
  assert.deepEqual(model.rows.map((row) => [row.name, row.value, row.nonzero, row.tone]), [
    ["lost_records", 12, true, "problem"], ["prompts_refused", 0, false, "problem"], ["digest_evicted", 2_048, true, "attention"],
    ["dossier_skipped", 31, true, "attention"], ["processes_refused", 0, false, "attention"],
  ]);
  // not fresh, the numbers are the last known ones
  assert.equal(counterRows({ digestPending: 3, counters, atUtcMs: NOW }, STALE).fresh, false);
  // a counter that is not a whole number is not shown as a number
  const odd = counterRows({ digestPending: 0, counters: { ...counters, lost_records: "12" }, atUtcMs: NOW }, FRESH);
  assert.equal(odd.rows[0].value, null);
});

// ---------------------------------------------------------------- capabilities

test("capabilityRows: every capability in the fixed order, enforcement from the heartbeat", () => {
  const rows = capabilityRows(heartbeat(), FRESH);
  assert.deepEqual(rows.map((row) => row.capability), CAPABILITIES);
  const net = rows.find((row) => row.capability === "net");
  assert.equal(net.enforcement, "prevent_before");
  assert.equal(net.rank, 4);
  assert.deepEqual(net.sources, [{ source: "wfp", state: "working", reason: null }]);
  assert.equal(net.impaired, false);
  const cam = rows.find((row) => row.capability === "cam");
  assert.equal(cam.enforcement, "none", "a capability the heartbeat does not mention is not observed");
  assert.equal(cam.rank, 0);
  assert.equal(cam.impaired, false, "nothing promised, nothing impaired");
});

test("capabilityRows: marked when a source it depends on does not work or is not reported", () => {
  const rows = capabilityRows(heartbeat({ win32k_keyboard: "partial", wts: null }), FRESH);
  assert.equal(rows.find((row) => row.capability === "kbd.hook").impaired, true);
  const remote = rows.find((row) => row.capability === "remote");
  assert.equal(remote.impaired, true);
  assert.deepEqual(remote.sources, [{ source: "wts", state: null, reason: null }]);
  assert.equal(rows.find((row) => row.capability === "clip.read").impaired, false);
});

test("a source narrowed by a setting is neither working nor impaired: listed apart, no capability marked, a cobalt lane", () => {
  const hb = heartbeat({ win32k_keyboard: "partial" });
  hb.sources[1].reason = "etw.events_lost";
  hb.sources[5] = health("wfp_inbound", "partial", { reason: "wfp.scan_events_off" });
  hb.capabilities.push({ capability: "net", enforcement: "prevent_before", sources: ["wfp_inbound"] });
  const summary = observationSummary(stateOf(hb), FRESH);
  assert.equal(summary.working, SOURCES.length - 2, "partial sources do not count as fully working");
  assert.deepEqual(summary.impaired, [{ source: "win32k_keyboard", state: "partial" }], "lost events stay a problem");
  assert.deepEqual(summary.narrowed, [{ source: "wfp_inbound", state: "partial" }]);
  const ledger = sourceLedger(stateOf(hb), FRESH);
  assert.equal(ledger[5].present, "narrowed");
  assert.equal(ledger[5].mark, "narrowed");
  assert.equal(ledger[1].present, "problem");
  assert.equal(ledger[1].mark, "partial");
  const net = capabilityRows(hb, FRESH).find((row) => row.capability === "net");
  assert.equal(net.impaired, false, "the narrowed inbound source does not mark the capability");
  const change = (seq, utc, to, reason) => ({ seq, at: { utc_ms: utc, mono_ns: "1" },
    body: { type: "observation", observation: { source: "wfp_inbound", evidence: "observed", kind: { type: "source_state_changed", source: "wfp_inbound", from: "working", to, reason } } } });
  // coverage: the heartbeat's quiet partial is narrowed from where the loaded records say the reason was quiet
  const lanes = coverageLanes({ activity: activity(), heartbeat: hb, status: FRESH, nowUtcMs: NOW,
    records: [change(1, NOW - 10 * MIN, "partial", "wfp.scan_events_off")] });
  const inbound = lanes.lanes.find((lane) => lane.source === "wfp_inbound");
  assert.deepEqual(inbound.runs.map((run) => run.kind), ["ok", "narrowed"]);
  assert.equal(inbound.narrowedMs, 10 * MIN);
  assert.equal(inbound.softMs, 0);
  assert.equal(inbound.partialMs, 0);
  assert.equal(inbound.missingMs, 10 * MIN, "narrowed time is still not fully observed");
  // since_utc_ms dates the state, not the reason: with nothing loaded the reason over that time is not known
  const blind = coverageLanes({ activity: activity(), heartbeat: hb, status: FRESH, nowUtcMs: NOW }).lanes.find((lane) => lane.source === "wfp_inbound");
  assert.deepEqual(blind.runs.map((run) => run.kind), ["ok", "partial"]);
  assert.equal(blind.narrowedMs, 0);
  // loaded records reaching back only 4 minutes: quiet from there, a problem partial before it
  const other = { seq: 7, at: { utc_ms: NOW - 4 * MIN, mono_ns: "1" }, body: { type: "observation", observation: { source: "wts", evidence: "observed", kind: { type: "self_test", source: "wts", passed: true } } } };
  const horizon = coverageLanes({ activity: activity(), heartbeat: hb, status: FRESH, nowUtcMs: NOW, records: [other] }).lanes.find((lane) => lane.source === "wfp_inbound");
  assert.deepEqual(horizon.runs.map((run) => [run.kind, NOW - run.fromUtcMs]), [["ok", NOW - FROM], ["partial", 10 * MIN], ["narrowed", 4 * MIN]]);
  // a partial coverage span is narrowed only when the records say its reason was quiet the whole time
  const span = { source: "wfp_inbound", from_utc_ms: FROM + 5 * MIN, to_utc_ms: FROM + 15 * MIN, state: "partial" };
  const working = heartbeat();
  const told = coverageLanes({ activity: activity([span]), heartbeat: working, status: FRESH, nowUtcMs: NOW,
    records: [change(1, FROM + 5 * MIN, "partial", "wfp.scan_events_off"), change(2, FROM + 15 * MIN, "working", "ok")] });
  assert.deepEqual(told.lanes.find((lane) => lane.source === "wfp_inbound").runs.map((run) => run.kind), ["ok", "narrowed", "ok"]);
  const untold = coverageLanes({ activity: activity([span]), heartbeat: working, status: FRESH, nowUtcMs: NOW });
  assert.deepEqual(untold.lanes.find((lane) => lane.source === "wfp_inbound").runs.map((run) => run.kind), ["ok", "partial", "ok"]);
});

test("U1: an hour whose partial span holds an events-lost episode the page cannot see is never called narrowed", () => {
  // wfp_inbound partial (scan events off) since 09:00, events lost 13:29-13:31, back to quiet: the heartbeat keeps
  // since 09:00 (a change of reason does not restart it); the loaded records do not reach back to 13:29
  const H13 = Date.UTC(2026, 11, 6, 13, 0, 0);
  const now = H13 + 60 * MIN - 1;
  const hb = { utc_ms: now, sources: [{ source: "wfp_inbound", state: "partial", since_utc_ms: H13 - 4 * 60 * MIN, reason: "wfp.scan_events_off", last_event_utc_ms: null, last_selftest_utc_ms: null, lost_events: 3 }] };
  const loaded = [{ seq: 900, at: { utc_ms: H13 + 45 * MIN, mono_ns: "1" }, body: { type: "observation", observation: { source: "wts", evidence: "observed", kind: { type: "self_test", source: "wts", passed: true } } } }];
  const hour = { from_utc_ms: H13, bucket_ms: MIN, buckets: Array.from({ length: 60 }, () => ({ counts: [], attention: 0, suspicious: 0 })),
    coverage: [{ source: "wfp_inbound", from_utc_ms: H13, to_utc_ms: now, state: "partial" }] };
  const lane = coverageLanes({ activity: hour, heartbeat: hb, status: FRESH, nowUtcMs: now, sources: ["wfp_inbound"], records: loaded }).lanes[0];
  assert.equal(lane.narrowedMs, 0);
  assert.equal(lane.partialMs, now - H13);
});

test("capabilityRows: not fresh, nothing is known now; the last known enforcement is carried", () => {
  const rows = capabilityRows(heartbeat({ win32k_keyboard: "partial" }), STALE);
  for (const row of rows) {
    assert.equal(row.known, false);
    assert.equal(row.enforcement, null);
    assert.equal(row.impaired, false);
  }
  assert.equal(rows.find((row) => row.capability === "net").lastKnown, "prevent_before");
  const none = capabilityRows(null, FRESH);
  assert.ok(none.every((row) => !row.known && row.lastKnown === null && row.rank === 0));
});

test("capabilityRows: a capability this build does not know is listed after the fixed ones, once", () => {
  const hb = heartbeat({}, [
    { capability: "net", enforcement: "observe", sources: ["wfp"] },
    { capability: "bluetooth", enforcement: "observe", sources: ["bt_probe"] },
    { capability: "bluetooth", enforcement: "warn", sources: ["bt_probe"] },
  ]);
  const rows = capabilityRows(hb, FRESH);
  assert.equal(rows.length, CAPABILITIES.length + 1);
  const extra = rows.at(-1);
  assert.equal(extra.capability, "bluetooth");
  assert.equal(extra.enforcement, "observe", "the weakest of duplicate entries");
  assert.equal(extra.impaired, true, "its source is not reported");
});

// ---------------------------------------------------------------- static parts

test("the enforcement ladder has four steps without none", () => {
  assert.deepEqual(LADDER, ["observe", "warn", "restrict_after", "prevent_before"]);
});
