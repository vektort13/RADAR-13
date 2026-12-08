// RADAR-13 · a partial source is shown by its reason (ui/js/partial.js).
//
// Every reason code of the wire vocabulary (lab/results/catalog/vocabulary.json,
// generated from crates/r13-model) must be classified as "quiet" or "problem":
// a code added there fails this test until the table decides it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { REASON_KINDS, isNarrowed, narrowedSpanResolver, partialKind } from "../js/partial.js";
import { sourceStateClass, sourceStateMark } from "../js/model.js";

const VOCABULARY = JSON.parse(readFileSync(new URL("../../lab/results/catalog/vocabulary.json", import.meta.url), "utf8"));

test("every reason code of the vocabulary is classified, and the table names no code the vocabulary lacks", () => {
  const codes = VOCABULARY.reason_codes;
  assert.ok(Array.isArray(codes) && codes.length > 0, "vocabulary.json has reason codes");
  const unclassified = codes.filter((code) => !Object.hasOwn(REASON_KINDS, code));
  assert.deepEqual(unclassified, [], `reason codes with no decision in ui/js/partial.js REASON_KINDS: ${unclassified.join(", ")}`);
  const stale = Object.keys(REASON_KINDS).filter((code) => !codes.includes(code));
  assert.deepEqual(stale, [], `REASON_KINDS names codes the vocabulary does not have: ${stale.join(", ")}`);
  for (const [code, kind] of Object.entries(REASON_KINDS)) assert.ok(kind === "quiet" || kind === "problem", `${code}: ${kind}`);
});

test("known configuration limits and sampled security observation are quiet", () => {
  assert.deepEqual(Object.keys(REASON_KINDS).filter((code) => REASON_KINDS[code] === "quiet"), ["wfp.scan_events_off", "security.sampled", "security.sysmon_unavailable", "security.audit_unavailable"]);
  assert.equal(partialKind("wfp.scan_events_off"), "quiet");
  for (const code of ["events_lost", "etw.events_lost", "selftest.failed", "selftest.overdue", "integrity.unverified"]) {
    assert.equal(partialKind(code), "problem", code);
  }
  // a reason this build does not know is a problem
  for (const code of ["etw.reason_from_a_newer_service", "", null, undefined, 7, "__proto__", "toString"]) {
    assert.equal(partialKind(code), "problem", String(code));
  }
});

test("a quiet partial is narrowed: its own class and mark, never the problem ones; any other partial stays a problem", () => {
  assert.equal(isNarrowed("partial", "wfp.scan_events_off"), true);
  assert.equal(isNarrowed("working", "wfp.scan_events_off"), false, "only the partial state is narrowed");
  assert.equal(isNarrowed("partial", "events_lost"), false);
  assert.equal(sourceStateClass("partial", "wfp.scan_events_off"), "narrowed");
  assert.equal(sourceStateMark("partial", "wfp.scan_events_off"), "narrowed");
  assert.equal(sourceStateClass("partial", "events_lost"), "problem");
  assert.equal(sourceStateMark("partial", "events_lost"), "partial");
  assert.equal(sourceStateClass("partial"), "problem", "no reason: a problem");
  assert.equal(sourceStateMark("partial", "something_new"), "partial");
  assert.equal(sourceStateClass("working", "ok"), "live");
  assert.equal(sourceStateClass("unavailable", "wfp.scan_events_off"), "problem");
});

const MIN = 60_000;
const change = (seq, utc, source, to, reason) => ({
  seq, at: { utc_ms: utc, mono_ns: "1" },
  body: { type: "observation", observation: { source, evidence: "observed", kind: { type: "source_state_changed", source, from: "working", to, reason } } },
});
const lossGap = (seq, utc, source, from, to) => ({
  seq, at: { utc_ms: utc, mono_ns: "1" },
  body: { type: "observation", observation: { source, evidence: "observed", kind: { type: "coverage_gap", source, from_utc_ms: from, to_utc_ms: to, lost_events: 3, reason: "events_lost" } } },
});
const beat = (...sources) => ({ sources: sources.map(([source, state, since, reason]) => ({ source, state, since_utc_ms: since, reason })) });

test("a partial span is narrowed only when it lies wholly inside a time of a quiet reason", () => {
  // quiet from minute 10 to 20, then working
  const closed = narrowedSpanResolver(
    [change(2, 20 * MIN, "wfp_inbound", "working", "ok"), change(1, 10 * MIN, "wfp_inbound", "partial", "wfp.scan_events_off")],
    beat(["wfp_inbound", "working", 20 * MIN, "ok"]));
  assert.equal(closed("wfp_inbound", 10 * MIN, 20 * MIN), true, "the whole quiet time");
  assert.equal(closed("wfp_inbound", 10 * MIN + 500, 20 * MIN + 800), true, "1 s of slack at the ends");
  assert.equal(closed("wfp_inbound", 9 * MIN, 12 * MIN), false, "a span that starts before is not wholly quiet");
  assert.equal(closed("wfp_inbound", 15 * MIN, 25 * MIN), false, "nor one that ends after");
  assert.equal(closed("wfp", 11 * MIN, 12 * MIN), false, "another source");

  // open: from the change, or, when no change is loaded, from the later of the heartbeat's `since` and the
  // knowledge horizon (the oldest loaded record: every change after it is loaded)
  const open = narrowedSpanResolver([change(3, 30 * MIN, "wfp_inbound", "partial", "wfp.scan_events_off")],
    beat(["wfp_inbound", "partial", 30 * MIN, "wfp.scan_events_off"]));
  assert.equal(open("wfp_inbound", 30 * MIN, 90 * MIN), true);
  assert.equal(open.openSince("wfp_inbound"), 30 * MIN);
  const other = (seq, utc) => change(seq, utc, "wts", "working", "ok");
  const fromBeat = narrowedSpanResolver([other(1, 45 * MIN)], beat(["wfp_inbound", "partial", 50 * MIN, "wfp.scan_events_off"]));
  assert.equal(fromBeat("wfp_inbound", 50 * MIN, 60 * MIN), true);
  assert.equal(fromBeat("wfp_inbound", 40 * MIN, 60 * MIN), false);
  assert.equal(fromBeat.openSince("wfp_inbound"), 50 * MIN);
  const horizon = narrowedSpanResolver([other(1, 55 * MIN)], beat(["wfp_inbound", "partial", 50 * MIN, "wfp.scan_events_off"]));
  assert.equal(horizon("wfp_inbound", 50 * MIN, 60 * MIN), false, "before the horizon the reason is not known");
  assert.equal(horizon("wfp_inbound", 55 * MIN, 60 * MIN), true);
  assert.equal(horizon.openSince("wfp_inbound"), 55 * MIN);
  const nothingLoaded = narrowedSpanResolver([], beat(["wfp_inbound", "partial", 50 * MIN, "wfp.scan_events_off"]));
  assert.equal(nothingLoaded("wfp_inbound", 50 * MIN, 60 * MIN), false, "since dates the state, not the reason");
  assert.equal(nothingLoaded.openSince("wfp_inbound"), null);
  const noSince = narrowedSpanResolver([other(1, 0)], beat(["wfp_inbound", "partial", null, "wfp.scan_events_off"]));
  assert.equal(noSince("wfp_inbound", 40 * MIN, 60 * MIN), true, "without a start: quiet from the horizon");
  assert.equal(narrowedSpanResolver([], beat(["wfp_inbound", "partial", null, "wfp.scan_events_off"]))("wfp_inbound", 40 * MIN, 60 * MIN), false,
    "an unknown start is not assumed");

  // a change of reason inside `partial` ends the quiet time; events lost are never quiet
  const lossInside = narrowedSpanResolver(
    [change(4, 10 * MIN, "wfp_inbound", "partial", "wfp.scan_events_off"), change(5, 20 * MIN, "wfp_inbound", "partial", "events_lost"),
      change(6, 22 * MIN, "wfp_inbound", "partial", "wfp.scan_events_off")],
    beat(["wfp_inbound", "partial", 22 * MIN, "wfp.scan_events_off"]));
  assert.equal(lossInside("wfp_inbound", 12 * MIN, 18 * MIN), true);
  assert.equal(lossInside("wfp_inbound", 18 * MIN, 21 * MIN), false);
  assert.equal(lossInside("wfp_inbound", 23 * MIN, 30 * MIN), true);
  const withGap = narrowedSpanResolver([change(7, 10 * MIN, "wfp_inbound", "partial", "wfp.scan_events_off"), lossGap(8, 31 * MIN, "wfp_inbound", 25 * MIN, 30 * MIN)],
    beat(["wfp_inbound", "partial", 10 * MIN, "wfp.scan_events_off"]));
  assert.equal(withGap("wfp_inbound", 24 * MIN, 32 * MIN), false, "a span with a loss gap in it is a problem");
  assert.equal(withGap("wfp_inbound", 11 * MIN, 20 * MIN), true);

  // a problem reason is never narrowed
  const problem = narrowedSpanResolver([change(9, 10 * MIN, "win32k_keyboard", "partial", "etw.events_lost")],
    beat(["win32k_keyboard", "partial", 10 * MIN, "etw.events_lost"]));
  assert.equal(problem("win32k_keyboard", 11 * MIN, 12 * MIN), false);
  assert.equal(narrowedSpanResolver([], null)("wfp_inbound", 0, MIN), false);
});

test("U1: a partial span with an events-lost episode older than the loaded records is not known to be quiet", () => {
  // wfp_inbound partial (scan events off) since 09:00; events lost 13:29-13:31, then quiet again. A change of reason
  // does not restart `since` (r13-journal health.rs), so the heartbeat still says since 09:00. The newest loaded
  // record is at 13:45 and about something else: the page cannot see the loss.
  const H13 = Date.UTC(2026, 11, 6, 13, 0, 0);
  const loaded = [change(900, H13 + 45 * MIN, "wts", "working", "ok")];
  const resolve = narrowedSpanResolver(loaded, beat(["wfp_inbound", "partial", H13 - 4 * 60 * MIN, "wfp.scan_events_off"]));
  assert.equal(resolve("wfp_inbound", H13, H13 + 60 * MIN), false);
  assert.equal(resolve("wfp_inbound", H13 + 45 * MIN, H13 + 60 * MIN), true, "after the horizon every change is loaded");
});
