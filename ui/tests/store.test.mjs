// RADAR-13 · store.js: the freshness reducer and the prompt reducers.
//
// Honesty rule c: a stale, lost or unverified status never shows a source as
// working, and never presents the last known state as current. Honesty rule f:
// what the page believes comes from the heartbeat the host verified.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  coverageSummary, initialState, MAX_RECORDS, mergeRecords, recordBySeq, reduce, serviceStatusOf, sourceRows, statusOf, WATCHDOG_MS,
} from "../js/store.js";
import { errorKeepsPrompt } from "../js/sentences.js";
import { IPC_ERROR_CODES, PROMPT_CLOSED_REASONS, SOURCES } from "../js/model.js";
import { createClient } from "../js/transport/index.js";
import { createReadRequest } from "../js/read-request.js";

const demo = (name) => JSON.parse(readFileSync(new URL(`../demo/${name}.json`, import.meta.url), "utf8"));
const BUSY = demo("busy");
const QUEUE = demo("queue");
const WELCOME = BUSY.find((message) => message.type === "welcome");
const HEARTBEAT = WELCOME.heartbeat;
const PROMPTS = QUEUE.filter((message) => message.type === "prompt");
const UTC = HEARTBEAT.utc_ms;

const envelope = (state, env, mono) => reduce(state, { type: "envelope", env, mono, utc: UTC + mono });
const msg = (state, message, mono) => envelope(state, { t: "msg", message }, mono);

/** A page that received a welcome and a "fresh" verdict at mono 1000. */
function connected() {
  let state = reduce(initialState(), { type: "transport", kind: "demo", scene: "busy" });
  state = envelope(state, { t: "link", state: "connected", detail: null }, 900);
  state = msg(state, WELCOME, 1000);
  state = envelope(state, { t: "fresh", fresh: true, reason: "ok", age_ms: 0 }, 1000);
  return state;
}

const beat = (n, extra = {}) => ({ type: "heartbeat", heartbeat: { ...HEARTBEAT, beat: HEARTBEAT.beat + n, ...extra } });

test("a late previous-minute reply cannot rewind the all-category activity chart", async () => {
  let state = connected();
  let receive;
  const sent = [];
  const transport = { kind: "bridge", start: (listener) => { receive = listener; }, post: (message) => sent.push(message), stop() {} };
  const client = createClient(transport, { isConnected: () => true, onEnvelope: (env) => { state = envelope(state, env, 2000); } });
  const load = createReadRequest({ request: (message) => client.request(message) });
  const sample = BUSY.find((message) => message.type === "activity");
  const read = (from) => ({ type: "get_activity", from_utc_ms: from, to_utc_ms: from + sample.bucket_ms * sample.buckets.length, bucket_ms: sample.bucket_ms });
  client.start();
  try {
    load.update("previous minute", read(sample.from_utc_ms), 0);
    load.update("current minute", read(sample.from_utc_ms + 60_000), 1);
    const requests = sent.filter((message) => message.t === "send").map((envelope) => envelope.message);
    assert.equal(requests.length, 2, "minute rollover overlaps the still-pending older read");
    assert.ok(requests.every((request) => Number.isSafeInteger(request.request)), "wire request IDs are numeric, not lexical keys");
    assert.ok(requests[1].request > requests[0].request);
    receive({ t: "msg", message: { ...sample, request: requests[1].request, from_utc_ms: sample.from_utc_ms + 60_000 } });
    const current = state.activity;
    receive({ t: "msg", message: { ...sample, request: requests[0].request } });
    await Promise.resolve();
    await Promise.resolve();
    assert.equal(state.activity, current, "the later-arriving previous minute cannot replace the newer graph");
    assert.equal(state.activity.from_utc_ms, sample.from_utc_ms + 60_000);
    assert.equal(load.state, "done", "the older completion cannot change the current read status");
    assert.equal(client.lateCount(), 0, "both replies are valid pending replies, so the reducer must preserve ordering");
  } finally {
    client.stop();
  }
});

// ---------------------------------------------------------------- freshness

test("fresh needs a connected link, a believed heartbeat and the host's fresh verdict", () => {
  const state = connected();
  const status = statusOf(state, 2000);
  assert.equal(status.mode, "fresh");
  assert.equal(status.fresh, true);
  const rows = sourceRows(state, status);
  assert.deepEqual(rows.map((row) => row.source), SOURCES);
  assert.deepEqual(rows.map((row) => row.present), ["live", "problem", "live", "unknown", "live", "live", "live", "live", "live", "live", "narrowed", "narrowed", "narrowed", "narrowed"],
    "working is live; partial a problem; stale is unknown, never working");
  assert.equal(coverageSummary(state, status).working, 8, "eight sources work fully; sampled and unconfigured sources remain separate");

  // the heartbeat alone, before the host said "fresh", is not enough
  let early = reduce(initialState(), { type: "transport", kind: "demo" });
  early = envelope(early, { t: "link", state: "connected", detail: null }, 900);
  early = msg(early, WELCOME, 1000);
  assert.equal(statusOf(early, 1100).mode, "connecting");
  assert.ok(sourceRows(early, statusOf(early, 1100)).every((row) => row.present === "unknown"));
});

test("the page's own watchdog makes the status stale when nothing confirms it", () => {
  const state = connected();
  assert.equal(statusOf(state, 1000 + WATCHDOG_MS).mode, "fresh");
  const status = statusOf(state, 1000 + WATCHDOG_MS + 1);
  assert.equal(status.mode, "stale");
  assert.equal(status.reason, "watchdog");
  assert.equal(status.ageMs, WATCHDOG_MS + 1);
  const rows = sourceRows(state, status);
  assert.ok(rows.every((row) => row.present === "unknown" && row.known === false), "no row is shown as working");
  assert.equal(rows[0].lastKnown.state, "working", "the last known state is kept, separately, to be worded as old");
  const summary = coverageSummary(state, status);
  assert.equal(summary.working, null);
  assert.equal(summary.lastWorking, 8);
  // a newer heartbeat confirms it again
  const again = msg(state, beat(1), 6000);
  assert.equal(statusOf(again, 6100).mode, "fresh");
});

test("a stale verdict from the host shows unknown and the age of the data", () => {
  const state = envelope(connected(), { t: "fresh", fresh: false, reason: "stale_heartbeat", age_ms: 47_000 }, 2000);
  const status = statusOf(state, 3000);
  assert.equal(status.mode, "stale");
  assert.equal(status.reason, "stale_heartbeat");
  assert.equal(status.ageMs, 48_000, "the host's age plus the time since its verdict");
  assert.ok(sourceRows(state, status).every((row) => row.present === "unknown"));
  assert.equal(coverageSummary(state, status).working, null);
  // a pushed heartbeat does not override the host's verdict
  const pushed = msg(state, beat(1), 2500);
  assert.equal(statusOf(pushed, 2600).mode, "stale");
});

test("a lost or absent service never shows working rows and forgets the verdict", () => {
  for (const linkState of ["lost", "no_service", "connecting"]) {
    const state = envelope(connected(), { t: "link", state: linkState, detail: null }, 2000);
    const status = statusOf(state, 2100);
    assert.equal(status.mode, linkState);
    assert.equal(state.verdict, null);
    assert.ok(sourceRows(state, status).every((row) => row.present === "unknown"), linkState);
    assert.equal(coverageSummary(state, status).working, null);
    // messages are not believed without a connected link
    const after = msg(state, { type: "event", record: { seq: 1 } }, 2200);
    assert.equal(after.records, state.records);
    assert.equal(after.dropped.messages, state.dropped.messages + 1);
  }
  assert.equal(statusOf(reduce(initialState(), { type: "transport", kind: "none" }), 0).mode, "no_transport");
});

test("an untrusted answer clears everything it said", () => {
  let state = connected();
  state = msg(state, BUSY.find((message) => message.type === "events"), 1100);
  state = msg(state, PROMPTS[0], 1200);
  assert.ok(state.records.length > 0 && state.prompts.length === 1);
  state = envelope(state, { t: "link", state: "untrusted_service", detail: null }, 1300);
  assert.equal(statusOf(state, 1400).mode, "untrusted");
  assert.equal(state.heartbeat, null);
  assert.deepEqual(state.records, []);
  assert.deepEqual(state.prompts, []);
  assert.equal(state.activity, null);
  assert.ok(sourceRows(state, statusOf(state, 1400)).every((row) => row.present === "unknown" && row.lastKnown === null));
});

test("a pushed heartbeat is not believed before a welcome, from another generation, or out of order", () => {
  let fresh = reduce(initialState(), { type: "transport", kind: "demo" });
  fresh = envelope(fresh, { t: "link", state: "connected", detail: null }, 900);
  const before = msg(fresh, { type: "heartbeat", heartbeat: HEARTBEAT }, 1000);
  assert.equal(before.heartbeat, null);
  assert.equal(before.dropped.messages, 1);

  const state = connected();
  for (const pushed of [beat(0), beat(-1), beat(1, { generation: HEARTBEAT.generation + 1 }), beat(1, { boot: "boot-other" })]) {
    const next = msg(state, pushed, 1500);
    assert.equal(next.heartbeat, state.heartbeat);
    assert.equal(next.dropped.messages, state.dropped.messages + 1);
  }
  assert.equal(msg(state, beat(1), 1500).heartbeat.beat, HEARTBEAT.beat + 1);
});

test("a service restart seen in a status reply drops the open prompts and the chart", () => {
  let state = connected();
  state = msg(state, PROMPTS[0], 1100);
  state = msg(state, BUSY.find((message) => message.type === "activity"), 1100);
  assert.equal(state.prompts.length, 1);
  assert.notEqual(state.activity, null);
  const restarted = msg(state, { type: "status", request: 3, heartbeat: { ...HEARTBEAT, generation: HEARTBEAT.generation + 1, beat: 1 } }, 1200);
  assert.deepEqual(restarted.prompts, []);
  assert.equal(restarted.activity, null);
  assert.equal(restarted.heartbeat.generation, HEARTBEAT.generation + 1);
});

test("the status reply carries the digest and the refusal counters (model v5); a welcome of another run forgets them", () => {
  const status = BUSY.find((message) => message.type === "status");
  assert.ok(status, "the busy scene has a status reply");
  let state = connected();
  assert.equal(state.serviceStatus, null, "nothing known before a status reply");
  state = msg(state, status, 1100);
  assert.deepEqual(state.serviceStatus, { digestPending: status.digest_pending, counters: status.counters, atUtcMs: HEARTBEAT.utc_ms });
  assert.deepEqual(serviceStatusOf({ heartbeat: HEARTBEAT }), { digestPending: 0, counters: null, atUtcMs: HEARTBEAT.utc_ms },
    "an older peer: 0 waiting, counters not reported");
  // the same run says hello again: what the status said still holds
  assert.equal(msg(state, WELCOME, 1200).serviceStatus, state.serviceStatus);
  // another run: its counters started again, the old ones are not shown as current
  const restarted = msg(state, { ...WELCOME, heartbeat: { ...HEARTBEAT, generation: HEARTBEAT.generation + 1, beat: 1 } }, 1300);
  assert.equal(restarted.serviceStatus, null);
  // an untrusted answer clears it with everything else
  assert.equal(envelope(state, { t: "link", state: "untrusted_service", detail: null }, 1400).serviceStatus, null);
  // a status whose heartbeat is refused (an older beat) changes nothing
  const older = msg(state, { ...status, digest_pending: 99, heartbeat: { ...HEARTBEAT, beat: HEARTBEAT.beat - 1 } }, 1500);
  assert.equal(older.serviceStatus, state.serviceStatus);
});

// ---------------------------------------------------------------- prompts

function withPrompts() {
  let state = connected();
  for (const prompt of PROMPTS) state = msg(state, prompt, 1100);
  return state;
}
const entry = (state, seq) => state.prompts.find((item) => item.prompt.seq === seq);

test("prompt_closed takes the buttons away with its reason", () => {
  for (const reason of PROMPT_CLOSED_REASONS) {
    const state = withPrompts();
    const seq = PROMPTS[1].prompt.seq;
    const next = msg(state, { type: "prompt_closed", seq, reason }, 2000);
    assert.equal(entry(next, seq).phase, "closed");
    assert.equal(entry(next, seq).closed, reason);
    assert.equal(entry(next, seq).sinceMono, 2000);
    for (const other of PROMPTS.filter((item) => item.prompt.seq !== seq)) assert.equal(entry(next, other.prompt.seq).phase, "idle");
  }
});

test("prompt_closed leaves an accepted answer as it is and ignores a prompt it does not know", () => {
  const state = withPrompts();
  const seq = PROMPTS[0].prompt.seq;
  const accepted = reduce(reduce(state, { type: "prompt/sending", seq, offer: 0, mono: 1500 }),
    { type: "prompt/result", seq, result: { type: "decision_result", request: 1, rule: 41, policy_version: 18 }, mono: 1600 });
  assert.equal(entry(accepted, seq).phase, "accepted");
  assert.equal(entry(accepted, seq).rule, 41);
  assert.equal(accepted.policyVersion, 18);
  assert.equal(msg(accepted, { type: "prompt_closed", seq, reason: "answered" }, 1700).prompts, accepted.prompts);
  const unknown = msg(state, { type: "prompt_closed", seq: 999_999, reason: "expired" }, 1700);
  assert.equal(unknown.prompts, state.prompts);
});

test("an accepted answer keeps the scope of the new rule the service names (model v5); none from an older service", () => {
  const state = withPrompts();
  const seq = PROMPTS[0].prompt.seq;
  const sending = reduce(state, { type: "prompt/sending", seq, offer: 0, mono: 1500 });
  assert.equal(entry(sending, seq).ruleScope, null);
  for (const [scope, expected] of [["user", "user"], ["machine", "machine"], [undefined, null], ["everyone", null]]) {
    const result = { type: "decision_result", request: 1, rule: 41, policy_version: 18, error: null, ...(scope ? { scope } : {}) };
    const accepted = reduce(sending, { type: "prompt/result", seq, result, mono: 1600 });
    assert.equal(entry(accepted, seq).ruleScope, expected, String(scope));
  }
});

test("a refusal keeps the prompt open only when answering again can help", () => {
  // invalid_request is refused before the prompt book: the question still waits at the service.
  const keeps = ["stale_policy", "elevation_required", "unauthorized", "policy_refused", "store_full", "invalid_request", "rate_limited", "internal", "unavailable"];
  for (const code of IPC_ERROR_CODES) {
    const state = withPrompts();
    const seq = PROMPTS[0].prompt.seq;
    const sending = reduce(state, { type: "prompt/sending", seq, offer: 1, mono: 1500 });
    const next = reduce(sending, { type: "prompt/result", seq, result: { type: "error", request: 1, error: { code } }, mono: 1600 });
    const item = entry(next, seq);
    assert.equal(errorKeepsPrompt(code), keeps.includes(code), code);
    if (keeps.includes(code)) {
      assert.equal(item.phase, "idle", code);
      assert.equal(item.notice, code);
      assert.equal(item.chosen, null);
    } else {
      assert.equal(item.phase, "closed", code);
      assert.equal(item.error, code);
    }
  }
  // no reply and a failure on the page's side keep the prompt
  const state = withPrompts();
  const seq = PROMPTS[0].prompt.seq;
  assert.equal(entry(reduce(state, { type: "prompt/no_reply", seq, mono: 1700 }), seq).notice, "no_reply");
  assert.equal(entry(reduce(state, { type: "prompt/notice", seq, code: "not_connected", mono: 1700 }), seq).phase, "idle");
});

test("a new prompt for the same record replaces the old one in place", () => {
  const state = withPrompts();
  const replacement = { type: "prompt", prompt: { ...PROMPTS[1].prompt, nonce: "n1-replaced", policy_version: 19 } };
  const next = msg(state, replacement, 1800);
  assert.equal(next.prompts.length, state.prompts.length);
  assert.equal(next.prompts[1].prompt.nonce, "n1-replaced");
  assert.equal(next.policyVersion, 19);
});

test("an answer to a replaced prompt (same seq, old nonce) does not touch the new one", () => {
  const state = withPrompts();
  const old = PROMPTS[1].prompt;
  const sending = reduce(state, { type: "prompt/sending", seq: old.seq, nonce: old.nonce, offer: 0, mono: 1500 });
  assert.equal(entry(sending, old.seq).phase, "sending");
  // the service replaces the prompt while the answer is in flight
  const replaced = msg(sending, { type: "prompt", prompt: { ...old, nonce: "n2-new" } }, 1550);
  assert.equal(entry(replaced, old.seq).phase, "idle", "the new prompt starts unanswered");
  // the reply to the OLD nonce arrives: an "expired" refusal must not close the new prompt
  const late = reduce(replaced, { type: "prompt/result", seq: old.seq, nonce: old.nonce, result: { type: "error", request: 1, error: { code: "replay" } }, mono: 1600 });
  assert.equal(entry(late, old.seq).phase, "idle");
  assert.equal(entry(late, old.seq).prompt.nonce, "n2-new");
  assert.equal(entry(reduce(replaced, { type: "prompt/expire", seq: old.seq, nonce: old.nonce, mono: 1700 }), old.seq).phase, "idle");
  // with the matching nonce the action applies
  assert.equal(entry(reduce(replaced, { type: "prompt/expire", seq: old.seq, nonce: "n2-new", mono: 1700 }), old.seq).phase, "expired");
});

test("a removal timed for an answered prompt does not take away the prompt that replaced it", () => {
  const state = withPrompts();
  const old = PROMPTS[1].prompt;
  const replaced = msg(state, { type: "prompt", prompt: { ...old, nonce: "n3-new" } }, 1550);
  // the timer of the old (answered) card fires after the service put a new question in its place
  const stale = reduce(replaced, { type: "prompt/remove", seq: old.seq, nonce: old.nonce });
  assert.equal(stale, replaced, "nothing changes");
  assert.equal(entry(stale, old.seq).prompt.nonce, "n3-new");
  // with the current nonce, or without one (the person dismissed the card), it goes
  assert.equal(entry(reduce(replaced, { type: "prompt/remove", seq: old.seq, nonce: "n3-new" }), old.seq), undefined);
  assert.equal(entry(reduce(replaced, { type: "prompt/remove", seq: old.seq }), old.seq), undefined);
  assert.equal(reduce(replaced, { type: "prompt/remove", seq: 999_999_999 }), replaced, "an unknown seq changes nothing");
});

test("scan events off: spans from the wfp_inbound state changes, closed by the next change, open while the heartbeat says so", async () => {
  const { scanEventsOffResolver, SCAN_EVENTS_OFF } = await import("../js/store.js");
  const change = (seq, utc, to, reason, source = "wfp_inbound") => ({
    seq, at: { utc_ms: utc, mono_ns: "1" },
    body: { type: "observation", observation: { source: "service", evidence: "observed", kind: { type: "source_state_changed", source, from: "working", to, reason } } },
  });
  const sources = (reason, since) => ({ sources: [{ source: "wfp_inbound", state: reason ? "partial" : "working", since_utc_ms: since, reason }] });
  const MINUTE = 60_000;
  // off from minute 10 to minute 20, then working
  const closed = scanEventsOffResolver([change(1, 10 * MINUTE, "partial", SCAN_EVENTS_OFF), change(2, 20 * MINUTE, "working", null)], sources(null, 20 * MINUTE));
  assert.equal(closed(11 * MINUTE, 12 * MINUTE), true);
  assert.equal(closed(5 * MINUTE, 6 * MINUTE), false);
  assert.equal(closed(21 * MINUTE, 22 * MINUTE), false);
  assert.equal(closed(9 * MINUTE, 10 * MINUTE), false, "a span touching the start is outside");
  // the heartbeat still says off: open to now, from the change or from `since` when no change is loaded
  const open = scanEventsOffResolver([change(3, 30 * MINUTE, "partial", SCAN_EVENTS_OFF)], sources(SCAN_EVENTS_OFF, 30 * MINUTE));
  assert.equal(open(40 * MINUTE, 41 * MINUTE), true);
  assert.equal(open(29 * MINUTE, 30 * MINUTE), false);
  const fromBeat = scanEventsOffResolver([], sources(SCAN_EVENTS_OFF, 50 * MINUTE));
  assert.equal(fromBeat(49 * MINUTE, 50 * MINUTE), false);
  assert.equal(fromBeat(50 * MINUTE, 51 * MINUTE), true);
  // another source's change, or another reason, says nothing about scan events
  const other = scanEventsOffResolver([change(4, 10 * MINUTE, "partial", SCAN_EVENTS_OFF, "wfp"), change(5, 10 * MINUTE, "partial", "etw.lost_events")], null);
  assert.equal(other(11 * MINUTE, 12 * MINUTE), false);
});

test("the answer deadline is measured on the monotonic clock against the service's clock", () => {
  // The computer's clock is 10 minutes ahead of the service: the deadline must not shrink by 10 minutes.
  let state = reduce(initialState(), { type: "transport", kind: "demo", scene: "busy" });
  state = reduce(state, { type: "envelope", env: { t: "link", state: "connected", detail: null }, mono: 900, utc: UTC + 600_000 });
  state = reduce(state, { type: "envelope", env: { t: "msg", message: WELCOME }, mono: 1000, utc: UTC + 600_000 });
  const prompt = PROMPTS[0].prompt;
  state = reduce(state, { type: "envelope", env: { t: "msg", message: PROMPTS[0] }, mono: 2000, utc: UTC + 601_000 });
  const item = entry(state, prompt.seq);
  // service "now" at mono 2000 is heartbeat.utc_ms + 1000
  assert.equal(item.deadlineMono, 2000 + (prompt.expires_utc_ms - (UTC + 1000)));
  assert.ok(item.deadlineMono - 2000 > 60_000, "minutes left, not zero");
});

test("a newer heartbeat brings the deadline of an open question closer, never further", () => {
  // A page loaded later: the host replays its cached welcome, 80 s old, then the open prompt.
  let state = reduce(initialState(), { type: "transport", kind: "demo", scene: "busy" });
  state = reduce(state, { type: "envelope", env: { t: "link", state: "connected", detail: null }, mono: 1000, utc: UTC + 80_000 });
  state = reduce(state, { type: "envelope", env: { t: "msg", message: WELCOME }, mono: 1000, utc: UTC + 80_000 });
  // the service asked at UTC + 60 s, for 120 s
  const prompt = { ...PROMPTS[0].prompt, expires_utc_ms: UTC + 60_000 + 120_000 };
  state = reduce(state, { type: "envelope", env: { t: "msg", message: { ...PROMPTS[0], prompt } }, mono: 1000, utc: UTC + 80_000 });
  // measured against the old welcome the question looks 180 s long
  assert.equal(entry(state, prompt.seq).deadlineMono - 1000, 180_000);
  // the newest heartbeat (the host replays it after the welcome; or the next pushed one) corrects it
  const hb = { ...HEARTBEAT, beat: HEARTBEAT.beat + 80, utc_ms: UTC + 81_000 };
  state = reduce(state, { type: "envelope", env: { t: "msg", message: { type: "heartbeat", heartbeat: hb } }, mono: 2000, utc: UTC + 81_000 });
  assert.equal(state.heartbeat.utc_ms, hb.utc_ms);
  const remaining = entry(state, prompt.seq).deadlineMono - 2000;
  assert.ok(remaining <= 120_000, `remaining ${remaining} ms exceeds the 120 s the service gives`);
  assert.equal(remaining, prompt.expires_utc_ms - hb.utc_ms);
  // an older reading never pushes it away again (a status reply from the same service, an earlier clock)
  const late = { ...HEARTBEAT, beat: HEARTBEAT.beat + 81, utc_ms: UTC + 70_000 };
  state = reduce(state, { type: "envelope", env: { t: "msg", message: { type: "heartbeat", heartbeat: late } }, mono: 3000, utc: UTC + 82_000 });
  assert.equal(entry(state, prompt.seq).deadlineMono - 2000, remaining);
});

test("a heartbeat belongs to its connection: after a reconnect nothing is fresh before the new welcome", () => {
  let state = connected();
  assert.equal(statusOf(state, 1100).mode, "fresh");
  state = envelope(state, { t: "link", state: "connecting", detail: null }, 1200);
  state = envelope(state, { t: "link", state: "connected", detail: null }, 1300);
  state = envelope(state, { t: "fresh", fresh: true, reason: "ok", age_ms: 0 }, 1300);
  assert.notEqual(statusOf(state, 1400).mode, "fresh", "the old connection's heartbeat does not count");
  const pushed = msg(state, beat(1), 1400);
  assert.equal(pushed.heartbeat, state.heartbeat, "a pushed heartbeat before the new welcome is dropped");
  state = msg(state, { ...WELCOME }, 1500);
  state = envelope(state, { t: "fresh", fresh: true, reason: "ok", age_ms: 0 }, 1500);
  assert.equal(statusOf(state, 1600).mode, "fresh");
});

test("rules pages: a continuation of the same policy version is appended, a first page replaces", () => {
  const rule = (id) => ({ id });
  let state = connected();
  state = reduce(state, { type: "rules/expect", after: null });
  state = msg(state, { type: "rules", request: 1, policy_version: 7, mode: "ask", rules: [rule(1), rule(2)], more: true }, 1100);
  state = reduce(state, { type: "rules/expect", after: 2 });
  state = msg(state, { type: "rules", request: 2, policy_version: 7, mode: "ask", rules: [rule(3)], more: false }, 1200);
  assert.deepEqual(state.data.rules.rules.map((item) => item.id), [1, 2, 3]);
  assert.equal(state.data.rules.more, false);
  state = reduce(state, { type: "rules/expect", after: null });
  state = msg(state, { type: "rules", request: 3, policy_version: 8, mode: "ask", rules: [rule(5)], more: false }, 1300);
  assert.deepEqual(state.data.rules.rules.map((item) => item.id), [5], "a first page replaces");
});

// ---------------------------------------------------------------- records

test("records are unique by sequence number, newest first, capped", () => {
  const make = (seq) => ({ seq, tag: `first-${seq}` });
  const merged = mergeRecords([make(3), make(1)], [make(2), { seq: 3, tag: "again" }, make(5)]);
  assert.deepEqual(merged.map((record) => record.seq), [5, 3, 2, 1]);
  assert.equal(merged[1].tag, "first-3", "the journal is append-only: a known record is not replaced");
  const same = [make(2)];
  assert.equal(mergeRecords(same, [make(2)]), same);
  const many = Array.from({ length: MAX_RECORDS + 10 }, (_, index) => make(index));
  const capped = mergeRecords([], many);
  assert.equal(capped.length, MAX_RECORDS);
  assert.equal(capped[0].seq, MAX_RECORDS + 9);
});

test("an open question keeps its own record: asked for by number, or already loaded, it outlives the bounded list", () => {
  const prompt = PROMPTS[0].prompt;
  const record = { seq: prompt.seq, at: { utc_ms: UTC, mono_ns: "1" }, body: { type: "observation", app: null, observation: { kind: { type: "self_test", source: "wts", passed: true } } } };
  // the question arrives before its record is loaded (the popup opens after the record was pushed)
  let state = msg(connected(), { type: "prompt", prompt }, 1100);
  assert.equal(recordBySeq(state, prompt.seq), null);
  state = msg(state, { type: "events", request: 1, records: [record], more: true }, 1200);
  assert.equal(recordBySeq(state, prompt.seq), record);
  // a busy journal pushes MAX_RECORDS newer records: the list lets it go, the question keeps it
  const newer = Array.from({ length: MAX_RECORDS }, (_, index) => ({ ...record, seq: prompt.seq + 1 + index }));
  state = msg(state, { type: "events", request: 2, records: newer, more: false }, 1300);
  assert.ok(!state.records.some((item) => item.seq === prompt.seq), "out of the bounded list");
  assert.equal(recordBySeq(state, prompt.seq), record, "still known to the card");
  // a question whose record is already loaded takes it at once
  const loaded = msg(msg(connected(), { type: "event", record }, 1100), { type: "prompt", prompt }, 1200);
  assert.equal(loaded.prompts[0].record, record);
});
