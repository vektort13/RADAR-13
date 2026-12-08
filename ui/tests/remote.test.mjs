// RADAR-13 · view 04 «Удалённый доступ и сеть»: the pure decisions of remote-model.js.
//
// Rule b: «нет удалённых подключений» is said only when it is known — a fresh
// status, a working WTS source and a sessions reply no older than the newest
// session record. Rule e: time without observation is a gap. Rule f: the network
// block follows the enforcement the heartbeat reports. The port sweep is a
// suspicion counted over the loaded inbound attempts (detector A of scan.rs).
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  attemptOf, canonicalRemote, gapSpans, groupAttempts, groupSessions, isServicesSession, mergeSpans, networkModel, normalizeSession, personSessions, portSweeps,
  REMOTE_SOURCES, sessionLanes, sessionsAreCurrent, sessionsOf, sessionStatement, sortSessions, SWEEP_DISTINCT_PORTS, SWEEP_REALERT_MS,
  SWEEP_WINDOW_MS,
} from "../js/views/remote-model.js";
import { SOURCE_STARTUP_MS } from "../js/model.js";

const MIN = 60_000;
const NOW = Date.UTC(2026, 11, 6, 14, 13, 2);
const FROM = NOW - 60 * MIN;

const FRESH = { fresh: true, ageMs: 400 };
const STALE = { fresh: false, ageMs: 9_000 };

function heartbeat({ wts = "working", wfp = "working", journal = "working", net = "prevent_before" } = {}) {
  const sources = [];
  if (wts) sources.push({ source: "wts", state: wts, since_utc_ms: NOW - 5 * MIN, reason: wts === "working" ? null : "selftest.overdue" });
  if (wfp) sources.push({ source: "wfp", state: wfp, since_utc_ms: NOW - 50 * MIN, reason: null });
  if (journal) sources.push({ source: "journal", state: journal, since_utc_ms: NOW - 50 * MIN, reason: null });
  return {
    utc_ms: NOW - 400,
    sources,
    capabilities: [
      { capability: "net", enforcement: net, sources: net === "none" ? [] : ["wfp"] },
      { capability: "remote", enforcement: "observe", sources: ["wts"] },
    ],
  };
}

const sessionRecord = (seq, atUtcMs, session, state, remote = true) => ({
  seq, at: { utc_ms: atUtcMs },
  body: { type: "observation", observation: { kind: { type: "session_changed", session, state, remote } } },
});

const reply = (...sessions) => ({ type: "sessions", request: 1, sessions });
const raw = (session, state, remote, extra = {}) => ({
  session, state, remote, station: null, user: null, client_name: null, client_address: null, ...extra,
});

test("session groups fold service/listener rows without hiding active or connected sessions", () => {
  const sessions = sessionsOf(reply(raw(0, "disconnected", false), raw(1, "active", false), raw(2, "disconnected", true),
    raw(3, "active", true), raw(65536, "listening", true)));
  const groups = groupSessions(sessions);
  assert.deepEqual(groups.people.map((session) => session.session), [3, 2, 1]);
  assert.deepEqual(groups.system.map((session) => session.session), [0, 65536]);
  const unusual = groupSessions(sessionsOf(reply(raw(0, "active", false), raw(65536, "connected", true))));
  assert.equal(unusual.system.length, 0, "a session labelled active or connected must stay visible regardless of its id");
  assert.equal(unusual.people.length, 2);
  assert.deepEqual(groupSessions(null), { people: [], system: [] });
});

// ---------------------------------------------------------------- sessions

test("normalizeSession checks every field; unknown states become 'other', empty strings null", () => {
  assert.equal(normalizeSession(null), null);
  assert.equal(normalizeSession({ session: -1, state: "active" }), null);
  assert.equal(normalizeSession({ session: 1.5, state: "active" }), null);
  assert.deepEqual(normalizeSession(raw(3, "shadowing", "yes", { station: "", user: "user", client_address: "203.0.113.9" })), {
    session: 3, state: "other", remote: false, station: null, user: "user", clientName: null, clientAddress: "203.0.113.9",
  });
});

test("sessions are sorted: active remote, other remote, local, listeners last", () => {
  const sorted = sortSessions(sessionsOf(reply(
    raw(65536, "listening", true), raw(1, "active", false), raw(2, "disconnected", true), raw(3, "active", true),
  )));
  assert.deepEqual(sorted.map((session) => session.session), [3, 2, 1, 65536]);
  assert.equal(sessionsOf(null), null);
  assert.equal(sessionsOf({ type: "sessions" }), null);
});

test("the services session (0) and a listener are not counted as sessions a person is in", () => {
  const sessions = sessionsOf(reply(raw(0, "disconnected", false), raw(1, "active", false), raw(2, "disconnected", false), raw(65536, "listening", true)));
  assert.equal(isServicesSession(sessions.find((session) => session.session === 0)), true);
  assert.equal(isServicesSession(sessions.find((session) => session.session === 1)), false);
  assert.deepEqual(personSessions(sessions).map((session) => session.session).sort((a, b) => a - b), [1, 2]);
  assert.deepEqual(personSessions(null), []);
});

test("the band of view 04 counts every source the view depends on, the inbound drops included", () => {
  assert.deepEqual([...REMOTE_SOURCES], ["wts", "wfp", "wfp_inbound", "journal"]);
});

test("'no remote connections' needs a fresh status, a working WTS source and a current reply", () => {
  const records = [];
  const input = { status: FRESH, heartbeat: heartbeat(), reply: reply(raw(1, "active", false)), replyAtUtcMs: NOW - 1000, load: "done", records };
  const none = sessionStatement(input);
  assert.equal(none.kind, "none");
  assert.equal(none.active, 0);
  assert.ok(sessionsAreCurrent(none));

  // a stale status: unknown, whatever the reply says
  const stale = sessionStatement({ ...input, status: STALE });
  assert.equal(stale.kind, "unknown_status");
  assert.equal(stale.active, null);
  assert.equal(stale.lastKnownActive, 0, "the last reply is carried, worded as old");
  assert.ok(!sessionsAreCurrent(stale));

  // WTS stale, unavailable, or not reported at all: unknown
  for (const wts of ["stale", "unavailable", "partial", null]) {
    const result = sessionStatement({ ...input, heartbeat: heartbeat({ wts }) });
    assert.equal(result.kind, "unknown_source", `wts ${wts}`);
    assert.ok(!sessionsAreCurrent(result));
  }
});

test("without a reply the statement is loading or failed, never 'none'", () => {
  const input = { status: FRESH, heartbeat: heartbeat(), reply: null, replyAtUtcMs: null, load: "loading", records: [] };
  assert.equal(sessionStatement(input).kind, "loading");
  assert.equal(sessionStatement({ ...input, load: "failed" }).kind, "failed");
});

test("a session record newer than the reply makes the reply outdated", () => {
  const records = [sessionRecord(10, NOW - 2000, 2, "active")];
  const result = sessionStatement({
    status: FRESH, heartbeat: heartbeat(), reply: reply(raw(1, "active", false)), replyAtUtcMs: NOW - 5000, load: "done", records,
  });
  assert.equal(result.kind, "outdated");
  assert.equal(result.newerRecordUtcMs, NOW - 2000);
  assert.ok(!sessionsAreCurrent(result));
});

test("an active remote session is 'active'; a listener alone is not a connection", () => {
  const base = { status: FRESH, heartbeat: heartbeat(), replyAtUtcMs: NOW - 1000, load: "done", records: [] };
  const active = sessionStatement({ ...base, reply: reply(raw(3, "active", true), raw(65536, "listening", true)) });
  assert.equal(active.kind, "active");
  assert.equal(active.active, 1);
  assert.equal(active.listening, true);
  const listening = sessionStatement({ ...base, reply: reply(raw(1, "active", false), raw(65536, "listening", true)) });
  assert.equal(listening.kind, "none");
  assert.equal(listening.listening, true);
  // remote but disconnected is not an active connection
  const disconnected = sessionStatement({ ...base, reply: reply(raw(2, "disconnected", true)) });
  assert.equal(disconnected.kind, "none");
});

// ---------------------------------------------------------------- the hour per session

test("session lanes: segments from the records, the last one unconfirmed when the reply disagrees", () => {
  const records = [ // newest first, as the store keeps them
    sessionRecord(12, NOW - 41 * MIN, 2, "disconnected"),
    sessionRecord(11, NOW - 51 * MIN, 2, "active"),
    sessionRecord(9, NOW - 70 * MIN, 5, "active"), // before the window: carried to its start
    sessionRecord(8, NOW - 30 * MIN, 1, "active", false), // local: no lane
  ];
  const sessions = sessionsOf(reply(raw(2, "active", true), raw(5, "active", true)));
  const lanes = sessionLanes({ records, sessions, fromUtcMs: FROM, nowUtcMs: NOW });
  assert.deepEqual(lanes.map((lane) => lane.session), [5, 2], "active now first");
  const two = lanes.find((lane) => lane.session === 2);
  assert.deepEqual(two.segments, [
    { fromUtcMs: NOW - 51 * MIN, toUtcMs: NOW - 41 * MIN, state: "active", confirmed: true },
    { fromUtcMs: NOW - 41 * MIN, toUtcMs: NOW, state: "disconnected", confirmed: false },
  ]);
  assert.deepEqual(two.changes.map((change) => change.seq), [11, 12]);
  const five = lanes.find((lane) => lane.session === 5);
  assert.deepEqual(five.segments, [{ fromUtcMs: FROM, toUtcMs: NOW, state: "active", confirmed: true }]);
  assert.deepEqual(five.changes, [], "a carried state is not a change inside the window");
});

test("session lanes: a remote session known only from the reply gets an empty lane; listeners get none", () => {
  const sessions = sessionsOf(reply(raw(7, "active", true), raw(65536, "listening", true)));
  const lanes = sessionLanes({ records: [], sessions, fromUtcMs: FROM, nowUtcMs: NOW });
  assert.equal(lanes.length, 1);
  assert.equal(lanes[0].session, 7);
  assert.deepEqual(lanes[0].segments, [{ fromUtcMs: NOW, toUtcMs: NOW, state: "active", confirmed: true }]);
});

// ---------------------------------------------------------------- gaps

test("gap spans: coverage spans and current states, clipped to the window", () => {
  const activity = { coverage: [
    { source: "wts", from_utc_ms: FROM - 5 * MIN, to_utc_ms: FROM + 5 * MIN, state: "unavailable" },
    { source: "win32k_keyboard", from_utc_ms: FROM, to_utc_ms: NOW, state: "unavailable" }, // not this view's source
    { source: "journal", from_utc_ms: FROM + 10 * MIN, to_utc_ms: FROM + 12 * MIN, state: "partial" },
  ] };
  const spans = gapSpans({ activity, heartbeat: heartbeat({ wts: "stale" }), status: FRESH, nowUtcMs: NOW, fromUtcMs: FROM, sources: ["wts", "journal"] });
  assert.deepEqual(spans.map((span) => [span.source, span.kind, span.fromUtcMs - FROM, span.toUtcMs - FROM]), [
    ["wts", "hard", 0, 5 * MIN],
    ["journal", "partial", 10 * MIN, 12 * MIN],
    ["wts", "soft", 55 * MIN, 60 * MIN],
  ]);
});

test("gap spans: since dates the state, not the reason: a quiet partial is narrowed only from the knowledge horizon", () => {
  const beat = heartbeat();
  const wts = beat.sources.find((entry) => entry.source === "wts");
  Object.assign(wts, { state: "partial", reason: "wfp.scan_events_off", since_utc_ms: FROM + 10 * MIN });
  const other = { seq: 4, at: { utc_ms: FROM + 40 * MIN }, body: { type: "observation", observation: { kind: { type: "self_test", source: "journal", passed: true } } } };
  const spans = gapSpans({ activity: null, heartbeat: beat, status: FRESH, nowUtcMs: NOW, fromUtcMs: FROM, sources: ["wts"], records: [other] });
  assert.deepEqual(spans.map((span) => [span.kind, span.fromUtcMs - FROM, span.toUtcMs - FROM]), [
    ["partial", 10 * MIN, 40 * MIN], ["narrowed", 40 * MIN, 60 * MIN],
  ]);
  const blind = gapSpans({ activity: null, heartbeat: beat, status: FRESH, nowUtcMs: NOW, fromUtcMs: FROM, sources: ["wts"], records: [] });
  assert.deepEqual(blind.map((span) => span.kind), ["partial"]);
});

test("gap spans: a source the heartbeat does not report is a hard gap for the whole window", () => {
  const spans = gapSpans({ activity: null, heartbeat: heartbeat({ wts: null }), status: FRESH, nowUtcMs: NOW, fromUtcMs: FROM, sources: ["wts"] });
  assert.deepEqual(spans.map((span) => [span.kind, span.fromUtcMs, span.toUtcMs]), [["hard", FROM, NOW]]);
});

test("gap spans: not fresh, everything after the last confirmation is unknown", () => {
  const spans = gapSpans({ activity: null, heartbeat: heartbeat(), status: STALE, nowUtcMs: NOW, fromUtcMs: FROM, sources: ["wts"] });
  assert.deepEqual(spans.map((span) => [span.kind, span.fromUtcMs, span.toUtcMs]), [["unknown", NOW - 9_000, NOW]]);
});

test("gap spans (model v5): the service's own time replaces what the sources say about it", () => {
  const start = FROM + 5 * MIN;
  const down = { from_utc_ms: FROM + 20 * MIN, to_utc_ms: FROM + 24 * MIN, clean: true, reason: "service.stop_scm" };
  const activity = {
    journal_start: { seq: 1, utc_ms: start },
    downtime: [down],
    coverage: [
      { source: "wts", from_utc_ms: FROM, to_utc_ms: start, state: "unavailable" },
      { source: "wts", from_utc_ms: down.from_utc_ms, to_utc_ms: down.to_utc_ms + MIN, state: "unavailable" },
    ],
  };
  const spans = gapSpans({ activity, heartbeat: heartbeat(), status: FRESH, nowUtcMs: NOW, fromUtcMs: FROM, sources: ["wts"] });
  assert.deepEqual(spans.map((span) => [span.source, span.kind, span.fromUtcMs - FROM, span.toUtcMs - FROM]), [
    ["service", "before", 0, 5 * MIN],
    ["service", "stopped", 20 * MIN, 24 * MIN],
    ["wts", "hard", 24 * MIN, 25 * MIN], // the part after the restart is the source's own
  ]);
  const stopped = spans.find((span) => span.kind === "stopped");
  assert.equal(stopped.stop.clean, true);
  assert.equal(stopped.stop.reason, "service.stop_scm");
  assert.equal(spans[0].stop, null, "the time before the journal is no downtime");
  // an unclean end is a hard gap, with its reason kept for the readout
  const crash = gapSpans({ activity: { ...activity, downtime: [{ ...down, clean: false, reason: "service.unclean_stop" }] },
    heartbeat: heartbeat(), status: FRESH, nowUtcMs: NOW, fromUtcMs: FROM, sources: ["wts"] });
  const hard = crash.find((span) => span.source === "service" && span.kind === "hard");
  assert.equal(hard.stop.reason, "service.unclean_stop");
  // in the merged runs a stop is worse than "before" and lighter than any problem
  assert.deepEqual(mergeSpans([
    { fromUtcMs: 0, toUtcMs: 10, kind: "before" }, { fromUtcMs: 5, toUtcMs: 20, kind: "stopped" }, { fromUtcMs: 15, toUtcMs: 25, kind: "soft" },
  ]).map((run) => [run.kind, run.fromUtcMs, run.toUtcMs]), [["before", 0, 5], ["stopped", 5, 15], ["soft", 15, 25]]);
});

test("gap spans: the seconds a source takes to come up after a clean restart are the tail of the stop", () => {
  const down = { from_utc_ms: FROM + 20 * MIN, to_utc_ms: FROM + 24 * MIN, clean: true, reason: "service.stop_requested" };
  // measured live: the sources subscribe 4 to 8 s after the service start record
  const coverage = [{ source: "wts", from_utc_ms: down.from_utc_ms, to_utc_ms: down.to_utc_ms + 8_000, state: "unavailable" }];
  const spans = gapSpans({ activity: { downtime: [down], coverage }, heartbeat: heartbeat(), status: FRESH, nowUtcMs: NOW, fromUtcMs: FROM, sources: ["wts"] });
  assert.deepEqual(spans.map((span) => [span.source, span.kind, span.fromUtcMs - FROM, span.toUtcMs - FROM]), [
    ["service", "stopped", 20 * MIN, 24 * MIN],
    ["service", "stopped", 24 * MIN, 24 * MIN + 8_000],
  ]);
  assert.equal(spans[1].stop.reason, "service.stop_requested", "the readout names the stop");
  assert.deepEqual(mergeSpans(spans).map((run) => run.kind), ["stopped"], "one quiet band, no red seconds");
  // after an unclean end, or a source still down past the start-up time, the seconds stay the source's own problem
  const crash = gapSpans({ activity: { downtime: [{ ...down, clean: false, reason: "service.unclean_stop" }], coverage },
    heartbeat: heartbeat(), status: FRESH, nowUtcMs: NOW, fromUtcMs: FROM, sources: ["wts"] });
  assert.deepEqual(crash.filter((span) => span.source === "wts").map((span) => span.kind), ["hard"]);
  const slow = gapSpans({ activity: { downtime: [down], coverage: [{ ...coverage[0], to_utc_ms: down.to_utc_ms + SOURCE_STARTUP_MS + 1 }] },
    heartbeat: heartbeat(), status: FRESH, nowUtcMs: NOW, fromUtcMs: FROM, sources: ["wts"] });
  assert.deepEqual(slow.filter((span) => span.source === "wts").map((span) => span.kind), ["hard"]);
});

test("a sessions reply cut to fit a frame (Sessions.more) is marked truncated; its count is a lower bound", () => {
  const base = { status: FRESH, heartbeat: heartbeat(), replyAtUtcMs: NOW - 1000, load: "done", records: [] };
  const cut = sessionStatement({ ...base, reply: { ...reply(raw(3, "active", true)), more: true } });
  assert.equal(cut.truncated, true);
  assert.equal(cut.kind, "active");
  assert.equal(cut.active, 1);
  assert.equal(sessionStatement({ ...base, reply: reply(raw(3, "active", true)) }).truncated, false, "an older service never sets it");
  assert.equal(sessionStatement({ ...base, reply: null, load: "loading" }).truncated, false, "no reply, nothing truncated");
});

test("mergeSpans: overlapping spans become runs, the worse kind wins", () => {
  const runs = mergeSpans([
    { fromUtcMs: 0, toUtcMs: 10, kind: "soft" },
    { fromUtcMs: 5, toUtcMs: 15, kind: "hard" },
    { fromUtcMs: 12, toUtcMs: 20, kind: "unknown" },
    { fromUtcMs: 30, toUtcMs: 40, kind: "soft" },
  ]);
  assert.deepEqual(runs, [
    { fromUtcMs: 0, toUtcMs: 5, kind: "soft" },
    { fromUtcMs: 5, toUtcMs: 12, kind: "hard" },
    { fromUtcMs: 12, toUtcMs: 20, kind: "unknown" },
    { fromUtcMs: 30, toUtcMs: 40, kind: "soft" },
  ]);
  assert.deepEqual(mergeSpans([]), []);
});

// ---------------------------------------------------------------- network

const attemptRecord = (seq, atUtcMs, kind, app = null) => ({
  seq, at: { utc_ms: atUtcMs },
  body: { type: "observation", app, observation: { kind: {
    type: "network_attempt", direction: "outbound", protocol: 6, remote_address: "203.0.113.24", remote_port: 443, local_port: 50000,
    blocked: true, existing_connection: false, process: { pid: 4321 }, image: "C:\\Users\\user\\AppData\\Local\\Notes\\Notes.exe", ...kind,
  } } },
});

test("attemptOf: outcome, protocol name, ports; other records are not attempts", () => {
  const blocked = attemptOf(attemptRecord(1, NOW, {}));
  assert.equal(blocked.outcome, "blocked");
  assert.equal(blocked.protocol, "TCP");
  assert.equal(blocked.remotePort, 443);
  assert.equal(blocked.processKnown, true);
  assert.equal(attemptOf(attemptRecord(2, NOW, { existing_connection: true })).outcome, "cut");
  assert.equal(attemptOf(attemptRecord(3, NOW, { blocked: false, process: null })).outcome, "allowed");
  assert.equal(attemptOf(attemptRecord(3, NOW, { blocked: false, process: null })).processKnown, false);
  assert.equal(attemptOf(attemptRecord(4, NOW, { protocol: 132, remote_port: 70000 })).protocol, "132");
  assert.equal(attemptOf(attemptRecord(4, NOW, { protocol: 132, remote_port: 70000 })).remotePort, null);
  assert.equal(attemptOf(sessionRecord(5, NOW, 2, "active")), null);
});

test("groupAttempts: by application identity, else by the file path case-insensitively; newest first", () => {
  const notes = { key: "notes-key", path: "C:\\Users\\user\\AppData\\Local\\Notes\\Notes.exe" };
  const groups = groupAttempts([
    attemptRecord(1, NOW - 3 * MIN, {}, notes),
    attemptRecord(2, NOW - 2 * MIN, { existing_connection: true }, notes),
    attemptRecord(3, NOW - 10 * MIN, { image: "C:\\Tools\\Pastel.EXE" }),
    attemptRecord(4, NOW - 1 * MIN, { image: "c:\\tools\\pastel.exe", blocked: false }),
    sessionRecord(5, NOW, 2, "active"),
  ]);
  assert.deepEqual(groups.map((group) => group.key), ["image:c:\\tools\\pastel.exe", "app:notes-key"]);
  const [pastel, notesGroup] = groups;
  assert.deepEqual(pastel.attempts.map((attempt) => attempt.seq), [4, 3]);
  assert.deepEqual(pastel.counts, { blocked: 1, cut: 0, allowed: 1, inbound: 0, outbound: 2, unknown: 0 });
  assert.equal(notesGroup.name, "Notes.exe");
  assert.deepEqual(notesGroup.counts, { blocked: 1, cut: 1, allowed: 0, inbound: 0, outbound: 2, unknown: 0 });
});

test("a direction the service did not report is unknown, never counted as outbound", async () => {
  const { directionOf } = await import("../js/views/remote-model.js");
  assert.equal(directionOf("inbound"), "inbound");
  assert.equal(directionOf("outbound"), "outbound");
  assert.equal(directionOf(null), "unknown");
  assert.equal(directionOf(undefined), "unknown");
  assert.equal(directionOf("sideways"), "unknown");
  const [group] = groupAttempts([
    attemptRecord(1, NOW - 2 * MIN, { direction: null, remote_address: null }),
    attemptRecord(2, NOW - 1 * MIN, { direction: "inbound" }),
  ]);
  assert.deepEqual(group.counts, { blocked: 2, cut: 0, allowed: 0, inbound: 1, outbound: 0, unknown: 1 });
});

test("networkModel follows the heartbeat: net 'none' is not active, whatever the journal holds", () => {
  const records = [attemptRecord(1, NOW, {})];
  const off = networkModel({ records, heartbeat: heartbeat({ net: "none" }) });
  assert.equal(off.enforcement, "none");
  assert.equal(off.active, false);
  const none = networkModel({ records, heartbeat: null });
  assert.equal(none.active, false, "no heartbeat: nothing is claimed");
  const on = networkModel({ records, heartbeat: heartbeat() });
  assert.equal(on.active, true);
  assert.equal(on.enforcement, "prevent_before");
  assert.deepEqual(on.sources, ["wfp"]);
  assert.deepEqual(on.totals, { attempts: 1, blocked: 1, cut: 0, allowed: 0, apps: 1 });
});

// ---------------------------------------------------------------- port sweeps

test("canonicalRemote: mapped IPv4, brackets, case; loopback, multicast and garbage are ignored", () => {
  assert.equal(canonicalRemote("::ffff:203.0.113.9"), "203.0.113.9");
  assert.equal(canonicalRemote("[2001:DB8::1]"), "2001:db8::1");
  assert.equal(canonicalRemote(" 198.51.100.7 "), "198.51.100.7");
  for (const ignored of ["127.0.0.1", "0.0.0.0", "224.0.0.251", "255.255.255.255", "::1", "::", "ff02::1", "300.1.1.1", "example.net", "203.0.113.9\u202E", null]) {
    assert.equal(canonicalRemote(ignored), null, String(ignored));
  }
});

const inbound = (seq, atUtcMs, localPort, remote = "203.0.113.9", protocolNumber = 6) => ({
  seq, atUtcMs, direction: "inbound", protocol: protocolNumber === 6 ? "TCP" : "UDP", protocolNumber,
  remoteAddress: remote, remotePort: 40000 + seq, localPort, outcome: "blocked", processKnown: false, record: null,
});

test("portSweeps: the threshold counts distinct (protocol, port) pairs within the window", () => {
  const below = Array.from({ length: SWEEP_DISTINCT_PORTS - 1 }, (_, index) => inbound(index + 1, NOW + index * 1000, 1000 + index));
  assert.deepEqual(portSweeps(below), []);
  // the same port again does not count twice
  assert.deepEqual(portSweeps([...below, inbound(99, NOW + 20_000, 1000)]), []);
  // the fifteenth distinct pair completes the count
  const sweep = portSweeps([...below, inbound(100, NOW + 20_000, 2000, "203.0.113.9", 17)]);
  assert.equal(sweep.length, 1);
  assert.equal(sweep[0].remote, "203.0.113.9");
  assert.equal(sweep[0].ports, SWEEP_DISTINCT_PORTS);
  assert.equal(sweep[0].windowMs, 20_000);
  assert.deepEqual(sweep[0].protocols, ["TCP", "UDP"]);
  assert.equal(sweep[0].seqs[0], 100);
});

test("portSweeps: attempts older than the window do not count", () => {
  const spread = Array.from({ length: SWEEP_DISTINCT_PORTS }, (_, index) => inbound(index + 1, NOW + index * (SWEEP_WINDOW_MS / 10), 1000 + index));
  assert.deepEqual(portSweeps(spread), []);
});

test("portSweeps: one alert per remote per hold-off; outbound attempts and other remotes are separate", () => {
  const burst = (start, base) => Array.from({ length: SWEEP_DISTINCT_PORTS }, (_, index) => inbound(base + index, start + index * 100, 1000 + index));
  const first = burst(NOW, 1);
  const again = burst(NOW + 5 * MIN, 100).map((attempt) => ({ ...attempt, localPort: attempt.localPort + 100 }));
  const later = burst(NOW + SWEEP_REALERT_MS + MIN, 200).map((attempt) => ({ ...attempt, localPort: attempt.localPort + 200 }));
  const sweeps = portSweeps([...later, ...again, ...first]);
  assert.equal(sweeps.length, 2, "the burst inside the hold-off does not alert again");
  assert.ok(sweeps[0].atUtcMs > sweeps[1].atUtcMs, "newest first");

  const outbound = first.map((attempt) => ({ ...attempt, direction: "outbound" }));
  assert.deepEqual(portSweeps(outbound), [], "only inbound attempts are counted");
  const split = first.map((attempt, index) => ({ ...attempt, remoteAddress: index % 2 ? "198.51.100.1" : "198.51.100.2" }));
  assert.deepEqual(portSweeps(split), [], "ports of different remotes are not added together");
  const noPort = first.map((attempt) => ({ ...attempt, localPort: null }));
  assert.deepEqual(portSweeps(noPort), [], "an attempt without a local port cannot be counted");
});

// ---------------------------------------------------------------- inbound drops (model v4)

const inboundBeat = (state, reason = null) => ({
  ...heartbeat(),
  sources: [...heartbeat().sources, { source: "wfp_inbound", state, since_utc_ms: NOW - 30 * MIN, reason }],
});

test("scan events: the source state comes first — off only for the partial source whose missing part is the scan events", async () => {
  const { scanEventsState } = await import("../js/views/remote-model.js");
  assert.equal(scanEventsState(inboundBeat("working"), FRESH).state, "on");
  assert.equal(scanEventsState(inboundBeat("partial", "wfp.scan_events_off"), FRESH).state, "off");
  // an unavailable source that still carries the old reason does not observe at all: down, never «off»
  assert.equal(scanEventsState(inboundBeat("unavailable", "wfp.scan_events_off"), FRESH).state, "down");
  assert.equal(scanEventsState(inboundBeat("partial", "etw.lost_events"), FRESH).state, "down");
  assert.equal(scanEventsState(inboundBeat("working"), STALE).state, "unknown", "an old status says nothing about now");
  assert.equal(scanEventsState(heartbeat(), FRESH).state, "unknown", "a service that does not report the source");
});

test("inbound model: only the scan-events setting is its setting; a saturated counter marks the minute and the hour", async () => {
  const { inboundModel, SCAN_EVENTS_SETTING } = await import("../js/views/remote-model.js");
  const { U32_MAX } = await import("../js/sentences.js");
  const minuteFrom = Math.floor(NOW / MIN) * MIN - 5 * MIN;
  const summary = (seq, from, extra = {}) => ({
    seq, at: { utc_ms: from + MIN },
    body: { type: "observation", observation: { kind: {
      type: "inbound_summary", from_utc_ms: from, to_utc_ms: from + MIN, drops: 5, remotes: 1, lan_drops: 0, internet_drops: 5,
      scan_prevention_drops: 0, firewall_drops: 5, suppressed_alerts: 0, ...extra,
    } } },
  });
  const setting = (seq, name) => ({ seq, at: { utc_ms: NOW - 10 * MIN }, body: { type: "system_setting_changed", setting: name, before: "0", after: "1", by: null } });
  const records = [
    summary(1, minuteFrom),
    summary(2, minuteFrom + MIN, { drops: U32_MAX, internet_drops: U32_MAX, firewall_drops: U32_MAX }),
    setting(3, SCAN_EVENTS_SETTING),
    setting(4, "wfp.something_else"),
  ];
  const model = inboundModel({ records, activity: null, heartbeat: inboundBeat("working"), status: FRESH, nowUtcMs: NOW });
  assert.equal(model.setting?.seq, 3, "a newer change of another setting is not this block's setting");
  const [plain, full] = [model.minutes.find((m) => m.fromUtcMs === minuteFrom), model.minutes.find((m) => m.fromUtcMs === minuteFrom + MIN)];
  assert.equal(plain.saturated, false);
  assert.equal(full.saturated, true);
  assert.equal(model.totals.saturated, true, "the hour's sum is a lower bound too");
  assert.equal(model.totals.drops, 5 + U32_MAX);
  assert.equal(model.events.state, "on");
  const none = inboundModel({ records: [setting(4, "wfp.something_else")], activity: null, heartbeat: inboundBeat("working"), status: FRESH, nowUtcMs: NOW });
  assert.equal(none.setting, null);
});

test("inbound model v4b: reply-shaped drops are a subset summed per minute and for the hour; absent means 0", async () => {
  const { inboundModel } = await import("../js/views/remote-model.js");
  const minuteFrom = Math.floor(NOW / MIN) * MIN - 5 * MIN;
  const summary = (seq, from, extra = {}) => ({
    seq, at: { utc_ms: from + MIN },
    body: { type: "observation", observation: { kind: {
      type: "inbound_summary", from_utc_ms: from, to_utc_ms: from + MIN, drops: 6, remotes: 2, lan_drops: 0, internet_drops: 6,
      scan_prevention_drops: 0, firewall_drops: 6, suppressed_alerts: 0, ...extra,
    } } },
  });
  const records = [summary(1, minuteFrom, { reply_shaped_drops: 2 }), summary(2, minuteFrom + MIN), summary(3, minuteFrom + 2 * MIN, { reply_shaped_drops: 5 })];
  const model = inboundModel({ records, activity: null, heartbeat: inboundBeat("working"), status: FRESH, nowUtcMs: NOW });
  const at = (from) => model.minutes.find((m) => m.fromUtcMs === from);
  assert.equal(at(minuteFrom).replyShaped, 2);
  assert.equal(at(minuteFrom + MIN).replyShaped, 0, "a record before model v4b has no field: 0");
  assert.equal(at(minuteFrom + 2 * MIN).replyShaped, 5);
  assert.equal(model.totals.replyShaped, 7);
  assert.equal(model.totals.drops, 18, "the subset is not added to the drops a second time");
  assert.equal(model.totals.replyShapedSaturated, false);
  // a minute whose subset counter saturated (u32::MAX): the hour's subset is a lower bound, said «не меньше»
  const { U32_MAX } = await import("../js/sentences.js");
  const full = inboundModel({
    records: [...records, summary(4, minuteFrom + 3 * MIN, { drops: U32_MAX, internet_drops: U32_MAX, firewall_drops: U32_MAX, reply_shaped_drops: U32_MAX })],
    activity: null, heartbeat: inboundBeat("working"), status: FRESH, nowUtcMs: NOW,
  });
  assert.equal(full.totals.replyShapedSaturated, true);
  assert.equal(full.totals.replyShaped, 7 + U32_MAX);
  const { readFileSync } = await import("node:fs");
  for (const locale of ["ru", "en"]) {
    const text = readFileSync(new URL(`../js/i18n/${locale}/remote.js`, import.meta.url), "utf8");
    assert.ok(text.includes("\"remote.in.reply_shaped.atleast\""), `${locale} has the lower-bound wording`);
  }
});

test("inbound model: the scan events off is a narrowed gap (cobalt), never the problem hatch; a lost-events partial is a problem partial", async () => {
  const { inboundModel } = await import("../js/views/remote-model.js");
  const since = NOW - 30 * MIN;
  const coverage = { coverage: [{ source: "wfp_inbound", from_utc_ms: FROM, to_utc_ms: NOW, state: "partial" }] };
  const changed = (seq, at, to, reason) => ({ seq, at: { utc_ms: at },
    body: { type: "observation", observation: { kind: { type: "source_state_changed", source: "wfp_inbound", from: "unavailable", to, reason } } } });
  const off = inboundModel({
    records: [changed(1, FROM - 10 * MIN, "partial", "wfp.scan_events_off")], activity: coverage,
    heartbeat: inboundBeat("partial", "wfp.scan_events_off"), status: FRESH, nowUtcMs: NOW,
  });
  assert.equal(off.events.state, "off");
  const offGaps = new Set(off.minutes.map((m) => m.gap).filter(Boolean));
  assert.deepEqual([...offGaps], ["narrowed"]);
  // the same hour, but the source lost events: a problem partial, never cobalt
  const lost = inboundModel({
    records: [changed(1, since, "partial", "etw.lost_events")], activity: coverage,
    heartbeat: inboundBeat("partial", "etw.lost_events"), status: FRESH, nowUtcMs: NOW,
  });
  assert.equal(lost.events.state, "down");
  assert.ok(!lost.minutes.some((m) => m.gap === "narrowed"));
  assert.ok(lost.minutes.some((m) => m.gap === "partial"));
  assert.ok(!lost.minutes.some((m) => m.gap === "soft"), "not the grey of a source that did not confirm");
});
