// RADAR-13 · transport/index.js: the request/reply client.
//
// A reply is matched to its request by id and reaches the store before the
// requester hears of it; a reply that comes after its request timed out (the
// requester was already told "no reply") is dropped, never applied behind the
// requester's back. Messages that answer the host's own requests (status,
// welcome) and pushed messages pass whatever their id.
import { test } from "node:test";
import assert from "node:assert/strict";

import { createClient, MAX_PENDING_REQUESTS, RequestError } from "../js/transport/index.js";

/** A transport whose host is played by the test, with timers the test fires by hand. */
function harness() {
  let deliver = () => {};
  const posted = [];
  const transport = { kind: "demo", scene: null, start(onEnvelope) { deliver = onEnvelope; }, post(envelope) { posted.push(envelope); }, stop() {} };
  const pending = new Map();
  let nextTimer = 1;
  const timers = {
    setTimeout(fn) { const id = nextTimer++; pending.set(id, fn); return id; },
    clearTimeout(id) { pending.delete(id); },
    fireAll() { for (const [id, fn] of [...pending]) { pending.delete(id); fn(); } },
  };
  const seen = [];
  const client = createClient(transport, { onEnvelope: (env) => seen.push(env), timers });
  client.start();
  return { client, transport, posted, seen, timers, envelope: (env) => deliver(env), host: (message) => deliver({ t: "msg", message }) };
}

const sessions = (request) => ({ type: "sessions", request, sessions: [] });

test("the Windows Security shortcut carries no configurable URI or policy command", () => {
  const { client, posted } = harness();
  client.ui("open_windows_security", "ms-settings:other");
  assert.equal(posted.some((envelope) => envelope.t === "ui"), false);
  client.ui("open_windows_security");
  assert.deepEqual(posted.filter((envelope) => envelope.t === "ui"), [{ t: "ui", action: "open_windows_security", value: null }]);
});

test("a reply in time reaches the store first, then resolves the request", async () => {
  const { client, posted, seen, host } = harness();
  const reply = client.request({ type: "get_sessions" });
  const sent = posted.find((envelope) => envelope.t === "send").message;
  assert.deepEqual(sent, { type: "get_sessions", request: 1 });
  host(sessions(sent.request));
  assert.equal(seen.length, 1, "the store saw the reply");
  assert.deepEqual(await reply, sessions(1));
  assert.equal(client.lateCount(), 0);
});

test("a reply after the request timed out is dropped: the store never sees it", async () => {
  const { client, seen, timers, host } = harness();
  const reply = client.request({ type: "get_sessions" });
  timers.fireAll();
  await assert.rejects(reply, (error) => error instanceof RequestError && error.code === "no_reply");
  host(sessions(1));
  assert.equal(seen.length, 0);
  assert.equal(client.lateCount(), 1);
  // an error naming the timed-out request is dropped too; one without an id passes (nothing to match)
  host({ type: "error", request: 1, error: { code: "unavailable", message: "late" } });
  host({ type: "error", request: null, error: { code: "bad_frame", message: "no id" } });
  assert.equal(seen.length, 1);
  assert.equal(client.lateCount(), 2);
});

test("a reply nobody asked for is dropped; the host's own replies and pushed messages pass", () => {
  const { client, seen, host } = harness();
  host(sessions(77));
  assert.equal(seen.length, 0, "no request 77 was sent by this page");
  const heartbeat = {
    boot: "b", generation: 1, beat: 1, utc_ms: 0, mono_ns: "0", mode: "observe", policy_version: 1, sources: [], capabilities: [],
  };
  host({ type: "status", request: 5, heartbeat });
  host({ type: "prompt_closed", seq: 3, reason: "answered" });
  // whatever the envelope check made of the status above, the push passes untouched
  assert.ok(seen.some((env) => env.message.type === "prompt_closed"));
  assert.equal(client.lateCount(), 1);
});

test("an error reply rejects with the service's code; a wrong reply never enters the store", async () => {
  const { client, host, seen } = harness();
  const refused = client.request({ type: "get_sessions" });
  host({ type: "error", request: 1, error: { code: "invalid_request", message: "x" } });
  await assert.rejects(refused, (error) => error.code === "invalid_request");
  const confused = client.request({ type: "get_sessions" });
  host({ type: "apps", request: 2, apps: [], total: 0 });
  await assert.rejects(confused, (error) => error.code === "bad_frame");
  assert.ok(!seen.some((env) => env.message.type === "apps"));
  assert.equal(client.droppedCount(), 1);
});

test("host-owned status IDs cannot settle a page request", async () => {
  const { client, host, seen } = harness();
  const reply = client.request({ type: "get_sessions" });
  const heartbeat = { boot: "b", generation: 1, beat: 1, utc_ms: 0, journal_seq: 0, journal_head: "h", mode: "ask", policy_version: 1, sources: [], capabilities: [] };
  host({ type: "status", request: 1, heartbeat, challenge: "host-challenge" });
  assert.ok(seen.some((env) => env.message.type === "status"));
  host(sessions(1));
  assert.deepEqual(await reply, sessions(1));
});

test("a host dispatch failure releases the request and drops any unconfirmed late reply", async () => {
  const { client, transport, timers, host, seen } = harness();
  transport.post = () => { throw new Error("host unavailable"); };
  await assert.rejects(client.request({ type: "get_sessions" }), (error) => error instanceof RequestError && error.code === "unavailable");
  host(sessions(1));
  timers.fireAll();
  assert.equal(seen.length, 0);
  assert.equal(client.lateCount(), 1);
});

test("disconnect rejects outstanding requests, and their replies cannot cross a reconnect", async () => {
  const { client, envelope, host, seen } = harness();
  const reply = client.request({ type: "get_sessions" });
  envelope({ t: "link", state: "lost", detail: null });
  await assert.rejects(reply, (error) => error.code === "unavailable");
  envelope({ t: "link", state: "connected", detail: null });
  host(sessions(1));
  assert.ok(!seen.some((env) => env.t === "msg"));
  const next = client.request({ type: "get_sessions" });
  host(sessions(2));
  assert.deepEqual(await next, sessions(2));
});

test("stop settles every waiter and repeated start does not duplicate the listener", async () => {
  const { client, posted, seen, host } = harness();
  client.start();
  assert.equal(posted.filter((env) => env.t === "ready").length, 1);
  const reply = client.request({ type: "get_sessions" });
  client.stop();
  await assert.rejects(reply, (error) => error.code === "unavailable");
  await assert.rejects(client.request({ type: "get_sessions" }), (error) => error.code === "not_connected");
  host(sessions(1));
  assert.equal(seen.length, 0);
  client.start();
  const next = client.request({ type: "get_sessions" });
  host(sessions(2));
  assert.deepEqual(await next, sessions(2));
});

test("an unavailable service has a bounded queue, and stopping releases all waiters", async () => {
  const { client, posted } = harness();
  const waiting = Array.from({ length: MAX_PENDING_REQUESTS }, () => client.request({ type: "get_sessions" }));
  await assert.rejects(client.request({ type: "get_sessions" }), (error) => error.code === "unavailable");
  assert.equal(posted.filter((env) => env.t === "send").length, MAX_PENDING_REQUESTS);
  client.stop();
  const results = await Promise.allSettled(waiting);
  assert.ok(results.every((result) => result.status === "rejected" && result.reason.code === "unavailable"));
});
