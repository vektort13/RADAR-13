// RADAR-13 · transport/index.js: the request/reply client.
//
// A reply is matched to its request by id and reaches the store before the
// requester hears of it; a reply that comes after its request timed out (the
// requester was already told "no reply") is dropped, never applied behind the
// requester's back. Messages that answer the host's own requests (status,
// welcome) and pushed messages pass whatever their id.
import { test } from "node:test";
import assert from "node:assert/strict";

import { createClient, RequestError } from "../js/transport/index.js";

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
  return { client, posted, seen, timers, host: (message) => deliver({ t: "msg", message }) };
}

const sessions = (request) => ({ type: "sessions", request, sessions: [] });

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

test("an error reply rejects with the service's code; a reply of the wrong type is a bad frame", async () => {
  const { client, host } = harness();
  const refused = client.request({ type: "get_sessions" });
  host({ type: "error", request: 1, error: { code: "invalid_request", message: "x" } });
  await assert.rejects(refused, (error) => error.code === "invalid_request");
  const confused = client.request({ type: "get_sessions" });
  host({ type: "apps", request: 2, apps: [], total: 0 });
  await assert.rejects(confused, (error) => error.code === "bad_frame");
});
