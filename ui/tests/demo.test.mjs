// RADAR-13 · the demo service answers like the real one: a decision closes
// the prompt in every window (prompt_closed), a stale or tampered answer is
// refused with the code the service would use.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { DemoService, shiftTimes } from "../js/transport/demo.js";
import { checkPageClientMessage, checkServerMessage } from "../js/transport/envelope.js";
import { activityWindow } from "../js/activity.js";

const load = (name) => JSON.parse(readFileSync(new URL(`../demo/${name}.json`, import.meta.url), "utf8"));
const QUEUE = load("queue");
const NOW = QUEUE.find((message) => message.type === "welcome").heartbeat.utc_ms;

function decide(service, prompt, offerIndex, change = {}) {
  const offer = prompt.offers[offerIndex];
  const message = {
    type: "decide", request: 7,
    command: {
      nonce: prompt.nonce, seq: prompt.seq, subject: prompt.subject, capability: offer.capability,
      decision: offer.decision, term: offer.term, policy_version: service.policyVersion, ...change,
    },
  };
  return service.handle(message, NOW);
}

test("an accepted answer closes the prompt with reason answered and raises the policy version", () => {
  const service = new DemoService(structuredClone(QUEUE));
  const prompt = service.prompts[0];
  const before = service.policyVersion;
  const reply = decide(service, prompt, 1);
  assert.equal(reply.error, null);
  assert.equal(reply.policy_version, before + 1);
  assert.ok(Number.isSafeInteger(reply.rule));
  assert.equal(checkServerMessage(reply).ok, true);
  const broadcast = service.drain();
  assert.deepEqual(broadcast, [{ type: "prompt_closed", seq: prompt.seq, reason: "answered" }]);
  assert.equal(checkServerMessage(broadcast[0]).ok, true);
  // the nonce is spent: a second answer is a replay
  assert.equal(decide(service, prompt, 1).error.code, "replay");
  assert.deepEqual(service.drain(), []);
});

test("a tampered answer is rejected and closes the prompt; a stale policy keeps it open", () => {
  const tampered = new DemoService(structuredClone(QUEUE));
  const prompt = tampered.prompts[0];
  const reply = decide(tampered, prompt, 0, { decision: prompt.offers[0].decision === "deny" ? "allow" : "deny", term: { type: "until_reboot", boot: "boot-x" } });
  assert.equal(reply.error.code, "not_offered");
  assert.deepEqual(tampered.drain(), [{ type: "prompt_closed", seq: prompt.seq, reason: "rejected" }]);

  const mismatch = new DemoService(structuredClone(QUEUE));
  assert.equal(decide(mismatch, mismatch.prompts[0], 0, { seq: 1 }).error.code, "mismatch");
  assert.equal(mismatch.drain()[0].reason, "rejected");

  const stale = new DemoService(structuredClone(QUEUE));
  assert.equal(decide(stale, stale.prompts[0], 0, { policy_version: 1 }).error.code, "stale_policy");
  assert.deepEqual(stale.drain(), [], "the prompt stays open");
  assert.equal(stale.prompts.length, QUEUE.filter((message) => message.type === "prompt").length);
});

test("forced refusals that the user can retry keep the prompt; expiry closes it", () => {
  for (const code of ["policy_refused", "store_full", "elevation_required"]) {
    const service = new DemoService(structuredClone(QUEUE), { forcedDecisionError: code });
    assert.equal(decide(service, service.prompts[0], 0).error.code, code);
    assert.deepEqual(service.drain(), [], code);
  }
  const service = new DemoService(structuredClone(QUEUE));
  service.expirePrompts(Math.max(...service.prompts.map((prompt) => prompt.expires_utc_ms)));
  const closed = service.drain();
  assert.equal(closed.length, QUEUE.filter((message) => message.type === "prompt").length);
  assert.ok(closed.every((message) => message.reason === "expired"));
});

test("requests the page sends pass the page-side validator, and the replies the server-side one", () => {
  const service = new DemoService(structuredClone(load("busy")));
  const window = activityWindow(NOW);
  const requests = [
    { type: "get_events", request: 1, before_seq: null, limit: 500, filter: { capability: null, app: null, min_level: null } },
    { type: "get_activity", request: 2, ...window },
  ];
  for (const request of requests) {
    assert.equal(checkPageClientMessage(request).ok, true, request.type);
    const reply = service.handle(request, NOW);
    assert.equal(checkServerMessage(reply).ok, true, `${request.type} reply`);
  }
  const activity = service.handle(requests[1], NOW);
  assert.equal(activity.buckets.length, 60);
  assert.ok(activity.coverage.some((span) => span.source === "journal" && span.state === "unavailable"), "the restart gap is served");
});

test("model v5: a decision names the scope the prompt announced; the status is relayed with the current heartbeat", () => {
  // queue: the client answers as an administrator, every prompt and every rule is for every user
  const queue = new DemoService(structuredClone(QUEUE));
  assert.equal(queue.scope, "machine");
  const machine = decide(queue, queue.prompts[0], 1);
  assert.equal(machine.scope, "machine");
  assert.equal(checkServerMessage(machine).ok, true);
  // busy: the client answers for its own account
  const busy = new DemoService(structuredClone(load("busy")));
  assert.equal(busy.scope, "user");
  const prompt = busy.prompts[0];
  // a denial: strict mode would refuse an allowance from a client without administrator rights
  const user = decide(busy, prompt, Math.max(0, prompt.offers.findIndex((offer) => offer.decision === "deny")));
  assert.equal(user.error, null);
  assert.equal(user.scope, "user");
  // a refusal never carries a scope
  const refused = new DemoService(structuredClone(QUEUE), { forcedDecisionError: "elevation_required" });
  const error = decide(refused, refused.prompts[0], 0);
  assert.equal(error.error.code, "elevation_required");
  assert.equal("scope" in error, false);
  assert.equal(checkServerMessage(error).ok, true);
  // the status of the scene, sent again with the beat it belongs to (the host polls it every few seconds)
  const heartbeat = { ...busy.welcome.heartbeat, beat: busy.welcome.heartbeat.beat + 4 };
  const status = busy.statusWith(heartbeat);
  assert.equal(status.request, 0);
  assert.equal(status.heartbeat, heartbeat);
  assert.ok(status.digest_pending > 0);
  assert.equal(checkServerMessage(status).ok, true);
  assert.equal(new DemoService([]).statusWith(heartbeat), null, "a scene without a status sends none");
});

test("model v5: the activity reply carries the journal start and the downtime that overlaps its window", () => {
  const busy = new DemoService(structuredClone(load("busy")));
  const window = activityWindow(NOW);
  const reply = busy.handle({ type: "get_activity", request: 2, ...window }, NOW);
  assert.ok(reply.journal_start, "the journal start");
  assert.ok(reply.downtime.length >= 1 && reply.downtime.every((down) => down.to_utc_ms > window.from_utc_ms && down.from_utc_ms < window.to_utc_ms));
  const early = busy.handle({ type: "get_activity", request: 3, from_utc_ms: window.from_utc_ms - 7 * 86_400_000, to_utc_ms: window.to_utc_ms - 7 * 86_400_000, bucket_ms: window.bucket_ms }, NOW);
  assert.equal("downtime" in early, false, "no downtime outside the window, and then the field is left out");
  assert.equal(checkServerMessage(early).ok, true);
});

test("shifting the demo to now moves every time and nothing else", () => {
  const record = { at: { utc_ms: 1000, mono_ns: "5" }, until_utc_ms: 2000, utc_ms: 3000, seq: 4, nested: [{ expires_utc_ms: 10 }] };
  const shifted = shiftTimes(record, 500);
  assert.equal(shifted.at.utc_ms, 1500);
  assert.equal(shifted.at.mono_ns, "5");
  assert.equal(shifted.utc_ms, 3500);
  assert.equal(shifted.seq, 4);
  assert.equal(shifted.nested[0].expires_utc_ms, 510);
  assert.equal(record.at.utc_ms, 1000, "the input is not changed");
});
