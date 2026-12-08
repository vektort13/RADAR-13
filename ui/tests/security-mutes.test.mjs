import test from "node:test";
import assert from "node:assert/strict";
import { checkHostEnvelope } from "../js/transport/envelope.js";
import { activeMutes, createMuteRequests, muteIdentity, muteKey } from "../js/security-mutes.js";
import { initialState, reduce } from "../js/store.js";

const NOW = 1796566382000;
const item = { kind: "process_access", sha256: "ab".repeat(32), path: "C:\\Demo\\Tool.exe", expires_utc_ms: NOW + 24 * 60 * 60 * 1000 };
const record = { seq: 123, body: { type: "observation", app: { path: item.path, sha256: item.sha256 },
  observation: { kind: { type: "security", event: { kind: item.kind, process: { pid: 1234, created: "123456789" } } } } } };
const state = (items = [], revision = 1, error = null) => ({ securityMutes: items, securityMutesRevision: revision, securityMutesError: error });

test("notification exceptions are strictly bounded host data, including malformed-list rejection without throws", () => {
  assert.equal(checkHostEnvelope({ t: "security_mutes", items: [item] }).ok, true);
  for (const error of [null, "save_failed", "not_available", "stale", "unverified_record"]) assert.equal(checkHostEnvelope({ t: "security_mutes", items: [], error }).ok, true);
  for (const patch of [{ kind: "allow" }, { sha256: "ab" }, { path: "" }, { expires_utc_ms: Infinity }, { expires_utc_ms: 1.5 }]) {
    assert.equal(checkHostEnvelope({ t: "security_mutes", items: [{ ...item, ...patch }] }).ok, false);
  }
  for (const items of [null, {}, [null], [item, item], Array(257).fill(item)]) assert.equal(checkHostEnvelope({ t: "security_mutes", items }).ok, false);
  assert.equal(checkHostEnvelope({ t: "security_mutes", items: [], error: "applied" }).ok, false);
});

test("host presentation preferences update independently of service policy and preserve recorded evidence", () => {
  const before = { ...initialState(), records: [record], policyVersion: 9 };
  const after = reduce(before, { type: "envelope", env: { t: "security_mutes", items: [item] }, mono: 1, utc: NOW });
  assert.equal(after.securityMutesRevision, 1); assert.deepEqual(after.securityMutes, [item]);
  assert.equal(after.records, before.records); assert.equal(after.policyVersion, 9); assert.equal(after.link, before.link);
});

test("an exception requires a file fingerprint and established actor instance", () => {
  assert.deepEqual(muteIdentity(record), { kind: item.kind, sha256: item.sha256, path: item.path });
  for (const actor of [null, {}, { pid: 1, created: "0" }]) {
    const copy = structuredClone(record); copy.body.observation.kind.event.process = actor;
    assert.equal(muteIdentity(copy), null);
  }
  const copy = structuredClone(record); copy.body.app.sha256 = null;
  assert.equal(muteIdentity(copy), null);
});

test("sending mute is not confirmation; a fresh exact file and action must appear in a newer host reply", () => {
  const sent = [], results = [];
  const controller = createMuteRequests({ client: { ui: (...args) => sent.push(args) }, onResult: (result) => results.push(result), nowMono: () => 100 });
  assert.equal(controller.add(record, { ...state(), securityMutes: null }, { fresh: true }), false);
  assert.equal(controller.add(record, state(), { fresh: false }), false);
  assert.equal(controller.add(record, state(), { fresh: true }), true);
  assert.deepEqual(sent, [["mute_security", 123]]); assert.deepEqual(results, []);
  controller.update(state([item]), NOW); assert.deepEqual(results, [], "unchanged revision cannot confirm the action");
  controller.update(state([{ ...item, path: "C:\\Another\\Tool.exe" }], 2), NOW);
  controller.update(state([{ ...item, kind: "process_launch" }], 3), NOW);
  controller.update(state([{ ...item, expires_utc_ms: NOW - 1 }], 4), NOW);
  assert.deepEqual(results, [], "another path, action or expired exception cannot confirm this request");
  controller.update(state([{ ...item, path: item.path.toUpperCase() }], 5), NOW);
  assert.deepEqual(results, ["saved"]); assert.equal(controller.pending, null);
});

test("refusals and absent confirmation never report success", () => {
  for (const failure of ["save_failed", "not_available", "stale", "unverified_record"]) {
    const results = [], controller = createMuteRequests({ client: { ui() {} }, onResult: (value) => results.push(value), nowMono: () => 0 });
    controller.add(record, state(), { fresh: true }); controller.update(state([], 2, failure), NOW);
    assert.deepEqual(results, [failure]);
  }
  let mono = 0; const results = [];
  const controller = createMuteRequests({ client: { ui() {} }, onResult: (value) => results.push(value), nowMono: () => mono });
  controller.add(record, state(), { fresh: true }); mono = 5000; controller.update(state(), NOW);
  assert.deepEqual(results, ["unconfirmed"]);
});

test("removal names only the fingerprint and kind and waits for host confirmation", () => {
  const sent = [], results = [], controller = createMuteRequests({ client: { ui: (...args) => sent.push(args) }, onResult: (value) => results.push(value), nowMono: () => 0 });
  controller.remove(item, state([item])); assert.deepEqual(sent, [["unmute_security", muteKey(item)]]);
  controller.update(state([item], 2), NOW); assert.deepEqual(results, []);
  controller.update(state([{ ...item, path: "C:\\Other\\Tool.exe" }], 3), NOW); assert.deepEqual(results, ["removed"], "same content at another path has its own exception");
  assert.deepEqual(activeMutes(state([item, { ...item, expires_utc_ms: NOW }]), NOW), [item]);
});
