import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { SECURITY_FAMILIES, SECURITY_FLAGS, SECURITY_KINDS, SECURITY_ORIGINS, SECURITY_STALE_MS, securityStatus } from "../js/security.js";
import { capabilityOf, subjectOf } from "../js/model.js";
import { isSecurityEvent, isSecurityStatus, checkPageClientMessage, checkServerMessage } from "../js/transport/envelope.js";
import { createTranslator, missingKeys, partsToText } from "../js/i18n/index.js";
import { describeRecord } from "../js/sentences.js";
import { attentionSummary, buildFeed } from "../js/feed.js";
import { eventFilter, historyHash, matchesFilter, parseHistoryHash } from "../js/views/history-model.js";
import { DemoService } from "../js/transport/demo.js";
import { isNarrowed } from "../js/partial.js";

const NOW = Date.UTC(2026, 11, 6, 14);
const event = (kind = "protection_changed", extra = {}) => ({ family: SECURITY_KINDS[kind], kind, process: null,
  object: "HKLM\\Software\\<img src=x onerror=alert(1)>", before: null, after: "disabled", related_image: null, user_sid: null,
  origin: "event_log", event_id: 5007, record_id: "18446744073709551615", flags: [], count: 1, incident_id: "demo-1",
  incident_count: 1, incident_escalated: false, notify: false, ...extra });
const record = (seq, action = event(), extra = {}) => ({ schema: 2, seq, boot: "boot", generation: 1, at: { utc_ms: NOW - seq * 1000, mono_ns: "0" },
  policy_version: 1, prev: "0".repeat(64), hash: "1".repeat(64), body: { type: "observation", app: null, verdict: null,
    observation: { at: { utc_ms: NOW - seq * 1000, mono_ns: "0" }, source: "os_protection", evidence: "observed", kind: { type: "security", event: action } },
    risk: { score: 65, level: "suspicious", reasons: [{ code: "security.protection_weakened", weight: 65 }], alternatives: [] } }, ...extra });
const snapshot = (updated = NOW - 30_000) => ({ updated_utc_ms: updated, checks: [
  { id: "defender.realtime", state: "disabled", value: "false", reason: null },
  { id: "secure_boot", state: "enabled", value: null, reason: null },
  { id: "hvci", state: "unknown", value: null, reason: "security.query_failed" },
] });

test("security vocabularies mirror the Rust wire enums", () => {
  const source = readFileSync(new URL("../../crates/r13-model/src/security.rs", import.meta.url), "utf8");
  const variants = (name) => source.split(`pub enum ${name} {`)[1].split("}")[0].split("\n")
    .map((line) => line.match(/^\s*([A-Z][A-Za-z0-9]*),/)).filter(Boolean)
    .map((match) => match[1].replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase());
  assert.deepEqual([...SECURITY_FAMILIES], variants("SecurityFamily"));
  assert.deepEqual(Object.keys(SECURITY_KINDS), variants("SecurityEventKind"));
  assert.deepEqual([...SECURITY_FLAGS], variants("SecurityFlag"));
  assert.deepEqual([...SECURITY_ORIGINS], variants("SecurityOrigin"));
});

test("every native Windows inspection check has a Russian and English label", () => {
  const native = readFileSync(new URL("../../crates/r13-service/src/runtime/defense/native.rs", import.meta.url), "utf8");
  const inspection = native.split("fn os_status()")[1].split("fn persistence(")[0];
  const runner = readFileSync(new URL("../../crates/r13-service/src/runtime/defense/runners.rs", import.meta.url), "utf8");
  const ids = new Set([
    ...[...inspection.matchAll(/\bcheck\(\s*"([a-z][a-z0-9_.]+)"/g)].map((match) => match[1]),
    ...[...inspection.matchAll(/\(\s*"([a-z][a-z0-9_.]+)"\s*,/g)].map((match) => match[1]),
    ...[...[inspection, runner].join("\n").matchAll(/\bid:\s*"([a-z][a-z0-9_.]+)"/g)].map((match) => match[1]),
  ]);
  assert.equal(ids.size, 15);
  assert.ok(ids.has("driver_indicators"));
  for (const locale of ["ru", "en"]) {
    const t = createTranslator(locale);
    for (const id of ids) assert.ok(t.has(`security.check.${id}`), `${locale}: ${id}`);
    assert.notEqual(t("security.catalog.loaded"), t("security.state.enabled"));
  }
});

test("all structured security actions have a fixed family and bounded validation", () => {
  for (const kind of Object.keys(SECURITY_KINDS)) assert.equal(isSecurityEvent(event(kind)), true, kind);
  for (const origin of SECURITY_ORIGINS) assert.equal(isSecurityEvent(event(undefined, { origin })), true, origin);
  for (const flag of SECURITY_FLAGS) assert.equal(isSecurityEvent(event(undefined, { flags: [flag] })), true, flag);
  for (const patch of [{ family: "driver" }, { kind: "constructor" }, { origin: "guess" }, { flags: ["guessed"] }, { flags: ["read", "read"] },
    { object: "x".repeat(2049) }, { process: {} }, { count: -1 }, { count: 0 }, { count: 2 ** 32 }, { event_id: 2 ** 32 },
    { record_id: "18446744073709551616" }, { record_id: 123 }, { incident_count: 0 }, { notify: "true" }, { incident_escalated: 1 },
    { reported_utc_ms: Infinity }, { reported_utc_ms: "123" }, { reported_utc_ms: 8.64e15 }, { reported_utc_ms: 1.5 }]) {
    assert.equal(isSecurityEvent(event(undefined, patch)), false, JSON.stringify(patch));
  }
  assert.equal(checkServerMessage({ type: "event", record: record(1) }).ok, true);
  assert.equal(checkServerMessage({ type: "event", record: record(1, event(undefined, { family: "access" })) }).ok, false);
});

test("OS inspection freshness expires independently of fresh service heartbeats", () => {
  assert.equal(isSecurityStatus(snapshot()), true);
  assert.equal(isSecurityStatus({ ...snapshot(), checks: [...snapshot().checks, snapshot().checks[0]] }), false);
  assert.equal(isSecurityStatus({ ...snapshot(), checks: [{ id: "hvci", state: "good", value: null, reason: null }] }), false);
  const current = securityStatus({ os_security: snapshot() }, { fresh: true }, NOW);
  assert.equal(current.fresh, true); assert.equal(current.disabled, 1); assert.equal(current.unknown, 1);
  for (const [at, fresh] of [[NOW - SECURITY_STALE_MS, true], [NOW - 500, false], [NOW + 60_000, true], [0, true]]) {
    const old = securityStatus({ os_security: snapshot(at) }, { fresh }, NOW);
    assert.equal(old.fresh, false); assert.equal(old.disabled, null);
    assert.ok(old.rows.every((row) => row.present === "unknown"));
    assert.equal(old.rows[0].lastKnown, "disabled");
  }
  assert.equal(securityStatus({}, { fresh: true }, NOW).reported, false);
  assert.equal(securityStatus({ os_security: { updated_utc_ms: 0, checks: [] } }, { fresh: true }, NOW).reported, false);
});

test("security wording stays a detected fact or suspicion, with no invented prevention or process", () => {
  missingKeys.clear();
  for (const locale of ["ru", "en"]) {
    const t = createTranslator(locale);
    for (const kind of Object.keys(SECURITY_KINDS)) {
      const item = record(1, event(kind));
      const described = describeRecord(item, t, { nowUtcMs: NOW });
      assert.equal(described.securityFamily, SECURITY_KINDS[kind]);
      assert.equal(described.state, "attention");
      assert.equal(described.capability, kind === "persistence_changed" ? "autorun" : null);
      assert.ok(partsToText(described.sentence).length > 10);
      assert.ok(partsToText(described.meta.flat()).includes("<img"), "external text stays a text part, without HTML interpretation");
      assert.equal(subjectOf(item.body.observation.kind), null);
    }
    for (const flag of SECURITY_FLAGS) assert.ok(t.has(`security.flag.${flag}`));
    for (const origin of SECURITY_ORIGINS) assert.ok(t.has(`security.origin.${origin}`));
  }
  assert.deepEqual([...missingKeys], []);
  assert.equal(capabilityOf({ type: "security", event: event("process_access") }), null);
});

test("a launched recovery command is requested activity for both process telemetry and event logs", () => {
  for (const locale of ["ru", "en"]) for (const origin of ["process_telemetry", "event_log"]) {
    const t = createTranslator(locale);
    const item = record(1, event("recovery_changed", { origin, flags: ["requested", "disabled", "delete"] }));
    const described = describeRecord(item, t, { nowUtcMs: NOW });
    assert.equal(partsToText(described.sentence), t("security.kind.recovery_changed.requested"));
    assert.notEqual(partsToText(described.sentence), t("security.kind.recovery_changed"));
  }
});

test("registered driver snapshots do not claim that a driver was loaded", () => {
  for (const locale of ["ru", "en"]) {
    const t = createTranslator(locale);
    for (const [origin, flags, suffix] of [
      ["driver_snapshot", [], "registered"],
      ["driver_snapshot", ["known_vulnerable", "baseline"], "registered_vulnerable"],
      ["event_log", ["known_vulnerable"], "loaded"],
    ]) {
      const described = describeRecord(record(1, event("driver_loaded", { origin, flags })), t, { nowUtcMs: NOW });
      assert.equal(partsToText(described.sentence), t(`security.kind.driver_loaded.${suffix}`));
      if (origin === "driver_snapshot") assert.notEqual(partsToText(described.sentence), t("security.kind.driver_loaded.loaded"));
    }
  }
});

test("family filters survive links and match server-side demo pagination without hiding ordinary records globally", () => {
  for (const family of SECURITY_FAMILIES) {
    const selected = { capability: null, app: null, minLevel: null, service: false, securityFamily: family };
    assert.deepEqual(parseHistoryHash(historyHash(selected), []), selected);
    const command = { type: "get_events", request: 1, before_seq: null, limit: 1, filter: eventFilter(selected) };
    assert.equal(checkPageClientMessage(command).ok, true);
    for (const kind of Object.keys(SECURITY_KINDS)) assert.equal(matchesFilter(record(1, event(kind)), selected), SECURITY_KINDS[kind] === family);
  }
  const ordinary = { body: { type: "checkpoint" } };
  assert.equal(parseHistoryHash("#/history?cap=net&security=credentials", ["net"]).capability, null, "one category control never hides a conflicting capability filter");
  assert.equal(matchesFilter(ordinary, {}), true);
  assert.equal(matchesFilter(ordinary, { securityOnly: true }), false);
  const sample = JSON.parse(readFileSync(new URL("../demo/calm.json", import.meta.url), "utf8"));
  const records = [record(10, event("protection_changed")), record(9, event("driver_loaded")), record(8, event("protection_changed"))];
  const service = new DemoService([...sample, { type: "events", request: 0, records, more: false }]);
  const command = { type: "get_events", request: 1, before_seq: null, limit: 1, filter: eventFilter({ securityFamily: "protection" }) };
  const first = service.handle(command, NOW);
  assert.deepEqual(first.records.map((item) => item.seq), [10]); assert.equal(first.more, true);
  const second = service.handle({ ...command, before_seq: 10 }, NOW);
  assert.deepEqual(second.records.map((item) => item.seq), [8]);
});

test("the Overview folds security incident repeats across other activity and keeps every raw record available", () => {
  const t = createTranslator("en"), ctx = { nowUtcMs: NOW };
  const records = [record(3, event(undefined, { incident_count: 3 })), record(2, event("driver_loaded", { incident_id: "another" })), record(1)];
  const rows = buildFeed(records, t, ctx);
  assert.equal(rows.length, 2); assert.deepEqual(rows[0].seqs, [3, 1]);
  assert.equal(attentionSummary(records, t, ctx).total, 2);
  assert.equal(records.length, 3, "folding does not remove evidence from History");
  const otherGeneration = record(4, event(), { generation: 2 });
  assert.equal(buildFeed([otherGeneration, record(1)], t, ctx).length, 2);
  assert.equal(attentionSummary([otherGeneration, record(1)], t, ctx).total, 2);
  assert.equal(isNarrowed("partial", "security.sampled"), true);
  assert.equal(isNarrowed("partial", "security.sysmon_unavailable", "system_monitor"), true);
  for (const reason of ["security.query_failed", "security.watch_overflow", "security.log_unavailable"]) assert.equal(isNarrowed("partial", reason), false);
});
