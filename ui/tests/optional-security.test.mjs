import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { buildActivityModel } from "../js/activity.js";
import { sourceStateClass, sourceStateMark } from "../js/model.js";
import { isNarrowed, isNarrowedGap, narrowedSpanResolver } from "../js/partial.js";
import { sourceRows } from "../js/store.js";
import { capabilityRows, coverageLanes, groupSources, observationSummary, sourceLedger } from "../js/views/health-model.js";
import { journalGaps, openGaps, partialSpans } from "../js/views/history-model.js";
import { createTranslator } from "../js/i18n/index.js";
import { describeRecord } from "../js/sentences.js";
import { attentionSummary, buildFeed } from "../js/feed.js";

const messages = JSON.parse(readFileSync(new URL("../demo/optional-security.json", import.meta.url), "utf8"));
const heartbeat = messages.find((message) => message.type === "welcome").heartbeat;
const activity = messages.find((message) => message.type === "activity");
const records = messages.find((message) => message.type === "events").records;
const now = heartbeat.utc_ms;
const fresh = { fresh: true, ageMs: 0 };
const state = { heartbeat };
const sysmon = () => heartbeat.sources.find((entry) => entry.source === "system_monitor");

test("only confirmed optional Sysmon absence and disabled Security auditing are quiet on their exact source", () => {
  assert.equal(sysmon().state, "unavailable", "the fixture reproduces the installed service state");
  for (const [source, state, reason] of [
    ["system_monitor", "unavailable", "security.sysmon_unavailable"],
    ["windows_security", "partial", "security.audit_unavailable"],
  ]) {
    assert.equal(isNarrowed(state, reason, source), true);
    assert.equal(sourceStateClass(state, reason, source), "narrowed");
    assert.equal(sourceStateMark(state, reason, source), "narrowed");
    assert.equal(isNarrowed(state, reason, "wfp"), false, "no broad reason-only exception");
    assert.equal(isNarrowed(state, "security.log_unavailable", source), false);
    assert.equal(isNarrowed(state, "security.query_failed", source), false);
  }
  assert.equal(isNarrowed("unavailable", "security.audit_unavailable", "windows_security"), false);
});

test("optional absence stays missing and limited in Health and History without an Overview failure", () => {
  const summary = observationSummary(state, fresh);
  assert.deepEqual(summary.impaired, []);
  assert.ok(summary.narrowed.some((row) => row.source === "system_monitor" && row.state === "unavailable"));
  assert.ok(summary.working < summary.total, "unavailable optional sources never count as working");
  const row = sourceRows(state, fresh).find((entry) => entry.source === "system_monitor");
  assert.equal(row.state, "unavailable"); assert.equal(row.present, "narrowed");
  const groups = groupSources(sourceLedger(state, fresh));
  assert.deepEqual(groups.attention, []);
  assert.ok(groups.narrowed.some((entry) => entry.source === "system_monitor"));
  assert.ok(openGaps(heartbeat, true).some((entry) => entry.source === "system_monitor" && entry.state === "unavailable" && entry.narrowed));
  assert.ok(partialSpans(records, heartbeat, true, activity.from_utc_ms, now).some((entry) => entry.source === "windows_security" && entry.narrowed));
  const t = createTranslator("en"), context = { nowUtcMs: now };
  assert.equal(buildFeed(records, t, context).length, 0);
  assert.equal(attentionSummary(records, t, context).total, 0);
});

test("global activity is not a problem solely for an absent optional channel; detailed coverage retains it", () => {
  const model = buildActivityModel({ activity, heartbeat, nowUtcMs: now, records });
  assert.ok(model.buckets.every((bucket) => bucket.gap !== "hard" && bucket.gap !== "partial"));
  const detail = coverageLanes({ activity, heartbeat, nowUtcMs: now, records, status: fresh });
  const absent = detail.lanes.find((lane) => lane.source === "system_monitor");
  assert.ok(absent.narrowedMs > 0); assert.ok(absent.missingMs > 0);
  assert.equal(absent.hardMs, 0); assert.equal(absent.partialMs, 0);
  assert.ok(absent.runs.every((run) => run.kind === "narrowed"));
  const resolve = narrowedSpanResolver(records, heartbeat);
  assert.equal(resolve("system_monitor", activity.from_utc_ms, now, "unavailable"), true);
  assert.equal(resolve("system_monitor", activity.from_utc_ms, now, "partial"), false, "quiet evidence must match the covered state");
  assert.equal(capabilityRows(heartbeat, fresh).some((row) => row.impaired), false);
});

test("real Sysmon errors, losses and failed audit queries remain problems", () => {
  for (const patch of [{ reason: "security.log_unavailable" }, { reason: "security.query_failed" }, { lost_events: 2 }]) {
    const changed = structuredClone(heartbeat);
    Object.assign(changed.sources.find((entry) => entry.source === "system_monitor"), patch);
    const row = sourceRows({ heartbeat: changed }, fresh).find((entry) => entry.source === "system_monitor");
    assert.equal(row.present, "problem");
    assert.ok(groupSources(sourceLedger({ heartbeat: changed }, fresh)).attention.some((entry) => entry.source === "system_monitor"));
    const lane = coverageLanes({ activity, heartbeat: changed, nowUtcMs: now, records, status: fresh }).lanes.find((entry) => entry.source === "system_monitor");
    assert.ok(lane.hardMs > 0, "current failure or an explicit positive loss counter cannot become quiet coverage");
  }
  const gap = structuredClone(records[0]);
  gap.seq += 10;
  gap.body.observation.kind = { type: "coverage_gap", source: "system_monitor", from_utc_ms: activity.from_utc_ms,
    to_utc_ms: now, lost_events: 1, reason: "security.sysmon_unavailable" };
  assert.equal(isNarrowedGap(gap.body.observation.kind), false);
  assert.equal(narrowedSpanResolver([...records, gap], heartbeat)("system_monitor", activity.from_utc_ms, now, "unavailable"), false);
  assert.equal(describeRecord(gap, createTranslator("en"), { nowUtcMs: now }).state, "problem");
  gap.body.observation.kind.lost_events = null;
  assert.equal(isNarrowedGap(gap.body.observation.kind), true);
  assert.equal(describeRecord(gap, createTranslator("en"), { nowUtcMs: now }).significant, false);
  assert.equal(journalGaps([gap])[0].narrowed, true);
});
