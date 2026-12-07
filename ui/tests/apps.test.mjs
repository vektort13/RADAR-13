// RADAR-13 · view 02 «Приложения и правила»: what a rule may be said to do,
// how firmly it is bound, when removal is offered, how a refusal is answered,
// and the program list (filter, scope, sort, matrix columns).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  activityLevel, appRows, appsHash, bindingOf, compactCount, matrixColumns, matrixFamilies, parseAppsHash,
  revokedReach, revokeGate, revokeNeedsAdmin, revokeOutcome, ruleCounts, ruleEffect, ruleReach, sortRules, termState,
} from "../js/views/apps-model.js";
import { DemoService } from "../js/transport/demo.js";
import { checkPageClientMessage, checkServerMessage } from "../js/transport/envelope.js";
import ru from "../js/i18n/ru/apps.js";
import en from "../js/i18n/en/apps.js";

const load = (name) => JSON.parse(readFileSync(new URL(`../demo/${name}.json`, import.meta.url), "utf8"));
const SHARED = ["apps", "history", "remote", "health"];
const scene = (...files) => [...files, ...SHARED].flatMap((name) => load(name));

const rule = (decision, subject = {}, extra = {}) => ({
  id: 1, capability: "clip.read", decision, subject: { app: "c:\\x\\a.exe", sha256: null, signer: null, service: null, ...subject },
  term: { type: "forever" }, created_utc_ms: 0, ...extra,
});

// ---------------------------------------------------------------- binding

test("a rule bound by path alone follows the file name; sha and signer make it stronger", () => {
  assert.deepEqual(
    { kind: bindingOf(rule("deny")).kind, strength: bindingOf(rule("deny")).strength },
    { kind: "path", strength: 1 },
  );
  const signer = bindingOf(rule("deny", { signer: "CN=Example" }));
  assert.equal(signer.kind, "path_signer");
  assert.equal(signer.strength, 2);
  const sha = bindingOf(rule("deny", { sha256: "ab".repeat(32), signer: "CN=Example", service: "Dnscache" }));
  assert.equal(sha.kind, "path_sha");
  assert.equal(sha.strength, 3);
  assert.equal(sha.alsoSigner, true);
  assert.equal(sha.service, "Dnscache");
  assert.equal(bindingOf(rule("deny", { sha256: "" })).kind, "path", "an empty hash is no hash");
});

// ---------------------------------------------------------------- effect

test("a deny blocks only where the product stops the action before it", () => {
  const deny = rule("deny");
  assert.deepEqual(ruleEffect(deny, "prevent_before"), { key: "deny.prevent", state: "prevented", blocks: true });
  for (const enforcement of ["restrict_after", "warn", "observe", "something_new"]) {
    assert.equal(ruleEffect(deny, enforcement).blocks, false, enforcement);
    assert.notEqual(ruleEffect(deny, enforcement).state, "prevented", enforcement);
  }
  assert.equal(ruleEffect(deny, "restrict_after").key, "deny.restrict");
  assert.equal(ruleEffect(deny, "warn").key, "deny.warn", "a deny on warn means always warn");
  assert.equal(ruleEffect(deny, "observe").key, "deny.warn");
  assert.equal(ruleEffect(deny, "something_new").key, "deny.warn", "an unknown enforcement is never worded as blocking");
});

test("an unobserved capability gives the rule nothing to act on; a stale status makes the effect unknown", () => {
  for (const decision of ["allow", "ask", "deny"]) {
    assert.deepEqual(ruleEffect(rule(decision), "none"), { key: `${decision}.none`, state: "unknown", blocks: false });
    assert.deepEqual(ruleEffect(rule(decision), null), { key: "unknown", state: "unknown", blocks: false });
  }
  assert.equal(ruleEffect(rule("ask"), "prevent_before").key, "ask");
  assert.equal(ruleEffect(rule("ask"), "warn").key, "ask.after", "a question after the action is not a question before it");
  assert.equal(ruleEffect(rule("allow"), "prevent_before").key, "allow");
  assert.equal(ruleEffect(rule("maybe"), "prevent_before").key, "unknown");
});

test("every effect key exists in both dictionaries", () => {
  for (const key of ["allow", "ask", "ask.after", "deny.prevent", "deny.restrict", "deny.warn", "deny.none", "allow.none", "ask.none", "unknown"]) {
    assert.ok(`apps.effect.${key}` in ru, `ru ${key}`);
    assert.ok(`apps.effect.${key}` in en, `en ${key}`);
  }
});

// ---------------------------------------------------------------- removal

test("removal is offered unless it weakens a strict policy", () => {
  assert.deepEqual(revokeGate(rule("allow"), "strict"), { offered: true, weakening: false, why: null }, "removing an allow tightens");
  assert.deepEqual(revokeGate(rule("deny"), "strict"), { offered: false, weakening: true, why: "strict" });
  assert.deepEqual(revokeGate(rule("ask"), "strict"), { offered: false, weakening: true, why: "strict" });
  assert.deepEqual(revokeGate(rule("deny"), "ask"), { offered: true, weakening: true, why: null });
  assert.deepEqual(revokeGate(rule("deny"), "learning"), { offered: true, weakening: true, why: null });
});

test("a refused removal: stale policy reloads and asks again; elevation, authorisation and others are explained", () => {
  assert.deepEqual(revokeOutcome("stale_policy"), { key: "apps.revoke.err.stale_policy", reload: true, retry: false });
  assert.equal(revokeOutcome("elevation_required").key, "apps.revoke.err.elevation_required");
  assert.equal(revokeOutcome("elevation_required").retry, false, "this window cannot elevate");
  assert.equal(revokeOutcome("unauthorized").key, "apps.revoke.err.unauthorized");
  assert.equal(revokeOutcome("unknown_reference").reload, true);
  assert.equal(revokeOutcome("rate_limited").retry, true);
  assert.equal(revokeOutcome("no_reply").reload, true, "no reply: the rule may or may not be gone");
  assert.equal(revokeOutcome("bad_frame").key, "apps.revoke.err.bad_request");
  assert.deepEqual(revokeOutcome("never_heard_of"), { key: "apps.revoke.err.unknown", reload: true, retry: false });
  for (const code of ["stale_policy", "elevation_required", "unauthorized", "unknown_reference", "policy_refused", "rate_limited",
    "internal", "no_reply", "not_connected", "bad_request", "never_heard_of"]) {
    const { key } = revokeOutcome(code);
    assert.ok(key in ru && key in en, `${code} → ${key}`);
  }
});

// ---------------------------------------------------------------- term

test("the term of a rule: a countdown, until reboot, forever", () => {
  const now = 1_000_000;
  assert.deepEqual(termState({ type: "until", utc_ms: now + 90_000 }, now, null), { kind: "until", untilUtcMs: now + 90_000, leftMs: 90_000, over: false });
  assert.equal(termState({ type: "until", utc_ms: now - 1 }, now, null).over, true);
  assert.equal(termState({ type: "until", utc_ms: now - 1 }, now, null).leftMs, 0);
  assert.equal(termState({ type: "until_reboot", boot: "b1" }, now, "b1").over, false);
  assert.equal(termState({ type: "until_reboot", boot: "b1" }, now, "b2").over, true, "a rule of an earlier boot is over");
  assert.equal(termState({ type: "until_reboot", boot: "b1" }, now, null).over, false, "without a boot id nothing is claimed");
  assert.deepEqual(termState({ type: "forever" }, now, null), { kind: "forever", untilUtcMs: null, leftMs: null, over: false });
});

test("rules: counted by decision, newest first", () => {
  const rules = [rule("allow", {}, { id: 1, created_utc_ms: 10 }), rule("deny", {}, { id: 2, created_utc_ms: 30 }), rule("deny", {}, { id: 3, created_utc_ms: 30 })];
  assert.deepEqual(ruleCounts(rules), { total: 3, allow: 1, deny: 2, ask: 0, atLeast: false });
  assert.deepEqual(sortRules(rules).map((item) => item.id), [3, 2, 1]);
});

test("rules: a list whose next page did not come is counted as a lower bound, never as the whole", async () => {
  const { rulesComplete } = await import("../js/views/apps-model.js");
  const rules = [rule("allow", {}, { id: 1 }), rule("deny", {}, { id: 2 })];
  assert.equal(rulesComplete({ rules, more: false }), true);
  assert.equal(rulesComplete({ rules, more: true }), false, "the service said more rules remain");
  assert.equal(rulesComplete(null), false, "nothing loaded is never called the whole policy");
  assert.deepEqual(ruleCounts(rules, false), { total: 2, allow: 1, deny: 1, ask: 0, atLeast: true });
});

// ---------------------------------------------------------------- program list

const summary = (key, path, extra = {}) => ({
  app: { key, path, path_class: "program_files", signer: null, service: null, ...extra.app },
  first_seen_utc_ms: 0, last_seen_utc_ms: extra.last ?? 0, running_instances: 0, activity: extra.activity ?? [], risk: extra.risk ?? null,
});

test("the program list: text filter, scope and the three orders", () => {
  const apps = [
    summary("a", "C:\\Program Files\\Alpha\\alpha.exe", { last: 30 }),
    summary("b", "C:\\Users\\user\\AppData\\beta.exe", { last: 10, risk: { level: "suspicious", score: 80 }, app: { path_class: "user_profile" } }),
    summary("c", "C:\\Program Files\\Gamma\\gamma.exe", { last: 20, risk: { level: "attention", score: 40 } }),
    summary("d", "C:\\Windows\\delta.exe", { last: 5 }),
  ];
  const rules = [rule("deny", { app: "a" }), rule("allow", { app: "c" })];
  const base = { apps, rules, promptKeys: new Set(["d"]), locale: "en" };

  const all = appRows({ ...base });
  assert.deepEqual(all.counts, { all: 4, rules: 2, attention: 3 });
  assert.deepEqual(all.rows.map((row) => row.key), ["d", "b", "c", "a"], "open question first, then risk, then score");
  assert.equal(all.rows.find((row) => row.key === "b").writable, true);

  assert.deepEqual(appRows({ ...base, sort: "recent" }).rows.map((row) => row.key), ["a", "c", "b", "d"]);
  assert.deepEqual(appRows({ ...base, sort: "name" }).rows.map((row) => row.key), ["a", "b", "d", "c"]);
  assert.deepEqual(appRows({ ...base, scope: "rules" }).rows.map((row) => row.key).sort(), ["a", "c"]);
  assert.deepEqual(appRows({ ...base, scope: "attention" }).rows.map((row) => row.key).sort(), ["b", "c", "d"]);
  assert.deepEqual(appRows({ ...base, query: "GAMMA" }).rows.map((row) => row.key), ["c"], "case-insensitive, over the path");
  assert.deepEqual(appRows({ ...base, query: "   " }).rows.length, 4);
  assert.equal(appRows({ ...base, query: "zzz" }).total, 4, "the total stays the whole list");
});

test("the matrix: observed capabilities and used ones get columns; remote never does; the rest is named unobserved", () => {
  const heartbeat = { capabilities: [{ capability: "net", enforcement: "prevent_before" }, { capability: "clip.read", enforcement: "warn" }, { capability: "remote", enforcement: "observe" }] };
  const apps = [summary("a", "a.exe", { activity: [{ capability: "kbd.poll", count: 3, last_utc_ms: 1 }, { capability: "cam", count: 0, last_utc_ms: null }] })];
  const { columns, unobserved } = matrixColumns(apps, heartbeat);
  assert.deepEqual(columns.map((column) => column.capability), ["net", "clip.read", "kbd.poll"]);
  assert.ok(!columns.some((column) => column.capability === "remote"), "remote access belongs to a session, not a program");
  assert.ok(unobserved.includes("cam") && unobserved.includes("screen") && !unobserved.includes("remote"));
  assert.deepEqual(matrixFamilies(columns).map((family) => [family.family, family.columns.length]), [["net", 1], ["clip", 1], ["kbd", 1]]);
  assert.deepEqual(matrixColumns(apps, null).columns.map((column) => column.capability), ["kbd.poll"], "no heartbeat: only what was used");
});

test("matrix cells: intensity steps and compact counts", () => {
  assert.deepEqual([0, 1, 4, 5, 49, 50, Number.NaN].map(activityLevel), [0, 1, 1, 2, 2, 3, 0]);
  assert.equal(compactCount(999), "999");
  assert.equal(compactCount(1250, "en"), "1.2k");
  assert.equal(compactCount(1250, "ru"), "1,2k");
  assert.equal(compactCount(38_400), "38k");
  assert.equal(compactCount(-3), "0");
});

test("the selected program round-trips through the location hash", () => {
  const key = "c:\\users\\user\\appdata\\roaming\\pastel\\pastel.exe";
  assert.deepEqual(parseAppsHash(appsHash(key)), { app: key });
  assert.equal(appsHash(null), "#/apps");
  assert.deepEqual(parseAppsHash("#/apps"), { app: null });
  assert.deepEqual(parseAppsHash(`#/apps?app=${"x".repeat(5000)}`), { app: null }, "an absurd key is ignored");
});

// ---------------------------------------------------------------- the demo service

test("demo revoke_rule: stale policy, unknown rule, success raising the version", () => {
  const service = new DemoService(scene("busy", "apps-busy", "history-busy"));
  const rules = service.handle({ type: "get_rules", request: 1, after: null, limit: 500 }, 0);
  assert.equal(checkServerMessage(rules).ok, true);
  const target = rules.rules.find((item) => item.decision === "deny");
  const version = service.policyVersion;

  const request = (id, policyVersion, number) => ({ type: "revoke_rule", request: number, rule: id, policy_version: policyVersion });
  assert.equal(checkPageClientMessage(request(target.id, version, 2)).ok, true);

  const stale = service.handle(request(target.id, version - 1, 2), 0);
  assert.equal(stale.error.code, "stale_policy");
  assert.equal(checkServerMessage(stale).ok, true);

  const unknown = service.handle(request(99_999, version, 3), 0);
  assert.equal(unknown.error.code, "unknown_reference");

  const done = service.handle(request(target.id, version, 4), 0);
  assert.equal(done.error, null);
  assert.equal(done.rule, target.id);
  assert.equal(done.policy_version, version + 1);
  assert.equal(checkServerMessage(done).ok, true);
  const after = service.handle({ type: "get_rules", request: 5, after: null, limit: 500 }, 0);
  assert.ok(!after.rules.some((item) => item.id === target.id), "the rule is gone");
  assert.equal(service.handle(request(target.id, version + 1, 6), 0).error.code, "unknown_reference", "removed once");
});

test("get_rules is paged as ipc.rs says: after/limit are required, ascending ids, more while rules remain", () => {
  const service = new DemoService(scene("busy", "apps-busy", "history-busy"));
  // the old unpaged form is not a complete message any more, and limit 0 is refused
  assert.equal(checkPageClientMessage({ type: "get_rules", request: 1 }).ok, false);
  assert.equal(checkPageClientMessage({ type: "get_rules", request: 1, after: null, limit: 0 }).ok, false);
  assert.equal(checkPageClientMessage({ type: "get_rules", request: 1, after: null, limit: 501 }).ok, false);
  assert.equal(checkPageClientMessage({ type: "get_rules", request: 1, after: 3, limit: 2 }).ok, true);
  assert.equal(service.handle({ type: "get_rules", request: 1, after: null, limit: 0 }, 0).error.code, "invalid_request");

  const all = service.handle({ type: "get_rules", request: 2, after: null, limit: 500 }, 0);
  assert.equal(all.more, false);
  assert.ok(all.rules.length >= 3, "the busy scene has several rules");
  const ids = all.rules.map((rule) => rule.id);
  assert.deepEqual(ids, [...ids].sort((a, b) => a - b), "ascending ids");

  const pages = [];
  let after = null;
  for (;;) {
    const page = service.handle({ type: "get_rules", request: 3, after, limit: 2 }, 0);
    assert.equal(checkServerMessage(page).ok, true);
    pages.push(...page.rules.map((rule) => rule.id));
    if (!page.more) break;
    after = page.rules.at(-1).id;
  }
  assert.deepEqual(pages, ids, "the pages together are the whole list");
});

test("demo revoke_rule in strict mode: weakening needs elevation, tightening does not", () => {
  const messages = scene("hostile", "remote-hostile", "apps-hostile");
  // an allow rule of the user scope that this account made itself: removing it tightens, and it is its own
  const rulesMessage = messages.find((message) => message.type === "rules");
  const own = { ...rulesMessage.rules.find((item) => item.scope === "user"), id: 30, decision: "allow" };
  rulesMessage.rules = [...rulesMessage.rules, own];
  const service = new DemoService(messages);
  assert.equal(service.welcome.heartbeat.mode, "strict");
  assert.equal(service.scope, "user", "the hostile scene is an account without administrator rights");
  const rules = service.handle({ type: "get_rules", request: 1, after: null, limit: 500 }, 0).rules;
  const deny = rules.find((item) => item.decision !== "allow" && item.scope === "user");
  const refused = service.handle({ type: "revoke_rule", request: 2, rule: deny.id, policy_version: service.policyVersion }, 0);
  assert.equal(refused.error.code, "elevation_required");
  assert.equal(checkServerMessage(refused).ok, true);
  const done = service.handle({ type: "revoke_rule", request: 3, rule: own.id, policy_version: service.policyVersion }, 0);
  assert.equal(done.error, null);
  assert.equal(done.scope, "user", "the result names the scope of the removed rule (model v5)");
  assert.equal(checkServerMessage(done).ok, true);
});

test("demo revoke_rule (model v5): without administrator rights only the account's own user-scope rules", () => {
  const service = new DemoService(scene("busy", "apps-busy", "history-busy"));
  assert.equal(service.scope, "user");
  const rules = service.handle({ type: "get_rules", request: 1, after: null, limit: 500 }, 0).rules;
  const machine = rules.find((item) => item.scope === undefined && item.created_by.sid !== "another_user");
  const other = rules.find((item) => item.created_by.sid === "another_user");
  for (const target of [machine, other]) {
    const refused = service.handle({ type: "revoke_rule", request: 2, rule: target.id, policy_version: service.policyVersion }, 0);
    assert.equal(refused.error.code, "elevation_required", `rule ${target.id}`);
    assert.equal(refused.scope, undefined, "no scope with an error");
    assert.equal(checkServerMessage(refused).ok, true);
  }
  // an administrator (the queue answers with the scope "machine") removes a rule for every user
  const admin = new DemoService(scene("queue", "apps-busy", "history-busy"));
  assert.equal(admin.scope, "machine");
  const done = admin.handle({ type: "revoke_rule", request: 3, rule: machine.id, policy_version: admin.policyVersion }, 0);
  assert.equal(done.error, null);
  assert.equal(done.scope, "machine");
  assert.equal(checkServerMessage(done).ok, true);
});

test("whose processes a rule binds (model v5): own account, another account, every user; only an administrator removes the last two", () => {
  const own = rule("deny", {}, { scope: "user", created_by: { sid: "S-1-5-21-1-2-3-1001", session: 1, elevated: false } });
  const other = rule("deny", {}, { scope: "user", created_by: { sid: "another_user", session: 2, elevated: false } });
  const machine = rule("deny", {}, { created_by: { sid: "S-1-5-21-1-2-3-1001", session: 1, elevated: true } });
  assert.equal(ruleReach(own), "user");
  assert.equal(ruleReach(other), "other_user");
  assert.equal(ruleReach(machine), "machine", "a rule without the field is a machine rule");
  assert.equal(ruleReach({ ...machine, scope: "everyone" }), "machine", "an unknown scope is not narrowed");
  assert.equal(revokeNeedsAdmin(own), false);
  assert.equal(revokeNeedsAdmin(other), true);
  assert.equal(revokeNeedsAdmin(machine), true);
  // the refusal names its cause when the rule shows it
  assert.equal(revokeOutcome("elevation_required", own).key, "apps.revoke.err.elevation_required");
  assert.equal(revokeOutcome("elevation_required", other).key, "apps.revoke.err.elevation_required.other_user");
  assert.equal(revokeOutcome("elevation_required", machine).key, "apps.revoke.err.elevation_required.machine");
  // the result's scope, seen from this window
  assert.equal(revokedReach("machine", own), "machine");
  assert.equal(revokedReach("user", own), "user");
  assert.equal(revokedReach("user", other), "other_user");
  assert.equal(revokedReach(undefined, own), null, "an older service does not say");
  for (const key of ["apps.revoke.err.elevation_required.machine", "apps.revoke.err.elevation_required.other_user", "apps.revoke.done.scope",
    "apps.revoke.note.admin", "apps.reach.label", "apps.by.other.user", "apps.by.other.admin", "apps.key.reach", "apps.key.reach.note"]) {
    assert.ok(key in ru && key in en, key);
  }
  // a rule of another account never shows a SID, in either language
  for (const dict of [ru, en]) assert.ok(!/SID|S-1-/.test(dict["apps.by.other.user"] + dict["apps.by.other.admin"]));
});

test("a forced refusal is answered once, with the code", () => {
  for (const code of ["unauthorized", "policy_refused", "stale_policy"]) {
    const service = new DemoService(scene("busy", "apps-busy", "history-busy"), { forcedDecisionError: code });
    const target = service.handle({ type: "get_rules", request: 1, after: null, limit: 500 }, 0).rules[0];
    const reply = service.handle({ type: "revoke_rule", request: 2, rule: target.id, policy_version: service.policyVersion }, 0);
    assert.equal(reply.error.code, code);
    assert.equal(checkServerMessage(reply).ok, true, code);
  }
});
