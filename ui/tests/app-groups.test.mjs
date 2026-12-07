import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { APP_CATEGORIES, appCategory, categoryCounts, grouped, ruleIdentity, signatureTrust } from "../js/app-groups.js";
import { appRows } from "../js/views/apps-model.js";
import { checkPageClientMessage, isAppIdentity } from "../js/transport/envelope.js";
import { DemoService, T0 } from "../js/transport/demo.js";
import { initialState, reduce } from "../js/store.js";

const busy = JSON.parse(readFileSync(new URL("../demo/busy.json", import.meta.url), "utf8"));
const apps = JSON.parse(readFileSync(new URL("../demo/apps-busy.json", import.meta.url), "utf8")).find((message) => message.type === "apps").apps;

test("groups preserve roles and exact directory boundaries, with unknown origins kept separate", () => {
  const cases = [
    [{ path_class: "system" }, "system"],
    [{ path_class: "system", service: "Dnscache" }, "service"],
    [{ path_class: "system", service: "Net", category: "driver" }, "driver"],
    [{ path_class: "program_files" }, "installed"],
    [{ path_class: "user_profile", category: "installed" }, "installed"],
    [{ path: "D:\\PortableApps\\Editor\\app.exe" }, "portable"],
    [{ path: "D:\\PortableTools\\app.exe" }, "other"],
    [{ path: "C:\\Users\\a\\Downloads\\setup.exe" }, "other"],
    [{ path: "C:\\Users\\a\\AppData\\Local\\Programs\\Tool\\app.exe" }, "installed"],
  ];
  for (const [app, expected] of cases) assert.equal(appCategory(app), expected);
  assert.equal(appCategory(ruleIdentity({ subject: { app: "C:\\host.exe", service: "Host" } })), "service");
});

test("application group filters intersect search and scope, and all groups partition the rows", () => {
  const all = appRows({ apps, rules: [] });
  assert.equal(grouped(all.rows, (row) => row.summary.app).flatMap((group) => group.items).length, apps.length);
  assert.equal(APP_CATEGORIES.reduce((n, group) => n + all.categories[group], 0), apps.length);
  for (const category of APP_CATEGORIES) {
    const selected = appRows({ apps, rules: [], category });
    assert.ok(selected.rows.every((row) => row.category === category));
    assert.equal(selected.rows.length, all.categories[category]);
  }
  const known = apps.find((row) => row.app.md5);
  assert.ok(appRows({ apps, rules: [], query: known.app.md5 }).rows.some((row) => row.key === known.app.key));
  assert.ok(appRows({ apps, rules: [], query: "LAB\\user" }).rows.length > 0);
  assert.equal(categoryCounts(apps, (row) => row.app).all, apps.length);
});

test("verified signature trust needs a successful check, a trusted signer and its identity", () => {
  for (const signature of ["unknown", "unsigned", "untrusted", "trusted"]) {
    for (const trusted of [false, true]) for (const subject of ["", "Vendor"]) {
      const result = signatureTrust({ signature, signer: { trusted, subject } });
      assert.equal(result === "verified", signature === "trusted" && trusted && subject.length > 0);
    }
  }
  assert.equal(signatureTrust({ signature: "unsigned" }), "unsigned");
  const app = apps[0].app;
  assert.ok(isAppIdentity(app));
  assert.equal(isAppIdentity({ ...app, md5: "invalid" }), false);
  assert.equal(isAppIdentity({ ...app, category: "made_up" }), false);
});

test("activity requests validate the optional category and demo aggregation applies it to all metrics", () => {
  const request = { type: "get_activity", request: 1, from_utc_ms: Math.floor((T0 - 3_600_000) / 60_000) * 60_000, to_utc_ms: T0, bucket_ms: 60_000 };
  assert.ok(checkPageClientMessage(request).ok);
  assert.ok(checkPageClientMessage({ ...request, category: "service" }).ok);
  assert.equal(checkPageClientMessage({ ...request, category: "all" }).ok, false);
  const service = new DemoService(busy);
  const replies = APP_CATEGORIES.map((category) => service.getActivity({ ...request, category }, T0));
  assert.ok(replies.every((reply, index) => reply.category === APP_CATEGORIES[index]));
  const observations = busy.find((message) => message.type === "events").records.filter((record) => record.body.type === "observation" && record.at.utc_ms >= request.from_utc_ms && record.at.utc_ms < request.to_utc_ms);
  for (const reply of replies) {
    const matching = observations.filter((record) => appCategory(record.body.app) === reply.category);
    assert.equal(reply.buckets.reduce((sum, bucket) => sum + bucket.suspicious, 0), matching.filter((record) => record.body.risk?.level === "suspicious").length);
  }
});

test("category replies cannot replace the general chart or a newer reply; restart clears group cache", () => {
  const welcome = busy.find((message) => message.type === "welcome");
  const envelope = (state, message) => reduce(state, { type: "envelope", env: { t: "msg", message }, mono: 1000, utc: T0 });
  let state = reduce(initialState(), { type: "envelope", env: { t: "link", state: "connected", detail: null }, mono: 0, utc: T0 });
  state = envelope(state, welcome);
  const common = busy.find((message) => message.type === "activity");
  state = envelope(state, common);
  const original = state.activity;
  state = envelope(state, { ...common, category: "service", request: 20 });
  state = envelope(state, { ...common, category: "service", request: 10 });
  assert.equal(state.activity, original);
  assert.equal(state.activityGroups.service.request, 20);
  state = envelope(state, { ...welcome, heartbeat: { ...welcome.heartbeat, generation: welcome.heartbeat.generation + 1 } });
  assert.deepEqual(state.activityGroups, {});
  assert.equal(state.activity, null);
});
