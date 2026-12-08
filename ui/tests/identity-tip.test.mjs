import { test } from "node:test";
import assert from "node:assert/strict";
import { identityTipData, recordIdentity } from "../js/components/identity-tip.js";

test("identity hints use observed accounts and a valid MD5 only", () => {
  const app = { path: "C:\\Tools\\radar.exe", run_as: "LAB\\last", md5: "ABCDEF0123456789ABCDEF0123456789" };
  assert.deepEqual(identityTipData(app, ["LAB\\alice", "LAB\\alice", "LAB\\bob"]), {
    path: app.path, users: ["LAB\\alice", "LAB\\bob"], md5: "abcdef0123456789abcdef0123456789",
  });
  assert.deepEqual(identityTipData({ ...app, md5: "not-a-hash" }), { path: app.path, users: [app.run_as], md5: null });
  assert.equal(identityTipData({ path: app.path }).md5, null);
});

test("identity hint metadata keeps long paths and exposes hostile control characters", () => {
  const path = `C:\\${"long-folder\\".repeat(28)}<app>\u202E.exe`;
  const data = identityTipData({ path, run_as: "LAB\\<user>\n" });
  assert.ok(data.path.length > 300);
  assert.equal(data.path, path.replace("\u202E", "[U+202E]"));
  assert.equal(data.users[0], "LAB\\<user>[U+000A]");
});

test("record hints never infer a same-named application's metadata", () => {
  const app = { path: "C:\\Correct\\app.exe", run_as: "LAB\\owner" };
  assert.equal(recordIdentity({ body: { type: "observation", app } }), app);
  assert.equal(recordIdentity({ body: { type: "observation", app: null, observation: { kind: { image: "C:\\Other\\app.exe" } } } }), null);
  assert.equal(recordIdentity({ body: { type: "observation", app: null, observation: { kind: { type: "process_exited", process: { pid: 12 } } } } }), null);
  assert.deepEqual(recordIdentity({ body: { type: "policy", change: { rule: { subject: { app: app.path } } } } }), { path: app.path });
});
