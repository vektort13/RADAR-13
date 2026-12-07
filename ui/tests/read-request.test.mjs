import assert from "node:assert/strict";
import { test } from "node:test";
import { createReadRequest, READ_RETRY_MS } from "../js/read-request.js";

function harness() {
  const requests = [];
  let notifications = 0;
  const load = createReadRequest({ request: (message) => new Promise((resolve, reject) => requests.push({ message, resolve, reject })), onChange: () => { notifications++; } });
  return { load, requests, notifications: () => notifications };
}
const flush = async () => { await Promise.resolve(); await Promise.resolve(); };
const activity = { type: "get_activity", from_utc_ms: 0, bucket_ms: 60_000, buckets: 60 };

test("a transient chart failure retries in the same minute without overlapping requests", async () => {
  const { load, requests } = harness();
  load.update("minute-1", activity, 0);
  load.update("minute-1", activity, 1000);
  assert.equal(requests.length, 1);
  requests[0].reject(new Error("temporarily unavailable"));
  await flush();
  assert.equal(load.state, "failed");
  load.update("minute-1", activity, READ_RETRY_MS - 1);
  assert.equal(requests.length, 1);
  load.update("minute-1", activity, READ_RETRY_MS);
  assert.equal(requests.length, 2);
  requests[1].resolve({});
  await flush();
  assert.equal(load.state, "done");
  load.update("minute-1", activity, 59_999);
  assert.equal(requests.length, 2);
});

test("a reconnect or new minute refreshes data, while old completions cannot replace its state", async () => {
  const { load, requests, notifications } = harness();
  load.update("connection-1", activity, 0);
  load.update("connection-2", activity, 10);
  requests[0].reject(new Error("old connection"));
  await flush();
  assert.equal(load.state, "loading");
  assert.equal(notifications(), 0);
  requests[1].resolve({});
  await flush();
  assert.equal(load.state, "done");
  load.update("connection-2:minute-2", activity, 100);
  assert.equal(requests.length, 3);
});

test("switching a category away and back does not accept a previous attempt's completion", async () => {
  const { load, requests } = harness();
  load.update("services", activity, 0);
  load.update("installed", activity, 1);
  load.update("services", activity, 2);
  requests[0].resolve({});
  await flush();
  assert.equal(load.state, "loading");
  requests[2].reject(new Error("current request"));
  await flush();
  assert.equal(load.state, "failed");
});

test("a synchronous read failure is recoverable, and decisions are never automatically retried", async () => {
  let calls = 0;
  const load = createReadRequest({ request: () => { calls++; throw new Error("host busy"); } });
  load.update("key", activity, 0);
  await flush();
  assert.equal(load.state, "failed");
  load.update("key", activity, READ_RETRY_MS);
  await flush();
  assert.equal(calls, 2);
  assert.throws(() => load.update("decision", { type: "decide" }, 0), /only read requests/);
  assert.equal(calls, 2);
});
