// Exercise popup data loading through its real native bridge and demo service.
// The microtask guard makes an immediate retry loop fail without hanging Chromium.
import assert from "node:assert/strict";
import fs from "node:fs";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";

const server = await startServer({ port: 0 });
const browser = await puppeteer.launch({ executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe", headless: true });
fs.mkdirSync("target/popup-retries", { recursive: true });
const report = [];
try {
  for (const locale of ["ru", "en"]) {
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    await page.setViewport({ width: 600, height: 400 });
    await page.evaluateOnNewDocument(() => {
      const listeners = new Set(), queued = [], failing = new Set();
      let post = null, welcome = null, latest = null, stale = true, hold = false, refuse = true;
      const audit = { sends: [], starved: false, held: [] };
      globalThis.__popupRetryAudit = audit;
      const originalQueue = globalThis.queueMicrotask.bind(globalThis);
      let microtasks = 0;
      globalThis.queueMicrotask = (callback) => {
        if (++microtasks > 100) { audit.starved = true; return; }
        originalQueue(callback);
      };
      setInterval(() => { microtasks = 0; }, 100);
      const deliver = (env) => { for (const listener of listeners) listener({ data: env }); };
      globalThis.chrome ??= {};
      globalThis.chrome.webview = {
        addEventListener: (_, listener) => listeners.add(listener),
        removeEventListener: (_, listener) => listeners.delete(listener),
        postMessage: (env) => { if (post) post(env); else queued.push(env); },
      };
      void import(`${location.origin}/js/transport/demo.js`).then(({ createDemoTransport }) => {
        const demo = createDemoTransport({ scene: "busy" });
        demo.start((env) => {
          if (env.t === "msg" && env.message.type === "welcome") welcome = structuredClone(env.message);
          if (env.t === "msg" && env.message.heartbeat) latest = structuredClone(env.message.heartbeat);
          if (env.t === "fresh" && stale) env = { t: "fresh", fresh: false, reason: "stale_heartbeat", age_ms: 10000 };
          if (env.t === "msg" && failing.delete(env.message.request)) {
            deliver({ t: "msg", message: { type: "error", request: env.message.request, error: { code: "unavailable", message: "temporary popup read failure" } } });
            return;
          }
          deliver(env);
        });
        post = (env) => {
          if (env.t === "send") {
            audit.sends.push(structuredClone(env.message));
            if (env.message.type === "get_events") {
              if (hold) { audit.held.push(structuredClone(env.message)); return; }
              if (refuse) failing.add(env.message.request);
            }
          }
          demo.post(env);
        };
        audit.fresh = () => { stale = false; deliver({ t: "fresh", fresh: true, reason: "ok", age_ms: 0 }); };
        audit.hold = () => { hold = true; };
        audit.reconnect = () => {
          stale = false; hold = false; refuse = false;
          deliver({ t: "link", state: "lost", detail: "test disconnect" });
          deliver({ t: "link", state: "connected", detail: null });
          deliver({ t: "msg", message: { ...welcome, heartbeat: latest } });
          deliver({ t: "fresh", fresh: true, reason: "ok", age_ms: 0 });
          for (const message of audit.held.splice(0)) deliver({ t: "msg", message: { type: "error", request: message.request, error: { code: "unavailable", message: "old connection" } } });
        };
        for (const env of queued) post(env);
      });
    });
    await page.goto(`${server.url}/popup.html?lang=${locale}`, { waitUntil: "networkidle0" });
    await page.waitForSelector(".pcard");
    await new Promise((done) => setTimeout(done, 1100));
    assert.equal(await page.evaluate(() => globalThis.__popupRetryAudit.starved), false, "a stale popup must leave the browser responsive");
    assert.equal(await page.evaluate(() => globalThis.__popupRetryAudit.sends.length), 0, "stale freshness must not request journal data");
    const counts = async () => page.evaluate(() => {
      const map = {};
      for (const message of globalThis.__popupRetryAudit.sends) if (message.type === "get_events") {
        const key = String(message.before_seq); map[key] = (map[key] ?? 0) + 1;
      }
      return map;
    });
    const advance = async () => page.evaluate(async () => {
      const clock = await import("/js/clock.js");
      const { READ_RETRY_MS } = await import("/js/read-request.js");
      clock.freeze(clock.now(), clock.mono() + READ_RETRY_MS + 1);
    });
    await page.evaluate(() => globalThis.__popupRetryAudit.fresh());
    await page.waitForFunction(() => globalThis.__popupRetryAudit.sends.some((message) => message.type === "get_events"));
    await new Promise((done) => setTimeout(done, 1100));
    const first = await counts();
    assert.equal(first.null, 1, "one initial recent-history request");
    assert.equal(Object.keys(first).length, 3, "two prompt-specific records requested");
    assert.ok(Object.values(first).every((count) => count === 1), "failures do not retry immediately");
    for (let attempt = 2; attempt <= 4; attempt++) {
      await advance();
      await page.waitForFunction((expected) => globalThis.__popupRetryAudit.sends.filter((message) => message.type === "get_events" && message.before_seq === null).length === expected, {}, attempt);
      await new Promise((done) => setTimeout(done, 150));
      const current = await counts();
      assert.ok(Object.entries(current).every(([key, count]) => key === "null" || count === Math.min(attempt, 3)), "per-record retries stop after three attempts");
    }
    await page.evaluate(() => globalThis.__popupRetryAudit.hold());
    await advance();
    await page.waitForFunction(() => globalThis.__popupRetryAudit.held.length > 0);
    const before = await counts();
    await page.evaluate(() => globalThis.__popupRetryAudit.reconnect());
    await page.waitForFunction((count) => globalThis.__popupRetryAudit.sends.filter((message) => message.type === "get_events" && message.before_seq === null).length > count, {}, before.null);
    await new Promise((done) => setTimeout(done, 1100));
    const final = await counts();
    assert.equal(final.null, before.null + 1, "coalesced reconnect reloads recent history exactly once");
    await advance();
    await new Promise((done) => setTimeout(done, 1100));
    assert.deepEqual(await counts(), final, "old completion cannot invalidate a successful reconnect load");
    const sends = await page.evaluate(() => globalThis.__popupRetryAudit.sends);
    assert.ok(sends.every((message) => message.type === "get_events"), "recovery never repeats a decision");
    assert.equal(await page.evaluate(() => globalThis.__popupRetryAudit.starved), false, "no microtask starvation during retries or reconnect");
    assert.deepEqual(errors, [], `${locale}: no page exceptions`);
    await page.screenshot({ path: `target/popup-retries/${locale}.png` });
    report.push({ locale, requests: sends.length, counts: final, errors });
    console.log(`ok ${locale}: stale opening, retry cooldown, three-attempt record cap, in-flight reconnect and old completion; ${sends.length} reads, zero writes`);
    await page.close();
  }
} finally {
  fs.writeFileSync("target/popup-retries/report.json", JSON.stringify(report, null, 2));
  await browser.close(); await server.close();
}
