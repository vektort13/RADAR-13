// Exercise the real page/client with a local host simulator: temporary read failures
// and a complete disconnect/reconnect delivered within one browser task.
import assert from "node:assert/strict";
import fs from "node:fs";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";

const server = await startServer({ port: 0 });
const browser = await puppeteer.launch({ executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe", headless: true });
fs.mkdirSync("target/reconnect-audit", { recursive: true });
try {
  for (const locale of ["ru", "en"]) {
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    await page.setViewport({ width: 1280, height: 800 });
    await page.evaluateOnNewDocument(() => {
      const listeners = new Set(), queued = [], failed = new Set(), pendingFailures = new Set();
      let send = null, welcome = null, latest = null;
      const audit = { sends: [], failures: 0 };
      const deliver = (env) => { for (const listener of listeners) listener({ data: env }); };
      globalThis.chrome ??= {};
      globalThis.chrome.webview = {
        addEventListener: (_, listener) => listeners.add(listener),
        removeEventListener: (_, listener) => listeners.delete(listener),
        postMessage: (env) => { if (send) send(env); else queued.push(env); },
      };
      globalThis.__reconnectAudit = audit;
      void import(`${location.origin}/js/transport/demo.js`).then(({ createDemoTransport }) => {
        const demo = createDemoTransport({ scene: "busy" });
        demo.start((env) => {
          if (env.t === "msg" && env.message.type === "welcome") welcome = structuredClone(env.message);
          if (env.t === "msg" && env.message.heartbeat) latest = structuredClone(env.message.heartbeat);
          if (env.t === "msg" && pendingFailures.delete(env.message.request)) {
            audit.failures++;
            deliver({ t: "msg", message: { type: "error", request: env.message.request, error: { code: "unavailable", message: "temporary read failure" } } });
            return;
          }
          deliver(env);
        });
        send = (env) => {
          if (env.t === "send") {
            audit.sends.push(structuredClone(env.message));
            if (env.message.type === "get_activity") {
              const group = env.message.category ?? "all";
              if (!failed.has(group)) { failed.add(group); pendingFailures.add(env.message.request); }
            }
          }
          demo.post(env);
        };
        audit.reconnect = () => {
          deliver({ t: "link", state: "lost", detail: "test disconnect" });
          deliver({ t: "link", state: "connected", detail: null });
          deliver({ t: "msg", message: { ...welcome, heartbeat: latest } });
          deliver({ t: "fresh", fresh: true, reason: "ok", age_ms: 0 });
        };
        for (const env of queued) send(env);
      });
    });
    await page.goto(`${server.url}/?lang=${locale}`, { waitUntil: "networkidle0" });
    const failedText = await page.evaluate(async (locale) => (await import("/js/i18n/index.js")).createTranslator(locale)("overview.act.failed"), locale);
    await page.waitForFunction((text) => document.body.innerText.includes(text), {}, failedText);
    const advance = async () => page.evaluate(async () => {
      const clock = await import("/js/clock.js");
      const { READ_RETRY_MS } = await import("/js/read-request.js");
      clock.freeze(clock.now(), clock.mono() + READ_RETRY_MS);
    });
    await advance();
    await page.waitForFunction(() => globalThis.__reconnectAudit.sends.filter((m) => m.type === "get_activity" && m.category === undefined).length === 2);
    await page.waitForFunction((text) => !document.body.innerText.includes(text) && document.querySelector(".act__svg"), {}, failedText);
    await page.click('[data-focus-key="chart-group-menu"]');
    await page.click('[data-focus-key="chart-group:service"]');
    await page.waitForFunction((text) => document.body.innerText.includes(text), {}, failedText);
    await advance();
    await page.waitForFunction(() => globalThis.__reconnectAudit.sends.filter((m) => m.type === "get_activity" && m.category === "service").length === 2);
    await page.waitForFunction((text) => !document.body.innerText.includes(text), {}, failedText);
    const before = await page.evaluate(() => globalThis.__reconnectAudit.sends.filter((m) => m.type === "get_events").length);
    await page.evaluate(() => globalThis.__reconnectAudit.reconnect());
    await page.waitForFunction((count) => globalThis.__reconnectAudit.sends.filter((m) => m.type === "get_events").length > count, {}, before);
    const sends = await page.evaluate(() => globalThis.__reconnectAudit.sends);
    assert.ok(sends.every((message) => message.type.startsWith("get_")), "recovery must not replay a decision");
    assert.deepEqual(errors, [], `${locale}: console errors`);
    await page.screenshot({ path: `target/reconnect-audit/${locale}.png` });
    console.log(`ok ${locale}: chart retry, category retry, coalesced reconnect; ${sends.length} read requests, zero writes`);
    await page.close();
  }
} finally { await browser.close(); await server.close(); }
