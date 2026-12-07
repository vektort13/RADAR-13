// Flag selectors, keyboard access and host-driven language changes in both windows.
import assert from "node:assert/strict";
import fs from "node:fs";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";
import { inspectLayout, settle } from "./shots.mjs";
import { createTranslator } from "../../ui/js/i18n/index.js";

const server = await startServer({ port: 0 });
const browser = await puppeteer.launch({ executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe", headless: true });
const errors = [];
const actions = [];
const hostPages = [];
let remembered = "ru";
fs.mkdirSync("design/shots/language", { recursive: true });

function watch(page) {
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => { if (message.type() === "error") errors.push(message.text()); });
}
async function attachHost(page) {
  const entry = { page, ready: false };
  hostPages.push(entry);
  watch(page);
  async function hello(target) {
    await target.page.evaluate((locale) => globalThis.__receiveHost({ t: "hello", host_version: "0.1.0", locale, dev_mode: false, capture_excluded: false }), remembered);
  }
  await page.exposeFunction("__postHost", async (envelope) => {
    if (envelope.t === "ready") { entry.ready = true; await hello(entry); }
    if (envelope.t === "ui") {
      actions.push(envelope);
      if (envelope.action === "set_locale") {
        assert.ok(["ru", "en"].includes(envelope.value));
        remembered = envelope.value;
        await Promise.all(hostPages.filter((target) => target.ready).map(hello));
      }
    }
    if (envelope.t === "send") assert.ok(envelope.message.type.startsWith("get_"), "language changes must not mutate service state");
  });
  await page.evaluateOnNewDocument(() => {
    const listeners = new Set();
    globalThis.chrome ??= {};
    globalThis.chrome.webview = {
      postMessage: (envelope) => { void globalThis.__postHost(envelope); },
      addEventListener: (type, listener) => { if (type === "message") listeners.add(listener); },
      removeEventListener: (type, listener) => { if (type === "message") listeners.delete(listener); },
    };
    globalThis.__receiveHost = (data) => { for (const listener of listeners) listener({ data }); };
  });
}
async function localeIs(page, locale) {
  await page.waitForFunction((expected) => document.documentElement.lang === expected, {}, locale);
}
async function selected(page, key, locale) {
  assert.equal(await page.$eval(`[data-focus-key="${key}:${locale}"]`, (el) => el.getAttribute("aria-checked")), "true");
}
async function layout(page, name) {
  await settle(page);
  assert.deepEqual((await page.evaluate(inspectLayout)).filter((message) => !message.startsWith("WARN")), [], name);
  assert.ok(await page.$$eval(".masthead a, .masthead button", (controls) => controls.every((el) => {
    const box = el.getBoundingClientRect();
    const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
    return box.left >= 0 && box.right <= innerWidth && box.top >= 0 && box.bottom <= innerHeight && hit && (hit === el || el.contains(hit));
  })), `masthead controls reachable: ${name}`);
}

try {
  const page = await browser.newPage();
  await page.setViewport({ width: 1440, height: 960 });
  await attachHost(page);
  await page.goto(`${server.url}/#/settings`, { waitUntil: "networkidle0" });
  const popup = await browser.newPage();
  await popup.setViewport({ width: 440, height: 760 });
  await attachHost(popup);
  await popup.goto(`${server.url}/popup.html`, { waitUntil: "networkidle0" });
  await page.bringToFront();
  await page.waitForSelector('[data-focus-key="language:ru"]');
  assert.deepEqual(await page.$$eval(".language-switch", (groups) => groups.map((group) => [...group.querySelectorAll("svg")].map((flag) => [flag.dataset.localeFlag, flag.namespaceURI, flag.getAttribute("aria-hidden")]))),
    Array.from({ length: 2 }, () => [["ru", "http://www.w3.org/2000/svg", "true"], ["en", "http://www.w3.org/2000/svg", "true"]]));
  assert.deepEqual(await page.$$eval(".settings .language-switch__name", (els) => els.map((el) => [el.textContent, el.lang])), [["Русский", "ru"], ["English", "en"]]);

  await page.click('[data-focus-key="language:en"]');
  await localeIs(page, "en"); await localeIs(popup, "en");
  await selected(page, "settings-language", "en");
  assert.equal(await page.evaluate(() => document.activeElement.dataset.focusKey), "language:en");
  assert.equal(await popup.title(), createTranslator("en")("prompt.popup.title"));
  await page.keyboard.press("ArrowLeft");
  await localeIs(page, "ru"); await localeIs(popup, "ru");
  assert.equal(await page.evaluate(() => document.activeElement.dataset.focusKey), "language:ru");
  await page.keyboard.press("End");
  await localeIs(page, "en"); await localeIs(popup, "en");
  await page.reload({ waitUntil: "networkidle0" });
  await localeIs(page, "en");
  await selected(page, "language", "en");
  await page.click('[data-focus-key="settings-language:ru"]');
  await localeIs(page, "ru"); await localeIs(popup, "ru");
  await selected(page, "language", "ru");
  assert.equal(await page.evaluate(() => document.activeElement.dataset.focusKey), "settings-language:ru");
  assert.equal(await popup.title(), createTranslator("ru")("prompt.popup.title"));
  assert.deepEqual(actions.filter((action) => action.action === "set_locale").map((action) => action.value), ["en", "ru", "en", "ru"]);
  await page.close(); await popup.close();
  console.log("Host bridge: both selectors, live popup hello, remembered locale after reload, native language names and keyboard focus passed.");

  let layouts = 0;
  for (const theme of ["light", "space"]) {
    const demo = await browser.newPage();
    watch(demo);
    await demo.evaluateOnNewDocument((value) => localStorage.setItem("radar13.appearance.v1", JSON.stringify({ theme: value, clock: true })), theme);
    await demo.goto(`${server.url}/?demo=1&freeze=1&scene=busy#/settings`, { waitUntil: "networkidle0" });
    for (const locale of ["ru", "en"]) {
      await demo.click(`[data-focus-key="language:${locale}"]`);
      await localeIs(demo, locale);
      for (const [profile, physicalWidth, physicalHeight] of [["desktop", 1904, 957], ["laptop", 1350, 645]]) {
        for (const scale of [1, 1.25, 1.5, 1.75, 2]) {
          const name = `${profile}-${scale * 100}-${theme}-${locale}`;
          await demo.setViewport({ width: Math.floor(physicalWidth / scale), height: Math.floor(physicalHeight / scale), deviceScaleFactor: scale });
          await layout(demo, name);
          if (scale === 1 && profile === "desktop" || scale === 2 && profile === "laptop") {
            await demo.screenshot({ path: `design/shots/language/${name}.png` });
          }
          layouts++;
        }
      }
      for (const view of ["overview", "apps", "history", "remote", "health", "settings"]) {
        await demo.evaluate((value) => { location.hash = `#/${value}`; }, view);
        await settle(demo);
        assert.equal(await demo.title(), createTranslator(locale)("doc.title", { view: createTranslator(locale)(`nav.${view}`) }));
      }
      assert.deepEqual(await demo.evaluate(async () => [...(await import("/js/i18n/index.js")).missingKeys]), []);
    }
    await demo.close();
  }
  assert.deepEqual(errors, []);
  console.log(`${layouts} settings layouts passed: two themes, two languages, two screen profiles, 100/125/150/175/200%, clock and developer marker enabled. No missing translation keys.`);
} finally { await browser.close(); await server.close(); }
