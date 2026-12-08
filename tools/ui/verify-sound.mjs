// Real Chromium checks for the native-owned threat sound setting.
// The mock host records actions; it never invokes Windows or plays audio.
//   node tools/ui/verify-sound.mjs
// Artifacts: target/sound-verify/report.json and representative settings shots.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";
import { inspectLayout, settle } from "./shots.mjs";

const out = path.resolve("target/sound-verify");
fs.mkdirSync(out, { recursive: true });
const report = { at: new Date().toISOString(), checks: [], layouts: [], actions: [], errors: [], ok: false };
const check = (name, actual, expected = true) => {
  assert.deepEqual(actual, expected, name);
  report.checks.push(name);
  fs.writeFileSync(path.join(out, "progress.json"), JSON.stringify({ checks: report.checks, last: name }, null, 2));
};
const server = await startServer({ port: 0 });
const browser = await puppeteer.launch({
  executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe",
  headless: true,
  args: ["--no-first-run", "--no-default-browser-check"],
});
const toggle = '[data-focus-key="settings:sound"]';
const preview = '[data-focus-key="settings-sound-preview"]';
const entries = [];
let remembered = false;
let locale = "ru";
let acknowledge = true;

function hello(entry, patch = {}) {
  const envelope = { t: "hello", host_version: "0.1.0", locale, dev_mode: false, capture_excluded: false,
    ...(entry.supported ? { sound_enabled: remembered } : {}), ...patch };
  return entry.page.evaluate((value) => globalThis.__receiveHost(value), envelope);
}
async function broadcast(patch = {}) {
  await Promise.all(entries.filter((entry) => entry.ready && !entry.page.isClosed()).map((entry) => hello(entry, patch)));
}
function watch(page) {
  page.on("pageerror", (error) => report.errors.push(error.message));
  page.on("console", (message) => { if (message.type() === "error") report.errors.push(message.text()); });
  page.on("requestfailed", (request) => { if (!request.failure()?.errorText.includes("ERR_ABORTED")) report.errors.push(`request failed: ${request.url()}`); });
}
async function pageFor(name, { supported = true, popup = false } = {}) {
  const page = await browser.newPage();
  const entry = { page, name, ready: false, supported, service: [] };
  entries.push(entry);
  watch(page);
  await page.setRequestInterception(true);
  page.on("request", (request) => {
    if (request.url().startsWith(`${server.url}/`) || request.url().startsWith("data:")) request.continue();
    else { report.errors.push(`external request: ${request.url()}`); request.abort(); }
  });
  await page.exposeFunction("__postHost", async (envelope) => {
    if (envelope.t === "ready") { entry.ready = true; await hello(entry); }
    else if (envelope.t === "send") entry.service.push(envelope.message);
    else if (envelope.t === "ui") {
      report.actions.push({ page: name, ...envelope });
      if (envelope.action === "set_sound") {
        assert.equal(typeof envelope.value, "boolean", "native mute receives an exact boolean");
        if (acknowledge) { remembered = envelope.value; await broadcast(); }
      } else if (envelope.action === "set_locale") {
        assert.ok(["ru", "en"].includes(envelope.value));
        locale = envelope.value;
        await broadcast();
      } else if (envelope.action === "preview_sound") {
        assert.equal(envelope.value, null, "sound preview has no user-controlled payload");
      }
    }
  });
  await page.evaluateOnNewDocument(() => {
    const listeners = new Set();
    globalThis.__audioCalls = 0;
    const forbidden = function () { globalThis.__audioCalls++; throw new Error("Browser audio is forbidden in the native sound check"); };
    for (const name of ["Audio", "AudioContext", "webkitAudioContext"]) Object.defineProperty(globalThis, name, { configurable: true, writable: true, value: forbidden });
    HTMLMediaElement.prototype.play = forbidden;
    globalThis.chrome ??= {};
    globalThis.chrome.webview = {
      postMessage: (envelope) => { void globalThis.__postHost(envelope); },
      addEventListener: (type, listener) => { if (type === "message") listeners.add(listener); },
      removeEventListener: (type, listener) => { if (type === "message") listeners.delete(listener); },
    };
    globalThis.__receiveHost = (data) => { for (const listener of listeners) listener({ data }); };
  });
  await page.setViewport(popup ? { width: 600, height: 400 } : { width: 1440, height: 960 });
  await page.goto(`${server.url}/${popup ? "popup.html" : "#/settings"}`, { waitUntil: "networkidle0" });
  if (!popup) await page.click('[data-focus-key="settings-tab:notifications"]');
  return entry;
}
async function checked(page, value) {
  await page.waitForFunction((selector, expected) => document.querySelector(selector)?.checked === expected, { polling: 20 }, toggle, value);
  await page.waitForFunction((selector, expected) => document.querySelector(selector)?.disabled === !expected, { polling: 20 }, preview, value);
}
async function popupProbe(entry) {
  // The popup has no duplicate settings controls. Exercise its actual transport,
  // validator and reducer against the same hello broadcasts as the visible page.
  await entry.page.evaluate(async () => {
    const { createStore } = await import("/js/store.js");
    const { createClient, selectTransport } = await import("/js/transport/index.js");
    const store = createStore();
    globalThis.__soundProbe = { state: () => store.getState(), dropped: 0 };
    const client = createClient(selectTransport(), {
      onEnvelope: (env) => store.dispatch({ type: "envelope", env, mono: performance.now(), utc: Date.now() }),
      onDropped: () => { globalThis.__soundProbe.dropped++; },
    });
    globalThis.__soundProbe.client = client;
    client.start();
  });
}
async function reachable(page, selector, name) {
  await page.$eval(selector, (element) => element.scrollIntoView({ block: "center", inline: "nearest" }));
  await page.evaluate(() => new Promise(requestAnimationFrame));
  check(name, await page.$eval(selector, (element) => {
    const rect = element.getBoundingClientRect();
    const hit = document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2);
    return rect.width > 0 && rect.height > 0 && rect.left >= 0 && rect.right <= innerWidth + 1 && rect.top >= 0 && rect.bottom <= innerHeight + 1 && !!hit && (hit === element || element.contains(hit));
  }));
}

try {
  const main = await pageFor("main");
  const second = await pageFor("second-main");
  const popup = await pageFor("popup", { popup: true });
  await popupProbe(popup);
  await main.page.bringToFront();
  await checked(main.page, false);
  await checked(second.page, false);
  check("hello: saved mute state wins over defaults", await main.page.$eval(toggle, (element) => element.checked), false);
  check("mute: preview disabled", await main.page.$eval(preview, (element) => element.disabled));
  const previewBeforeMute = report.actions.filter((action) => action.action === "preview_sound").length;
  await main.page.$eval(preview, (element) => element.click());
  check("mute: disabled preview sends no action", report.actions.filter((action) => action.action === "preview_sound").length, previewBeforeMute);

  acknowledge = false;
  await main.page.click(toggle);
  await main.page.waitForFunction((selector) => !document.querySelector(selector).checked, {}, toggle);
  check("save: checkbox retains authoritative state until native confirmation", await main.page.$eval(toggle, (element) => element.checked), false);
  check("save: exact host action", report.actions.filter((action) => action.action === "set_sound").at(-1), { page: "main", t: "ui", action: "set_sound", value: true });
  remembered = true;
  acknowledge = true;
  await broadcast();
  await checked(main.page, true);
  await checked(second.page, true);
  await popup.page.waitForFunction(() => globalThis.__soundProbe.state().host?.soundEnabled === true);
  check("hello: main and second window synchronized", await second.page.$eval(toggle, (element) => element.checked));
  check("hello: popup bridge client accepts enabled state", await popup.page.evaluate(() => globalThis.__soundProbe.state().host.soundEnabled));
  await main.page.click(preview);
  await main.page.waitForFunction(() => true);
  check("preview: exactly one native action", report.actions.filter((action) => action.action === "preview_sound"), [{ page: "main", t: "ui", action: "preview_sound", value: null }]);

  await main.page.focus(toggle);
  await main.page.keyboard.press("Space");
  await checked(main.page, false);
  await checked(second.page, false);
  await popup.page.waitForFunction(() => globalThis.__soundProbe.state().host?.soundEnabled === false);
  check("keyboard: Space mutes once", report.actions.filter((action) => action.action === "set_sound").map((action) => action.value), [true, false]);
  check("keyboard: focus stays on sound control", await main.page.evaluate(() => document.activeElement?.dataset.focusKey), "settings:sound");
  await main.page.reload({ waitUntil: "networkidle0" });
  await main.page.click('[data-focus-key="settings-tab:notifications"]');
  await checked(main.page, false);
  check("reload: native saved mute restored", await main.page.$eval(toggle, (element) => element.checked), false);

  for (const value of ["false", 0, null, {}, []]) {
    await broadcast({ sound_enabled: value, locale: "en" });
    await checked(main.page, false);
    check(`malformed hello ${JSON.stringify(value)}: previous state retained`, await main.page.evaluate(() => document.documentElement.lang), "ru");
  }
  check("malformed hello: popup validator drops every bad type", await popup.page.evaluate(() => globalThis.__soundProbe.dropped), 5);
  check("malformed hello: popup state retained", await popup.page.evaluate(() => globalThis.__soundProbe.state().host.soundEnabled), false);
  await broadcast();

  const old = await pageFor("older-host", { supported: false });
  check("older host: unsupported sound controls hidden", await old.page.$(toggle), null);
  check("older host: unavailable state does not claim indefinite loading", await old.page.$eval(".settings-note", (element) => element.textContent.trim()), "Настройка звука сейчас недоступна.");
  await old.page.close();
  const demo = await browser.newPage();
  watch(demo);
  await demo.goto(`${server.url}/?demo=1&freeze=1#/settings`, { waitUntil: "networkidle0" });
  await demo.click('[data-focus-key="settings-tab:notifications"]');
  check("demo: native sound controls hidden", await demo.$(toggle), null);
  await demo.close();
  await main.page.bringToFront();

  remembered = true;
  await broadcast();
  for (const theme of ["light", "space"]) {
    await main.page.evaluate(async (theme) => (await import("/js/preferences.js")).savePreferences({ theme, motion: false }), theme);
    for (const language of ["ru", "en"]) {
      locale = language;
      await broadcast();
      await main.page.waitForFunction((expected) => document.documentElement.lang === expected, {}, language);
      check(`${theme}/${language}: concise localized sound label`, await main.page.$eval(toggle, (element) => [...element.labels].map((label) => label.innerText.trim()).filter(Boolean).join(" ")), language === "ru" ? "Звук при угрозах" : "Threat alert sound");
      check(`${theme}/${language}: localized preview label`, await main.page.$eval(preview, (element) => element.textContent.trim()), language === "ru" ? "Проверить звук" : "Test sound");
      for (const [profile, physicalWidth, physicalHeight] of [["desktop", 1904, 957], ["laptop", 1350, 645]]) {
        for (const scale of [1.25, 1.5, 2]) {
          const name = `${profile}-${scale * 100}-${theme}-${language}`;
          await main.page.setViewport({ width: Math.floor(physicalWidth / scale), height: Math.floor(physicalHeight / scale), deviceScaleFactor: scale });
          await settle(main.page);
          check(`${name}: layout`, (await main.page.evaluate(inspectLayout)).filter((message) => !message.startsWith("WARN")), []);
          await reachable(main.page, toggle, `${name}: toggle reachable`);
          await reachable(main.page, preview, `${name}: preview reachable`);
          check(`${name}: translated keys complete`, await main.page.evaluate(async () => [...(await import("/js/i18n/index.js")).missingKeys]), []);
          report.layouts.push(name);
          if (profile === "laptop" && scale === 2 || profile === "desktop" && scale === 1.25) await main.page.screenshot({ path: path.join(out, `${name}.png`) });
        }
      }
    }
  }
  for (const entry of entries.filter((entry) => !entry.page.isClosed())) {
    check(`${entry.name}: sound UI does not mutate service`, entry.service.filter((message) => !message.type.startsWith("get_")), []);
    check(`${entry.name}: no browser audio playback`, await entry.page.evaluate(() => globalThis.__audioCalls), 0);
    check(`${entry.name}: no localStorage sound preference`, await entry.page.evaluate(() => Object.entries(localStorage).filter(([key, value]) => /sound|mute/i.test(`${key} ${value}`))), []);
  }
  check("browser: no page, console, CSP or network errors", report.errors, []);
  report.ok = true;
  console.log(`${report.checks.length} sound checks passed; ${report.layouts.length} layouts, two themes and languages, 125/150/200%. Native playback mocked; no audio played.`);
} catch (error) {
  report.failure = error.stack ?? String(error);
  throw error;
} finally {
  fs.writeFileSync(path.join(out, "report.json"), JSON.stringify(report, null, 2));
  await browser.close();
  await server.close();
}
