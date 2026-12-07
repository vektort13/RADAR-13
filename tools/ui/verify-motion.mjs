// Real Chromium motion/regression probe. No service mutations, no external requests.
//   node tools/ui/verify-motion.mjs
// Artifacts: target/motion-verify/{report.json,filmstrip/*.jpg,*.png}.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";
import { installCapture, takeSends } from "./sends.mjs";

const out = path.resolve("target/motion-verify");
fs.mkdirSync(path.join(out, "filmstrip"), { recursive: true });
const report = { at: new Date().toISOString(), checks: [], samples: [], frames: [], errors: [], ok: false };
const server = await startServer({ port: 0 });
const browser = await puppeteer.launch({ executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe", headless: true, args: ["--no-first-run", "--no-default-browser-check"] });
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const check = (name, actual, expected = true) => { assert.deepEqual(actual, expected, name); report.checks.push(name); };
const settled = (page) => page.waitForFunction(() => !document.getAnimations().some((a) => a.id.startsWith("r13:") && a.playState === "running"), { timeout: 2000, polling: 20 });

async function createPage(theme = "light", locale = "ru", scale = 1) {
  const page = await browser.newPage();
  page.on("pageerror", (error) => report.errors.push(error.message));
  page.on("console", (message) => { if (message.type() === "error") report.errors.push(message.text()); });
  await page.setRequestInterception(true);
  page.on("request", (request) => {
    if (request.url().startsWith(`${server.url}/`) || request.url().startsWith("data:")) request.continue();
    else { report.errors.push(`external request: ${request.url()}`); request.abort(); }
  });
  await page.evaluateOnNewDocument((value) => {
    localStorage.setItem("radar13.appearance.v1", JSON.stringify({ theme: value, motion: true }));
    globalThis.__motionAnimations = [];
    const original = Element.prototype.animate;
    Element.prototype.animate = function (...args) {
      const animation = original.apply(this, args);
      globalThis.__motionAnimations.push({ animation, target: this, at: performance.now() });
      return animation;
    };
  }, theme);
  await page.setViewport({ width: Math.floor(1904 / scale), height: Math.floor(957 / scale), deviceScaleFactor: scale });
  await installCapture(page);
  await page.goto(`${server.url}/?demo=1&freeze=1&scene=busy&lang=${locale}#/overview`, { waitUntil: "networkidle0" });
  await page.waitForSelector(".act__svg");
  await page.evaluate(() => document.fonts.ready);
  await settled(page);
  return page;
}

// Sample frames in the page, avoiding screenshot round-trips that can consume the
// entire animation. This checks actual interpolated opacity/transform and final DOM.
async function sample(page, name, selector, action, kind) {
  const result = await page.evaluate(async ({ selector, action, kind }) => {
    const frames = [];
    const animations = [];
    const start = performance.now();
    if (action.route) location.hash = action.route;
    else if (action.click) {
      const control = document.querySelector(action.click);
      control?.focus({ preventScroll: true });
      control?.click();
    } else if (action.escape) document.querySelector(action.escape)?.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    else if (action.toast) (await import("/js/components/toast.js")).toast(action.toast, { lifetimeMs: action.lifetimeMs ?? 1200 });
    else if (action.tip) (await import("/js/components/tooltip.js")).showTip(action.tip, { x: 30, y: 140 });
    else if (action.hideTip) (await import("/js/components/tooltip.js")).hideTip();
    else if (action.window) dispatchEvent(new CustomEvent(`r13:window-${action.window}`, { detail: { durationMs: 120 } }));
    for (;;) {
      await new Promise(requestAnimationFrame);
      const now = performance.now();
      const target = document.querySelector(selector);
      const current = target?.getAnimations({ subtree: true }).filter((a) => a.id.startsWith(`r13:${kind}:`)) ?? [];
      for (const animation of current) if (!animations.some((a) => a.id === animation.id)) animations.push({ id: animation.id, duration: animation.effect.getTiming().duration });
      if (target) {
        const css = getComputedStyle(target);
        const rect = target.getBoundingClientRect();
        frames.push({ at: Math.round(now - start), opacity: +css.opacity, transform: css.transform, left: +rect.left.toFixed(2), top: +rect.top.toFixed(2), width: +rect.width.toFixed(2), active: current.map((a) => a.id), inert: target.inert, hidden: target.getAttribute("aria-hidden"), pointerEvents: css.pointerEvents });
      } else frames.push({ at: Math.round(now - start), absent: true });
      if (now - start >= 450) break;
    }
    return { frames, animations };
  }, { selector, action, kind });
  report.samples.push({ name, ...result });
  check(`${name}: expected transition starts`, result.animations.some((a) => a.id.startsWith(`r13:${kind}:`)));
  check(`${name}: finite responsive duration`, result.animations.every((a) => typeof a.duration === "number" && a.duration > 0 && a.duration <= 300));
  check(`${name}: at least one interpolated frame`, result.frames.some((f) => f.opacity > 0 && f.opacity < 1));
  await settled(page);
  return result;
}

async function layout(page, name) {
  check(`${name}: no horizontal document overflow`, await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
  check(`${name}: navigation remains clickable`, await page.$$eval(".masthead a", (links) => links.filter((el) => el.checkVisibility()).every((el) => {
    const r = el.getBoundingClientRect();
    const hit = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
    return r.left >= 0 && r.right <= innerWidth && r.top >= 0 && r.bottom <= innerHeight && !!hit && (hit === el || el.contains(hit));
  })));
  check(`${name}: no stale motion blockers`, await page.$$eval(".motion-leaving", (els) => els.length), 0);
  check(`${name}: no missing locale text`, await page.evaluate(() => !/\[\[[\w.:-]+\]\]/.test(document.body.innerText)));
}

try {
  const page = await createPage();
  await takeSends(page);
  const cdp = await page.createCDPSession();
  let recording = true;
  const pendingFrames = [];
  cdp.on("Page.screencastFrame", (event) => {
    void cdp.send("Page.screencastFrameAck", { sessionId: event.sessionId });
    if (!recording || report.frames.length >= 90) return;
    const name = `${String(report.frames.length).padStart(3, "0")}.jpg`;
    report.frames.push({ file: `filmstrip/${name}`, timestamp: event.metadata.timestamp });
    pendingFrames.push(fs.promises.writeFile(path.join(out, "filmstrip", name), Buffer.from(event.data, "base64")));
  });
  await cdp.send("Page.startScreencast", { format: "jpeg", quality: 75, maxWidth: 960, maxHeight: 640, everyNthFrame: 1 });
  await sample(page, "main route", "#view", { route: "#/settings" }, "view");
  await sample(page, "back to overview", "#view", { route: "#/overview" }, "view");
  const opener = await page.$eval('[data-focus-key^="ev:"]', (el) => el.dataset.focusKey);
  await sample(page, "drawer opens", ".drawer:not(.motion-leaving)", { click: `[data-focus-key="${opener}"]` }, "drawer");
  check("drawer: background inert while open", await page.$eval("#main", (el) => el.inert));
  check("drawer: focus moved to title", await page.evaluate(() => document.activeElement?.id === "drawer-title"));
  const leaving = await sample(page, "drawer closes", ".drawer", { escape: ".drawer__title" }, "drawer");
  check("drawer: outgoing panel does not intercept clicks", leaving.frames.filter((f) => !f.absent).every((f) => f.pointerEvents === "none" && f.inert && f.hidden === "true"));
  check("drawer: outgoing panel removed", await page.$(".drawer"), null);
  check("drawer: focus returned", await page.evaluate((key) => document.activeElement?.dataset.focusKey === key, opener));
  check("drawer: background enabled", await page.$eval("#main", (el) => !el.inert));

  // Reopen during exit. An old completion must not remove the new panel.
  await page.evaluate(async (key) => {
    const open = () => document.querySelector(`[data-focus-key="${key}"]`).click();
    open(); await new Promise(requestAnimationFrame);
    document.querySelector(".drawer__title").dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    await new Promise(requestAnimationFrame);
    open();
  }, opener);
  await settled(page);
  check("drawer: rapid reopen preserves a single dialog", await page.$$eval(".drawer", (els) => els.length), 1);
  check("drawer: rapid reopen preserves background lock", await page.$eval("#main", (el) => el.inert));
  await page.keyboard.press("Escape");
  await settled(page);
  recording = false;
  await cdp.send("Page.stopScreencast");
  await Promise.all(pendingFrames);
  check("filmstrip: browser produced multiple real frames", report.frames.length > 5);

  // Existing selected radio does not rerender, so key-down feedback can be
  // observed before the native activation at key-up.
  await page.evaluate(() => { location.hash = "#/settings"; });
  await page.waitForSelector('[data-focus-key="settings-theme:light"]');
  await settled(page);
  const button = '[data-focus-key="settings-theme:light"]';
  await page.focus(button);
  for (const key of ["Space", "Enter"]) {
    await page.keyboard.down(key);
    check(`${key}: pressed feedback`, await page.$eval(button, (el) => el.classList.contains("motion-key-pressed")));
    await page.keyboard.up(key);
    check(`${key}: pressed feedback released`, await page.$eval(button, (el) => !el.classList.contains("motion-key-pressed")));
  }
  const box = await page.$eval(button, (el) => { const r = el.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; });
  await page.mouse.move(box.x, box.y);
  await page.mouse.down();
  await sleep(100);
  check("pointer: button receives native active feedback", await page.$eval(button, (el) => el.matches(":active") && getComputedStyle(el).transform !== "none"));
  await page.mouse.up();
  await page.mouse.move(1, 1);
  await sleep(200);
  check("pointer: feedback returns to rest", await page.$eval(button, (el) => getComputedStyle(el).transform === "none"));

  await page.evaluate(() => { location.hash = "#/apps?tab=rules"; });
  await page.waitForSelector(".apps-rule__revoke");
  await settled(page);
  await sample(page, "rule confirmation opens", ".apps-confirm", { click: ".apps-rule__revoke" }, "dialog");
  check("rule confirmation: safe cancel receives focus", await page.evaluate(() => document.activeElement?.dataset.focusKey?.startsWith("revoke-no:")));
  await page.keyboard.press("Escape");
  check("rule confirmation: Escape cancels without sending", await page.$(".apps-confirm"), null);
  check("rule confirmation: original control receives focus", await page.evaluate(() => document.activeElement?.dataset.focusKey?.startsWith("revoke:")));

  const tip = await sample(page, "tooltip opens", ".tip", { tip: "Motion verification" }, "tooltip");
  check("tooltip: placement remains stable while fading", new Set(tip.frames.filter((f) => !f.absent).map((f) => f.transform)).size, 1);
  await sample(page, "tooltip closes", ".tip", { hideTip: true }, "tooltip");
  check("tooltip: completely hidden after exit", await page.$eval(".tip", (el) => el.hidden));
  // Rapidly reversing a tooltip exit must not run the old hide callback.
  await page.evaluate(async () => {
    const { showTip, hideTip } = await import("/js/components/tooltip.js");
    showTip("First", { x: 40, y: 160 });
    await new Promise(requestAnimationFrame); hideTip();
    await new Promise(requestAnimationFrame); showTip("Second", { x: 80, y: 180 });
  });
  await settled(page);
  check("tooltip: rapid reentry remains visible", await page.$eval(".tip", (el) => !el.hidden && el.textContent === "Second"));
  await page.evaluate(async () => (await import("/js/components/tooltip.js")).hideTip());
  await settled(page);

  const notice = await sample(page, "toast opens", ".toast", { toast: "Motion verification", lifetimeMs: 900 }, "toast");
  check("toast: final opacity is one", notice.frames.at(-1).opacity, 1);
  await page.waitForFunction(() => !document.querySelector(".toast"), { timeout: 1800 });
  check("toast: lifetime removes element", await page.$(".toast"), null);
  await page.evaluate(async () => { const { toast } = await import("/js/components/toast.js"); for (let n = 0; n < 5; n++) toast(`Queue ${n}`, { lifetimeMs: 600 }); });
  check("toast: visible limit maintained", await page.$$eval(".toast:not(.motion-leaving)", (els) => els.length), 3);
  await page.waitForFunction(() => !document.querySelector(".toast"), { timeout: 1800 });

  // Turn motion off during an active route transition, then turn it on again.
  await page.evaluate(async () => {
    location.hash = "#/overview";
    await new Promise(requestAnimationFrame);
    (await import("/js/preferences.js")).savePreferences({ motion: false });
  });
  check("application reduced motion cancels running transitions", await page.evaluate(() => !document.getAnimations().some((a) => a.id.startsWith("r13:") && a.playState === "running")));
  await page.evaluate(() => { location.hash = "#/settings"; });
  await page.waitForSelector(".settings-card");
  check("application reduced motion leaves content visible", await page.$eval("#view", (el) => +getComputedStyle(el).opacity === 1));
  await page.evaluate(async () => (await import("/js/preferences.js")).savePreferences({ motion: true }));
  await page.evaluate(() => { location.hash = "#/overview"; });
  await page.waitForFunction(() => document.getAnimations().some((a) => a.id === "r13:view:enter" && a.playState === "running"), { timeout: 700, polling: "raf" });
  await page.evaluate(() => {
    const media = matchMedia("(prefers-reduced-motion: reduce)");
    globalThis.__mediaChangeProbe = new Promise((resolve) => media.addEventListener("change", () => queueMicrotask(() => resolve({
      reduced: media.matches,
      running: document.getAnimations().filter((a) => a.id.startsWith("r13:") && a.playState === "running").map((a) => a.id),
    })), { once: true }));
  });
  await page.emulateMediaFeatures([{ name: "prefers-reduced-motion", value: "reduce" }]);
  const mediaChange = await page.evaluate(() => globalThis.__mediaChangeProbe);
  check("OS reduced motion change reaches the page", mediaChange.reduced);
  check("OS reduced motion cancels at the change event", mediaChange.running, []);
  await page.evaluate(() => { location.hash = "#/settings"; });
  await page.waitForSelector(".settings-card");
  await page.evaluate(() => { location.hash = "#/overview"; });
  await page.waitForSelector(".act__svg");
  check("OS reduced motion suppresses route transition", await page.evaluate(() => !document.getAnimations().some((a) => a.id.startsWith("r13:") && a.playState === "running")));
  await page.evaluate((key) => document.querySelector(`[data-focus-key="${key}"]`).click(), opener);
  await page.waitForSelector(".drawer");
  await page.keyboard.press("Escape");
  check("OS reduced motion closes drawer immediately", await page.$(".drawer"), null);
  await page.emulateMediaFeatures([{ name: "prefers-reduced-motion", value: "no-preference" }]);

  const hiddenWindow = await sample(page, "native window hides", "body", { window: "hide" }, "window");
  check("native window: final hidden frame is retained", hiddenWindow.frames.at(-1).opacity, 0);
  const shownWindow = await sample(page, "native window reopens", "body", { window: "show" }, "window");
  check("native window: show restores full opacity", shownWindow.frames.at(-1).opacity, 1);
  await page.evaluate(() => dispatchEvent(new CustomEvent("r13:motion-policy", { detail: { enabled: false } })));
  await page.evaluate(() => dispatchEvent(new CustomEvent("r13:window-hide", { detail: { durationMs: 120 } })));
  check("native reduced policy: hide does not retain invisible body", await page.$eval("body", (el) => +getComputedStyle(el).opacity), 1);
  await page.evaluate(() => dispatchEvent(new CustomEvent("r13:motion-policy", { detail: { enabled: true } })));

  // Frozen scene still receives real one-second heartbeats. The unchanged view
  // and question must not replay their entrance, nor schedule a perpetual RAF.
  await settled(page);
  const before = await page.evaluate(() => globalThis.__motionAnimations.length);
  await sleep(2300);
  const restarted = await page.evaluate((index) => globalThis.__motionAnimations.slice(index).filter(({ animation }) => /^r13:(view|prompt|drawer):enter$/.test(animation.id)).map(({ animation }) => animation.id), before);
  check("heartbeats do not replay entrances", restarted, []);
  check("idle: no running animations", await page.evaluate(() => document.getAnimations().filter((a) => a.playState === "running").map((a) => a.id || a.animationName)), []);
  const rafCount = await page.evaluate(async () => {
    const original = window.requestAnimationFrame;
    let count = 0;
    window.requestAnimationFrame = (callback) => { count++; return original.call(window, callback); };
    await new Promise((resolve) => setTimeout(resolve, 350));
    window.requestAnimationFrame = original;
    return count;
  });
  check("idle: no perpetual frame loop", rafCount < 5);
  check("presentation checks do not mutate service", (await takeSends(page)).filter((message) => !message.type.startsWith("get_")), []);
  await page.screenshot({ path: path.join(out, "overview-light-ru.png") });
  await page.close();

  for (const theme of ["light", "space"]) for (const locale of ["ru", "en"]) for (const scale of [1.25, 1.5, 2]) {
    const name = `${theme}-${locale}-${scale * 100}`;
    const scaled = await createPage(theme, locale, scale);
    await sample(scaled, `${name}: settings`, "#view", { route: "#/settings" }, "view");
    await layout(scaled, `${name}: settings`);
    await sample(scaled, `${name}: overview`, "#view", { route: "#/overview" }, "view");
    await layout(scaled, `${name}: overview`);
    if (theme === "space" && locale === "ru" && scale === 2) await scaled.screenshot({ path: path.join(out, "overview-space-ru-200.png") });
    await scaled.close();
  }
  check("browser has no console/CSP/runtime/network errors", report.errors, []);
  report.ok = true;
  console.log(`Motion: ${report.checks.length} checks passed; ${report.samples.length} sampled transitions; ${report.frames.length} filmstrip frames. ${out}`);
} catch (error) {
  report.failure = String(error?.stack ?? error);
  throw error;
} finally {
  fs.writeFileSync(path.join(out, "report.json"), `${JSON.stringify(report, null, 2)}\n`);
  await browser.close();
  await server.close();
}
