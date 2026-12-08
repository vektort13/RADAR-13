// Overview navigation and queue presentation against the real local demo transport.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";
import { installCapture, takeSends } from "./sends.mjs";
import { appCategory } from "../../ui/js/app-groups.js";

const out = path.resolve("target/overview-browser");
fs.mkdirSync(out, { recursive: true });
const messages = ["busy.json", "history-busy.json"].flatMap((file) => JSON.parse(fs.readFileSync(path.resolve("ui/demo", file), "utf8")));
const records = new Map(messages.flatMap((message) => message.type === "events" ? message.records : message.type === "event" ? [message.record] : []).map((record) => [record.seq, record]));
const activity = messages.find((message) => message.type === "activity");
const minute = Math.floor(records.get(46946).at.utc_ms / 60_000) * 60_000;
const minuteFraction = ((minute - activity.from_utc_ms) / 60_000 + 0.5) / activity.buckets.length;
const server = await startServer({ port: 0 });
const browser = await puppeteer.launch({ executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe", headless: true });
let checks = 0;
const ok = (value, message) => { assert.ok(value, message); checks++; };
const equal = (value, expected, message) => { assert.deepEqual(value, expected, message); checks++; };
const key = (name) => `[data-focus-key="${name}"]`;
const settle = (page) => page.evaluate(async () => { await document.fonts.ready; await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))); });

async function open({ locale = "ru", theme = "light", width = 1280, height = 900, scene = "busy" } = {}) {
  const page = await browser.newPage(), errors = [];
  page.setDefaultTimeout(6000);
  page.on("pageerror", (error) => errors.push(error.message));
  await page.setViewport({ width, height });
  await page.emulateTimezone("UTC");
  await installCapture(page);
  await page.evaluateOnNewDocument((theme) => localStorage.setItem("radar13.appearance.v1", JSON.stringify({ theme, motion: false })), theme);
  await page.goto(`${server.url}/index.html?demo=1&freeze=1&scene=${scene}&lang=${locale}#/overview`, { waitUntil: "networkidle0" });
  await page.waitForSelector(".overview-summary__health");
  await settle(page);
  return { page, errors };
}

// Activate real focusable controls through the keyboard, including below the short viewport.
async function activate(page, selector) {
  await page.$eval(selector, (element) => element.focus());
  await page.keyboard.press("Enter");
  await settle(page);
}

async function graphPoint(page, fraction = minuteFraction) {
  await page.$eval(".c-hit", (element) => element.scrollIntoView({ block: "center", behavior: "instant" }));
  await settle(page);
  const point = await page.$eval(".c-hit", (element, fraction) => {
    const box = element.getBoundingClientRect();
    const header = document.querySelector(".app-header,.header");
    const top = Math.max(box.top + 4, header?.getBoundingClientRect().bottom ?? 0, 64);
    const bottom = Math.min(box.bottom - 4, innerHeight - 44);
    const x = box.left + box.width * fraction, y = (top + bottom) / 2;
    return { x, y, reachable: top < bottom && document.elementFromPoint(x, y) === element };
  }, fraction);
  ok(point.reachable, "graph minute must be reachable by an actual pointer");
  return point;
}

async function minuteRows(page) {
  return page.$$eval(".overview-minute__feed .ev", (elements) => elements.map((element) => Number(element.dataset.seq)));
}

async function inspect(page) {
  const state = await page.evaluate(() => {
    const view = document.getElementById("view"), issues = [];
    for (const element of view.querySelectorAll("*")) {
      if (element.closest("svg,.sr,[hidden]") || !element.checkVisibility()) continue;
      const box = element.getBoundingClientRect(), style = getComputedStyle(element);
      if (!box.width || !box.height) continue;
      if (box.left < -1 || box.right > innerWidth + 1) issues.push(`outside: ${element.className}`);
      if (/(auto|scroll)/.test(style.overflowY) && element.scrollHeight > element.clientHeight + 1) issues.push(`nested scroll: ${element.className}`);
    }
    return { issues, missing: view.textContent.includes("[[") };
  });
  equal(state.issues, [], "overview must reflow without horizontal overflow or nested scrollbars");
  equal(state.missing, false, "all visible strings must be localized");
}

async function assertReadOnly(page) {
  const sends = await takeSends(page);
  equal(sends.filter((message) => !message.type.startsWith("get_")), [], "presentation interactions must never write policy or send a decision");
  return sends;
}

try {
  for (const locale of ["ru", "en"]) for (const theme of ["light", "space"]) for (const [width, height] of [[1280, 900], [675, 322]]) {
    const { page, errors } = await open({ locale, theme, width, height });
    await page.waitForSelector(".c-hit");
    await page.waitForSelector(key("pc:expand"));
    const folded = await page.evaluate(() => ({
      card: Boolean(document.querySelector(".pcard")),
      columns: getComputedStyle(document.querySelector(".ov__main")).gridTemplateColumns,
      queue: document.querySelector('[data-focus-key="pc:expand"]').getAttribute("aria-expanded"),
      ratio: document.querySelector(".ov__act").getBoundingClientRect().width / document.querySelector(".ov__main").getBoundingClientRect().width,
    }));
    equal(folded.card, false, "queue must not open itself");
    equal(folded.queue, "false");
    ok(folded.ratio > 0.95, `folded queue must leave a full-width chart (${folded.ratio})`);
    await page.$eval(".act__plot", (element) => element.focus());
    await page.keyboard.press("F6");
    equal(await page.evaluate(() => document.activeElement.dataset.focusKey), "pc:expand", "F6 must reach folded queue");
    await page.keyboard.press("F6");
    ok(await page.evaluate(() => document.activeElement === document.getElementById("main")), "F6 must return to content");
    await activate(page, key("pc:expand"));
    ok(await page.$(".pcard"), "explicit expansion must show the current question");
    await activate(page, key("pc:collapse"));
    equal(await page.$(".pcard"), null, "collapse must remove the expanded card");
    await inspect(page);

    let point = await graphPoint(page);
    await page.mouse.click(point.x, point.y);
    await page.waitForSelector(".overview-minute:not([hidden])");
    let seqs = await minuteRows(page);
    ok(seqs.includes(46946) && seqs.includes(46945), `minute click must reveal the matching records (${seqs})`);
    ok(seqs.every((seq) => records.get(seq)?.at.utc_ms >= minute && records.get(seq).at.utc_ms < minute + 60_000), "minute panel must contain only its time range");
    equal(await page.evaluate(() => document.activeElement.dataset.focusKey), "minute-title", "minute heading must receive focus");

    // The selected minute is filtered with the graph, not with the global feed.
    await activate(page, key("chart-group-menu"));
    await activate(page, key("chart-group:installed"));
    await page.waitForFunction(() => document.querySelector(".ov__act").classList.contains("cat--installed"));
    seqs = await minuteRows(page);
    ok(seqs.includes(46946) && !seqs.includes(46945), "category must retain installed app and remove system app from the selected minute");
    ok(seqs.every((seq) => appCategory(records.get(seq)?.body?.app) === "installed"), "every minute record must match the selected category");
    const sends = await takeSends(page);
    ok(sends.some((message) => message.type === "get_activity" && message.category === "installed"), "category graph must load the service's category series");
    equal(sends.filter((message) => !message.type.startsWith("get_")), []);
    await activate(page, key("minute-close"));
    ok(await page.evaluate(() => document.activeElement.matches(".act__plot") && document.activeElement.checkVisibility()), "close must focus the visible graph");
    await activate(page, key("chart-group-menu"));
    await activate(page, key("chart-group:all"));

    await page.$eval(".act__plot", (element) => element.focus());
    await page.keyboard.press("Home");
    await page.keyboard.press("ArrowRight");
    await page.keyboard.press("Enter");
    ok(await page.$eval(".overview-minute", (element) => !element.hidden), "Arrow/Enter must open the keyboard-selected minute");
    await activate(page, key("actview:table"));
    await activate(page, key("minute-close"));
    ok(await page.evaluate(() => document.activeElement.dataset.focusKey === "actview:table" && document.activeElement.checkVisibility()), "table-mode close must not focus a hidden plot");
    await activate(page, key("actview:chart"));

    // Hover establishes an active minute. Enter on a child pin must not bubble into it.
    point = await graphPoint(page);
    await page.mouse.move(point.x, point.y);
    await page.$eval(".c-pin", (element) => element.focus({ preventScroll: true }));
    await page.keyboard.press("Enter");
    equal(await page.$eval(".overview-minute", (element) => element.hidden), true, "pin Enter must never open a minute");
    ok(await page.evaluate(() => Boolean(document.activeElement.closest(".ov__feed .ev"))), "pin must focus its matching significant record");
    ok(await page.$$eval('[class*="c-gap--"]', (elements) => elements.some((element) => element.getBoundingClientRect().width > 0)), "observation gaps must remain drawn");
    await inspect(page);
    await assertReadOnly(page);
    equal(errors, [], "no runtime errors");
    await page.screenshot({ path: path.join(out, `${width}-${locale}-${theme}.png`) });
    console.log(`PASS overview ${width}x${height} ${locale}/${theme}`);
    await page.close();
  }
  for (const locale of ["ru", "en"]) for (const scene of ["stale", "tampered"]) {
    const { page, errors } = await open({ locale, scene, theme: "space" });
    ok(await page.$eval(".overview-summary__health", (element) => !element.classList.contains("s-live")), `${scene} must never claim currently healthy observation`);
    if (scene === "stale") {
      ok(await page.$eval(".overview-summary__health", (element) => element.classList.contains("s-unknown")), "stale status must explicitly remain unknown");
      ok(await page.$(".feed__stale"), "retained events must keep their age warning");
    } else {
      ok(await page.$(".overview-summary__issue"), "tampered journal must remain a visible observation issue");
    }
    ok(await page.$$eval('[class*="c-gap--"]', (elements) => elements.some((element) => element.getBoundingClientRect().width > 0)), "gaps must remain visible with retained graph data");
    await inspect(page);
    await assertReadOnly(page);
    equal(errors, []);
    await page.close();
    console.log(`PASS overview ${scene}/${locale}`);
  }
  for (const locale of ["ru", "en"]) {
    const { page, errors } = await open({ locale, scene: "calm" });
    const outcome = await page.evaluate(async (locale) => {
      const [{ createPromptStack }, { initialState }, { createTranslator }, clock, messages] = await Promise.all([
        import("/js/components/prompt.js"), import("/js/store.js"), import("/js/i18n/index.js"), import("/js/clock.js"), fetch("/demo/busy.json").then((reply) => reply.json()),
      ]);
      const state = initialState(), slot = document.createElement("div"), t = createTranslator(locale);
      document.getElementById("main").append(slot);
      state.heartbeat = messages.find((message) => message.type === "welcome").heartbeat;
      const prompt = messages.find((message) => message.type === "prompt").prompt;
      const entry = (phase, seq) => ({ prompt: { ...prompt, seq }, phase, chosen: null, notice: null, error: null, closed: phase === "closed" ? "withdrawn" : null, rule: null, sinceMono: clock.mono(), deadlineMono: clock.mono() + 60_000 });
      let sends = 0;
      const stack = createPromptStack(slot, { store: { getState: () => state, dispatch() {} }, client: { request() { sends++; throw new Error("presentation sent IPC"); } } });
      state.prompts = [entry("accepted", 1), entry("closed", 2), entry("expired", 3)];
      stack.update(state, { fresh: true, mode: "fresh" }, state.heartbeat.utc_ms, t);
      const resolvedHidden = slot.children.length === 0 && !stack.focus();
      state.prompts = [...state.prompts, entry("idle", 4)];
      stack.update(state, { fresh: true, mode: "fresh" }, state.heartbeat.utc_ms, t);
      const count = slot.querySelector(".pstack__queue-count")?.textContent;
      return { resolvedHidden, count, expectedCount: t("prompt.collapsed", { n: 1 }), sends };
    }, locale);
    ok(outcome.resolvedHidden, "retained accepted/closed/expired cards must not advertise unanswered questions");
    equal(outcome.count, outcome.expectedCount, "mixed queue count must include only an unanswered question");
    equal(outcome.sends, 0);
    await assertReadOnly(page);
    equal(errors, []);
    await page.close();
    console.log(`PASS retained queue/${locale}`);
  }
  console.log(`PASS ${checks} overview checks`);
} finally {
  await browser.close();
  await server.close();
}
