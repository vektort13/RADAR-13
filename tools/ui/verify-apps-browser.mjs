// Compact apps navigation and rule decisions, using the local demo service.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";
import { installCapture, takeSends } from "./sends.mjs";

const out = path.resolve("target/apps-compact");
fs.mkdirSync(out, { recursive: true });
const server = await startServer({ port: 0 });
const browser = await puppeteer.launch({ executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe", headless: true });
let checks = 0;

async function inspect(page) {
  const result = await page.evaluate(() => {
    const view = document.getElementById("view"), problems = [];
    for (const el of view.querySelectorAll("*")) {
      const b = el.getBoundingClientRect(), s = getComputedStyle(el);
      if (!b.width || !b.height || !el.checkVisibility() || el.closest("[hidden],.sr")) continue;
      if (b.left < -1 || b.right > innerWidth + 1) problems.push(`outside: ${el.className}`);
      if (/(auto|scroll)/.test(s.overflowY) && el.scrollHeight > el.clientHeight + 1) problems.push(`scroll: ${el.className}`);
      if (/(auto|scroll|hidden|clip)/.test(s.overflowX) && el.scrollWidth > el.clientWidth + 1) problems.push(`horizontal overflow: ${el.className}`);
    }
    return { problems, missing: view.textContent.includes("[[") };
  });
  assert.deepEqual(result.problems, []);
  assert.equal(result.missing, false);
  checks++;
}

async function open(page, { width = 1440, height = 900, locale = "ru", theme = "light", scene = "busy", refusal = null } = {}) {
  const errors = [];
  page.setDefaultTimeout(5000);
  page.on("pageerror", (error) => errors.push(error.message));
  await page.setViewport({ width, height });
  await installCapture(page);
  await page.evaluateOnNewDocument((theme) => localStorage.setItem("radar13.appearance.v1", JSON.stringify({ theme })), theme);
  await page.goto(`${server.url}/index.html?demo=1&freeze=1&scene=${scene}&lang=${locale}${refusal ? `&decide=${refusal}` : ""}#/apps`, { waitUntil: "networkidle0" });
  await page.waitForSelector(".apps-row__name");
  return errors;
}

try {
  for (const locale of ["ru", "en"]) for (const theme of ["light", "space"]) for (const width of [1440, 1024, 640, 480]) {
    const page = await browser.newPage();
    const errors = await open(page, { width, locale, theme });
    await inspect(page);
    const compact = await page.$eval(".apps-list", (el) => ({
      heights: [...el.querySelectorAll(".apps-entry")].map((row) => row.getBoundingClientRect().height),
      clutter: el.querySelectorAll(".fingerprint,.execution-user,.ident__path,.apps-mx,.apps-dos").length,
    }));
    assert.equal(compact.clutter, 0);
    if (width >= 1024) assert.ok(compact.heights.every((height) => height >= 64 && height <= 80), `row heights ${compact.heights}`);
    const name = await page.$(".apps-row__name");
    const key = await name.evaluate((el) => el.closest("[data-key]").dataset.key);
    await name.click();
    await page.waitForSelector(".apps-inspector:not([hidden]) .apps-dos");
    assert.equal(await page.evaluate(() => new URLSearchParams(location.hash.split("?")[1]).get("app")), key);
    assert.equal(await page.$eval(".apps-wrap", (el) => el.hidden), true);
    assert.equal(await page.evaluate(() => document.activeElement.dataset.focusKey), "apps-inspector-title");
    assert.equal(await page.$eval("#r13-tip", (el) => el.hidden), true, "opening a dossier must not show a tooltip automatically");
    await inspect(page);
    for (const tab of ["identity", "rules", "activity"]) {
      await page.click(`[data-focus-key="apps-inspector-tab:${tab}"]`);
      await inspect(page);
      if (tab === "identity") assert.ok(await page.$(".apps-inspector .fingerprint"));
    }
    await page.click(".apps-inspector__back");
    assert.equal(await page.evaluate(() => document.activeElement.dataset.focusKey), `app:${key}`);
    assert.equal(await page.$eval(".apps-wrap", (el) => el.hidden), false);
    await page.mouse.move(1, 1);
    await page.screenshot({ path: path.join(out, `list-${width}-${theme}-${locale}.png`) });
    // The local group filter survives an inspector round trip.
    if (await page.$eval(".apps-category-compact", (el) => Boolean(el.getClientRects().length))) await page.select(".apps-category-select", "installed");
    else await page.click('[data-focus-key="apps-group:installed"]');
    await page.click(".apps-row__name");
    await page.click(".apps-inspector__back");
    assert.equal(await page.$eval('[data-focus-key="apps-group:installed"]', (el) => el.getAttribute("aria-pressed")), "true");
    assert.deepEqual(errors, []);
    assert.ok((await takeSends(page)).every((message) => !["decide", "revoke_rule"].includes(message.type)));
    checks += 7;
    console.log(`PASS apps ${width} ${theme}/${locale}`);
    await page.close();
  }
  for (const locale of ["ru", "en"]) {
    const page = await browser.newPage();
    const errors = await open(page, { width: 675, height: 322, locale });
    assert.ok(await page.$eval(".apps-entry", (el) => el.getBoundingClientRect().top <= 320), "the first program is below the short viewport");
    await inspect(page);
    await page.click(".apps-filter-options > summary");
    await inspect(page);
    await page.click(".apps-filter-options > summary");
    // The development-only fixed demo footer covers the bottom 36px.
    await page.evaluate(() => window.scrollBy(0, 100));
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(resolve)));
    await page.click(".apps-row__name");
    await page.waitForSelector(".apps-inspector__back");
    await page.click(".apps-inspector__back");
    assert.deepEqual(errors, []);
    checks += 2;
    await page.close();
  }
  // A refused removal keeps its exact request and reports the service refusal.
  for (const code of ["stale_policy", "elevation_required"]) {
    const page = await browser.newPage();
    const errors = await open(page, { refusal: code });
    await page.click('[data-focus-key="apps-tab:rules"]');
    const card = await page.$(".apps-rule:has(.apps-rule__revoke:not(:disabled))");
    assert.ok(card);
    const id = await card.evaluate((el) => Number(el.id.replace("apps-rule-", "")));
    await (await card.$(".apps-rule__revoke")).click();
    await takeSends(page);
    await page.click(`[data-focus-key="revoke-yes:${id}"]`);
    await page.waitForSelector(".apps-rule__notice");
    const focusKey = `${code === "stale_policy" ? "revoke-no" : "revoke"}:${id}`;
    await page.waitForFunction((key) => document.activeElement.dataset.focusKey === key && !document.activeElement.disabled, {}, focusKey);
    assert.equal(await page.evaluate(() => document.activeElement.dataset.focusKey), focusKey, "a refusal must restore focus to an enabled recovery action");
    const sends = await takeSends(page), command = sends.find((message) => message.type === "revoke_rule");
    assert.ok(command);
    assert.equal(command.rule, id);
    assert.equal(command.policy_version, 17);
    assert.equal(sends.filter((message) => message.type === "revoke_rule").length, 1);
    await inspect(page);
    assert.deepEqual(errors, []);
    console.log(`PASS refusal ${code}`);
    checks += 5;
    await page.close();
  }
  // Closing an in-flight dossier invalidates its read. Reopening the same
  // program through a hash link must read again, without accepting the old reply.
  const delayed = await browser.newPage();
  await delayed.goto(`${server.url}/demo/apps-busy.json`);
  const reopened = await delayed.evaluate(async () => {
    const [{ createApps }, { initialState }, { createTranslator }] = await Promise.all([
      import("/js/views/apps.js"), import("/js/store.js"), import("/js/i18n/index.js"),
    ]);
    const [messages, busy] = await Promise.all([
      fetch("/demo/apps-busy.json").then((reply) => reply.json()),
      fetch("/demo/busy.json").then((reply) => reply.json()),
    ]);
    const state = initialState();
    state.link = { state: "connected", detail: null };
    state.heartbeat = busy.find((message) => message.type === "welcome").heartbeat;
    state.data.apps = messages.find((message) => message.type === "apps");
    state.data.rules = messages.find((message) => message.type === "rules");
    state.policyVersion = state.data.rules.policy_version;
    const calls = [], pending = [];
    const client = { request(message) {
      calls.push(message);
      if (message.type === "get_events") return new Promise((resolve) => pending.push(resolve));
      return Promise.resolve(message.type === "get_apps" ? state.data.apps : state.data.rules);
    } };
    document.body.replaceChildren();
    const host = document.createElement("main");
    document.body.append(host);
    history.replaceState(null, "", "#/apps");
    const view = createApps(host, { store: { getState: () => state, dispatch() {} }, client, openRecord() {} });
    const t = createTranslator("en");
    view.update({ state, status: { mode: "fresh", fresh: true, ageMs: 0 }, nowUtcMs: state.heartbeat.utc_ms, t });
    await new Promise((resolve) => setTimeout(resolve, 0));
    const name = host.querySelector(".apps-row__name");
    const key = name.closest("[data-key]").dataset.key;
    name.click();
    host.querySelector(".apps-inspector__back").click();
    await new Promise((resolve) => {
      window.addEventListener("hashchange", resolve, { once: true });
      location.hash = `#/apps?${new URLSearchParams({ app: key })}`;
    });
    const reads = calls.filter((message) => message.type === "get_events");
    pending[0]({ records: [busy.find((message) => message.type === "events").records[0]], more: false });
    await new Promise((resolve) => setTimeout(resolve, 0));
    const oldReplyIgnored = host.querySelector(".apps-inspector").textContent.includes(t("apps.dos.recent.loading"));
    if (pending[1]) pending[1]({ records: [], more: false });
    await new Promise((resolve) => setTimeout(resolve, 0));
    const text = host.querySelector(".apps-inspector").textContent;
    view.destroy();
    return { reads, key, oldReplyIgnored, completed: text.includes(t("apps.dos.recent.none")), loading: text.includes(t("apps.dos.recent.loading")) };
  });
  assert.equal(reopened.reads.length, 2, "a hash reopening must start a new dossier read");
  assert.ok(reopened.reads.every((message) => message.filter.app === reopened.key));
  assert.equal(reopened.oldReplyIgnored, true, "the closed dossier's reply must not replace the new loading state");
  assert.equal(reopened.completed, true);
  assert.equal(reopened.loading, false, "the reopened dossier must finish loading");
  checks += 5;
  console.log("PASS dossier hash reopening after an invalidated pending reply");
  await delayed.close();
  const page = await browser.newPage();
  await open(page, { scene: "stale" });
  assert.ok(await page.$eval(".apps-summary__attention", (el) => !el.classList.contains("s-attention")));
  await page.click('[data-focus-key="apps-tab:rules"]');
  assert.ok(await page.$$eval(".apps-rule__revoke", (buttons) => buttons.every((button) => button.disabled)));
  await inspect(page);
  await page.close();
  console.log(`${checks + 2} apps browser checks passed; screenshots: ${out}`);
} finally {
  await browser.close();
  await server.close();
}
