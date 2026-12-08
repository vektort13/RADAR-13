import assert from "node:assert/strict";
import fs from "node:fs";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";
import { installCapture, takeSends } from "./sends.mjs";

const server = await startServer({ port: 0 });
const browser = await puppeteer.launch({ executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe", headless: true });
const errors = [];
fs.mkdirSync("design/shots/orbit", { recursive: true });
try {
  const page = await browser.newPage();
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => { if (message.type() === "error") errors.push(message.text()); });
  await page.setViewport({ width: 1440, height: 960 });
  await installCapture(page);
  const open = async (hash) => {
    await page.goto(`${server.url}/?demo=1&freeze=1&scene=busy${hash}`, { waitUntil: "networkidle0" });
    await page.evaluate(() => document.fonts.ready);
  };
  const click = async (key) => {
    const element = await page.$(`[data-focus-key="${key}"]`);
    assert.ok(element, `missing control: ${key}`);
    await element.evaluate((el) => el.scrollIntoView({ block: "center", behavior: "instant" }));
    await element.click();
  };
  await open("#/settings");
  await page.waitForSelector(".settings-card");
  await takeSends(page);
  await click("settings-density:compact");
  await click("settings:clock");
  await click("settings:motion");
  await click("settings-tab:advanced");
  await click("settings:hashes");
  await click("settings-period:15");
  await click("settings:graphDetails");
  await page.waitForFunction(() => document.body.classList.contains("is-compact") && document.querySelector(".masthead .clock"));
  assert.ok(await page.$eval("body", (el) => el.classList.contains("hide-list-hashes") && el.classList.contains("reduce-motion")));
  await page.reload({ waitUntil: "networkidle0" });
  await page.waitForSelector('[data-focus-key="settings:clock"]:checked');
  await page.evaluate(() => { location.hash = "#/overview"; });
  await page.waitForSelector('[data-focus-key="chart-period:15"][aria-checked="true"]');
  assert.equal(await page.$eval('[data-focus-key="chart-details"]', (el) => el.getAttribute("aria-pressed")), "true");
  await page.evaluate(() => { location.hash = "#/settings"; });
  await page.waitForSelector(".settings-card");
  await click("settings-tab:about");
  for (let i = 0; i < 13; i++) await click("about-radar");
  assert.equal(await page.$eval(".orbit-radar", (el) => el.dataset.orbit), "1");
  assert.equal(await page.$$eval(".orbit-radar__stars circle", (els) => els.length), 13);
  for (let i = 0; i < 13; i++) await click("about-radar");
  assert.ok(await page.$(".orbit-radar__satellite"));
  assert.ok(await page.$eval(".orbit-radar__sweep", (el) => parseFloat(getComputedStyle(el).animationDuration) < .01));
  const messages = await takeSends(page);
  assert.deepEqual(messages.filter((m) => !["get_events", "get_activity", "get_apps", "get_rules", "get_sessions"].includes(m.type)), [], "appearance and Easter eggs must not mutate the service");
  await click("settings-tab:advanced");
  await click("settings-reset");
  await page.waitForFunction(() => !document.body.classList.contains("is-compact"));
  await click("settings-tab:appearance");
  await click("settings-language:en");
  await page.waitForFunction(() => document.documentElement.lang === "en");
  assert.equal(await page.$('[data-focus-key="settings-tab:controls"]'), null, "settings do not duplicate primary navigation");
  await page.evaluate(() => { location.hash = "#/apps?tab=rules"; });
  await page.waitForSelector('[data-focus-key="apps-tab:rules"][aria-checked="true"]');
  assert.equal(await page.$eval('[aria-labelledby="apps-list-title"]', (el) => el.hidden), true);
  assert.equal(await page.$eval('[aria-labelledby="apps-rules-title"]', (el) => el.hidden), false);
  await click("apps-tab:programs");
  await page.waitForSelector(".apps-row__name");
  await page.screenshot({ path: "design/shots/orbit/programs-1440-en.png" });
  await page.evaluate(() => { location.hash = "#/overview"; });
  await page.waitForSelector(".act__svg");
  await page.screenshot({ path: "design/shots/orbit/overview-1440-en.png" });
  await page.evaluate(() => { location.hash = "#/settings"; });
  await page.waitForSelector(".settings-card");
  await page.screenshot({ path: "design/shots/orbit/settings-1440-en.png" });
  await click("settings-language:ru");
  await page.waitForFunction(() => document.documentElement.lang === "ru");
  await page.screenshot({ path: "design/shots/orbit/settings-1440-ru.png" });
  await click("settings-tab:about");
  await page.screenshot({ path: "design/shots/orbit/about-1440-ru.png" });
  // Small windows, OS motion preference and keyboard access.
  await page.emulateMediaFeatures([{ name: "prefers-reduced-motion", value: "reduce" }]);
  await click("about-radar");
  assert.equal(await page.$eval(".orbit-radar__sweep", (el) => getComputedStyle(el).animationName), "none");
  for (const width of [640, 800, 1024, 1280]) {
    await page.setViewport({ width, height: 800 });
    await click("settings-tab:appearance");
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `settings overflow at ${width}`);
    const nested = await page.evaluate(() => [...document.querySelectorAll("main *")].filter((el) => { const css = getComputedStyle(el); return ["auto", "scroll"].includes(css.overflowY) && el.scrollHeight > el.clientHeight + 2; }).map((el) => el.className));
    assert.deepEqual(nested, [], "settings must use the document scrollbar");
  }
  await page.screenshot({ path: "design/shots/orbit/settings-1280-ru.png" });
  // Table pagination preserves data, and has no nested vertical scrolling.
  await page.evaluate(async () => {
    const { table } = await import("/js/components/table.js");
    const host = document.createElement("section");
    host.className = "apps__main";
    host.append(table({ caption: "Pagination", columns: [{ key: "n", label: "ID" }], rows: Array.from({ length: 75 }, (_, n) => ({ n })), maxHeight: 100 }));
    document.querySelector("#view").replaceChildren(host);
  });
  assert.equal(await page.$$eval(".tbl tbody tr", (rows) => rows.length), 30);
  await click("table-page:next");
  assert.equal(await page.$eval(".tbl tbody tr:first-child td", (el) => el.textContent), "30");
  await click("table-page:next");
  assert.equal(await page.$$eval(".tbl tbody tr", (rows) => rows.length), 15);
  assert.equal(await page.$eval(".tbl tbody tr:last-child td", (el) => el.textContent), "74");
  assert.ok(await page.$eval(".tblwrap", (el) => el.scrollHeight <= el.clientHeight + 1));
  // A damaged local setting must never prevent startup.
  await page.evaluate(() => localStorage.setItem("radar13.appearance.v1", "broken json"));
  await page.reload({ waitUntil: "networkidle0" });
  await page.waitForSelector(".settings-card");
  assert.ok(await page.$eval("body", (el) => !el.classList.contains("is-compact")));
  await page.evaluate(() => { location.hash = "#/health"; });
  await page.waitForSelector('[data-focus-key="health-tab:sources"]');
  for (const [tab, id] of [["coverage", "health-cov-title"], ["capabilities", "health-cap-title"], ["sources", "health-src-title"]]) {
    await click(`health-tab:${tab}`);
    assert.ok(await page.$eval(`[aria-labelledby="${id}"]`, (el) => !el.hidden && el.checkVisibility()));
    assert.equal(await page.$$eval(".health__main > section", (els) => els.filter((el) => !el.hidden).length), 1);
  }
  // Exercise the real applications view with a large inventory; fixture expansion stays in the test.
  await page.setRequestInterception(true);
  page.on("request", (request) => {
    if (request.url().endsWith("/demo/apps-busy.json")) {
      const fixture = JSON.parse(fs.readFileSync("ui/demo/apps-busy.json", "utf8"));
      const reply = fixture.find((message) => message.type === "apps");
      const samples = reply.apps;
      reply.apps = Array.from({ length: 769 }, (_, i) => {
        const row = structuredClone(samples[i % samples.length]);
        row.app.key = `${row.app.key}-inventory-${i}`;
        row.app.path = `${row.app.path}-${i}`;
        return row;
      });
      reply.total = reply.apps.length;
      request.respond({ status: 200, contentType: "application/json", body: JSON.stringify(fixture) });
    } else request.continue();
  });
  await page.goto(`${server.url}/?demo=1&freeze=1&scene=busy#/apps`, { waitUntil: "networkidle0" });
  await page.reload({ waitUntil: "networkidle0" });
  await page.waitForSelector('[data-focus-key="apps-page:next"]');
  const names = new Set();
  for (let n = 0; n < 16; n++) {
    const rows = await page.$$eval(".apps-list .apps-row__name", (els) => els.map((el) => el.textContent));
    assert.equal(rows.length, n === 15 ? 19 : 50);
    for (const name of rows) { assert.ok(!names.has(name), `duplicate row ${name}`); names.add(name); }
    if (n < 15) await click("apps-page:next");
  }
  assert.equal(names.size, 769);
  await click("apps-group:driver");
  assert.ok(await page.$$eval(".apps-list .apps-row", (els) => els.length > 0 && els.every((el) => el.classList.contains("cat--driver"))));
  await page.close();
  const denied = await browser.newPage();
  denied.on("pageerror", (error) => errors.push(error.message));
  await denied.evaluateOnNewDocument(() => { Object.defineProperty(window, "localStorage", { get() { throw new Error("storage unavailable"); } }); });
  await denied.goto(`${server.url}/?demo=1&freeze=1&scene=calm#/settings`, { waitUntil: "networkidle0" });
  await denied.waitForSelector(".settings-card");
  await denied.click('[data-focus-key="settings-density:compact"]');
  assert.ok(await denied.$eval("body", (el) => el.classList.contains("is-compact")));
  await denied.close();
  assert.deepEqual(errors, []);
  console.log("Orbit: grouped preferences persistence/recovery/reset/storage denial, default graph, RU/EN, rules and diagnostics navigation, 2 Easter eggs, reduced motion, 4 narrow widths, table and 769-program pagination and absence of service mutations passed.");
} finally { await browser.close(); await server.close(); }
