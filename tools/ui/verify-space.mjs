import assert from "node:assert/strict";
import fs from "node:fs";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";
import { installCapture } from "./sends.mjs";

const server = await startServer({ port: 0 });
const browser = await puppeteer.launch({ executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe", headless: true });
const errors = [];
fs.mkdirSync("design/shots/space", { recursive: true });
try {
  const page = await browser.newPage();
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => { if (message.type() === "error") errors.push(message.text()); });
  await page.setViewport({ width: 1440, height: 960 });
  await installCapture(page);
  await page.goto(`${server.url}/?demo=1&scene=busy&freeze=1#/settings`, { waitUntil: "networkidle0" });
  assert.equal(await page.$eval("html", (el) => el.dataset.theme), "light");
  const popup = await browser.newPage();
  popup.on("pageerror", (error) => errors.push(error.message));
  await popup.setViewport({ width: 600, height: 400 });
  await popup.goto(`${server.url}/popup.html?demo=1&scene=busy&freeze=1`, { waitUntil: "networkidle0" });
  await page.bringToFront();
  await page.evaluate(() => { globalThis.__r13DemoSends.length = 0; });
  await page.click('[data-focus-key="settings-theme:space"]');
  await page.waitForFunction(() => document.documentElement.dataset.theme === "space");
  await popup.waitForFunction(() => document.documentElement.dataset.theme === "space", { polling: 100 });
  assert.equal(await page.$eval("html", (el) => getComputedStyle(el).colorScheme), "dark");
  assert.equal(await popup.$eval("html", (el) => getComputedStyle(el).colorScheme), "dark");
  assert.deepEqual(await page.evaluate(() => globalThis.__r13DemoSends.filter((e) => e.t === "ui" || e.t === "send" && !e.message.type.startsWith("get_"))), []);
  await page.reload({ waitUntil: "networkidle0" });
  await page.waitForSelector('[data-focus-key="settings-theme:space"][aria-checked="true"]');
  await popup.bringToFront();
  await popup.screenshot({ path: "design/shots/space/popup-600-ru.png" });
  await page.bringToFront();
  await page.screenshot({ path: "design/shots/space/settings-1440-ru.png" });
  await page.click('[data-focus-key="settings-tab:about"]');
  assert.match(await page.$eval(".settings-developer", (el) => el.textContent), /Разработана Vektor T13/);
  for (const domain of ["anti.bot", "antidetect.com", "detect.expert"]) {
    await page.click(`[data-focus-key="website:${domain}"]`);
  }
  assert.deepEqual(await page.evaluate(() => globalThis.__r13DemoSends.filter((e) => e.t === "ui").map(({ action, value }) => ({ action, value }))),
    ["anti.bot", "antidetect.com", "detect.expert"].map((value) => ({ action: "open_website", value })));
  assert.equal(await page.evaluate(() => location.hash), "#/settings");
  await page.screenshot({ path: "design/shots/space/about-1440-ru.png" });
  await page.evaluate(() => { location.hash = "#/overview"; });
  await page.waitForSelector(".act__svg");
  await page.screenshot({ path: "design/shots/space/overview-1440-ru.png" });
  await page.evaluate(() => { location.hash = "#/settings"; });
  await page.waitForSelector(".settings-card");
  await page.click('[data-focus-key="settings-language:en"]');
  await page.waitForFunction(() => document.documentElement.lang === "en");
  for (const view of ["overview", "apps", "history", "remote", "health"]) {
    await page.evaluate((name) => { location.hash = `#/${name}`; }, view);
    await page.waitForSelector(view === "apps" ? ".apps-row" : view === "overview" ? ".act__svg" : view === "health" ? ".health-src" : view === "remote" ? ".remote__main" : ".hist__main");
    await page.evaluate(() => document.fonts.ready);
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.screenshot({ path: `design/shots/space/${view}-1440-en.png` });
  }
  await page.evaluate(() => { location.hash = "#/settings"; });
  await page.waitForSelector(".settings-card");
  await page.click('[data-focus-key="settings-tab:about"]');
  assert.match(await page.$eval(".settings-developer", (el) => el.textContent), /Developed by Vektor T13/);
  await page.screenshot({ path: "design/shots/space/about-1440-en.png" });
  await page.click('[data-focus-key="settings-tab:appearance"]');
  await page.click('[data-focus-key="settings-reset"]');
  await page.waitForFunction(() => document.documentElement.dataset.theme === "light");
  await popup.waitForFunction(() => document.documentElement.dataset.theme === "light", { polling: 100 });
  assert.equal(await page.$eval("html", (el) => getComputedStyle(el).colorScheme), "light only");
  assert.deepEqual(errors, []);
  console.log("Space: explicit theme selection, persistence, live popup sync, reset, RU/EN credits, 3 website actions and 5 views passed; no service mutations.");
} finally { await browser.close(); await server.close(); }
