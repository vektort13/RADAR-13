// History disclosures preserve filters, evidence, failures and service records.
import assert from "node:assert/strict";
import fs from "node:fs";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";
import { installCapture, takeSends } from "./sends.mjs";

const server = await startServer({ port: 0 });
const browser = await puppeteer.launch({ executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe", headless: true });
const errors = [], results = [];
fs.mkdirSync("target/history-verify", { recursive: true });
const settle = (page) => page.evaluate(async () => { await document.fonts.ready; await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))); });
async function open(page, scene, hash = "#/history", locale = "ru") {
  await page.goto(`${server.url}/?demo=1&freeze=1&scene=${scene}&lang=${locale}${hash}`, { waitUntil: "networkidle0" });
  await page.waitForSelector(".hist-head");
  await settle(page);
}
async function click(page, key) {
  const control = await page.$(`[data-focus-key="${key}"]`);
  assert.ok(control, `missing ${key}`);
  await control.evaluate((node) => node.scrollIntoView({ block: "center", behavior: "instant" }));
  await control.click();
  await settle(page);
}
try {
  for (const theme of ["light", "space"]) for (const locale of ["ru", "en"]) {
    const page = await browser.newPage();
    page.on("pageerror", (error) => errors.push(error.message));
    await installCapture(page);
    await page.evaluateOnNewDocument((value) => localStorage.setItem("radar13.appearance.v1", JSON.stringify({ theme: value, motion: false })), theme);
    await page.setViewport({ width: 1350, height: 900 });
    await open(page, "busy", "#/history", locale);
    await page.waitForSelector(".hist-ev");
    assert.equal(await page.$eval(".hist-insight", (node) => node.open), false);
    assert.equal(await page.$eval(".hist-filter-more", (node) => node.open), false);
    assert.equal(await page.$$eval(".hist__top .ans", (nodes) => nodes.some((node) => node.checkVisibility())), false, "daily cards start closed");
    assert.ok(await page.$eval(".hist-ev", (node) => node.getBoundingClientRect().top < 650), "records start before the former daily cards");
    await page.screenshot({ path: `target/history-verify/history-${theme}-${locale}-busy.png` });
    const firstSeq = await page.$eval(".hist-ev", (node) => node.dataset.seq);
    await page.$eval(".hist-ev .ev__say", (node) => node.click());
    await page.waitForFunction(() => document.body.classList.contains("has-drawer"));
    assert.ok(await page.$("#drawer .kv"), "original record evidence still opens");
    await page.keyboard.press("Escape");
    await page.waitForFunction(() => !document.body.classList.contains("has-drawer"));
    assert.equal(await page.$eval(".hist-ev", (node) => node.dataset.seq), firstSeq);
    const showService = await page.$('[data-focus-key="hist-show-service"]');
    assert.ok(showService, "hidden routine records have an explicit show action");
    await click(page, "hist-show-service");
    assert.equal(await page.$eval('[data-focus-key="hist-svc"]', (node) => node.getAttribute("aria-checked")), "true");
    await click(page, "hist-filters-more");
    await click(page, "hist-level:attention");
    await page.waitForFunction(() => location.hash.includes("level=attention"));
    assert.equal(await page.$eval(".hist-filter-more", (node) => node.open), true, "active disclosure remains open after changing filters");
    await page.select('[data-focus-key="hist-cap"]', "clip.read");
    await page.waitForFunction(() => location.hash.includes("cap=clip.read"));
    await page.waitForNetworkIdle();
    const sends = await takeSends(page);
    assert.ok(sends.some((message) => message.type === "get_events" && message.filter.capability === "clip.read" && message.filter.min_level === "attention"));
    assert.deepEqual(sends.filter((message) => !message.type.startsWith("get_")), [], "history UI never writes to service");
    await click(page, "hist-reset");
    assert.equal(await page.$eval('[data-focus-key="hist-cap"]', (node) => node.value), "");
    assert.equal(await page.$eval('[data-focus-key="hist-svc"]', (node) => node.getAttribute("aria-checked")), "true", "clear retains explicit service-record choice");
    await click(page, "hist-journal-details");
    assert.ok(await page.$eval(".hist__top", (node) => node.checkVisibility()));
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), "expanded journal summaries fit the page");
    assert.ok(await page.$eval(".hist__read", (node) => !["auto", "scroll"].includes(getComputedStyle(node).overflowY)), "journal details have no nested scrollbar");
    await click(page, "hist-journal-details");
    for (const [width, height, scale] of [[1350, 900, 1], [900, 600, 1.5], [675, 450, 2]]) {
      await page.setViewport({ width, height, deviceScaleFactor: scale });
      await settle(page);
      await click(page, "hist-journal-details");
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `${theme}/${locale}/${width}: expanded journal details fit`);
      assert.ok(await page.$eval(".hist__read", (node) => !["auto", "scroll"].includes(getComputedStyle(node).overflowY)), "expanded details use document scrolling");
      await click(page, "hist-journal-details");
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `${theme}/${locale}/${width}: no horizontal page scroll`);
      assert.deepEqual(await page.evaluate(() => [...document.querySelectorAll(".hist__main *")].filter((node) => {
        if (!node.checkVisibility()) return false;
        const css = getComputedStyle(node);
        return ["auto", "scroll"].includes(css.overflowY) && node.scrollHeight > node.clientHeight + 1;
      }).map((node) => node.className)), [], "history uses document scrolling only");
      results.push({ theme, locale, width, scale });
    }
    await page.setViewport({ width: 1350, height: 900, deviceScaleFactor: 1 });
    await open(page, "busy", "#/history?cap=net&level=attention&svc=1", locale);
    assert.equal(await page.$eval('[data-focus-key="hist-cap"]', (node) => node.value), "net");
    assert.equal(await page.$eval('[data-focus-key="hist-level:attention"]', (node) => node.getAttribute("aria-checked")), "true");
    assert.equal(await page.$eval('[data-focus-key="hist-svc"]', (node) => node.getAttribute("aria-checked")), "true");
    await open(page, "tampered", "#/history", locale);
    assert.ok(await page.$eval(".hist-banner", (node) => node.checkVisibility()), "chain failure stays visible with details closed");
    await open(page, "stale", "#/history", locale);
    assert.ok(await page.$eval(".hist-open--unknown", (node) => node.checkVisibility()), "stale service stays visible");
    assert.ok(await page.$eval(".hist-status.s-unknown", (node) => node.checkVisibility()));
    await page.screenshot({ path: `target/history-verify/history-${theme}-${locale}-stale.png` });
    await open(page, "lost", "#/history", locale);
    await page.waitForSelector(".hist-open--unknown");
    assert.ok(await page.$eval(".hist-open--unknown", (node) => node.checkVisibility()), "disconnected history stays visibly unknown");
    await page.goto(`${server.url}/?demo=1&freeze=1&scene=offline&lang=${locale}#/history`, { waitUntil: "networkidle0" });
    assert.ok(await page.$eval(".panel", (node) => node.checkVisibility()), "startup without service retains the global offline guard");
    assert.deepEqual(await page.evaluate(async () => [...(await import("/js/i18n/index.js")).missingKeys]), []);
    await page.close();
  }
  assert.deepEqual(errors, []);
  console.log(`History: ${results.length} layouts; RU/EN, both themes, 100/150/200%; filters/deep links/disclosure state/service records/evidence/tampered/stale/offline passed.`);
} finally {
  fs.writeFileSync("target/history-verify/results.json", JSON.stringify({ results, errors }, null, 2));
  await browser.close();
  await server.close();
}
