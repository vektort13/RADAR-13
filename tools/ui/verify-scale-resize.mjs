import assert from "node:assert/strict";
import fs from "node:fs";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";
import { inspectLayout, settle } from "./shots.mjs";
import { installCapture, takeSends } from "./sends.mjs";

const server = await startServer({ port: 0 });
const browser = await puppeteer.launch({ executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe", headless: true });
fs.mkdirSync("design/shots/scales", { recursive: true });
let checks = 0;
try {
  for (const theme of ["light", "space"]) for (const locale of ["ru", "en"]) for (const [id, physicalWidth, physicalHeight] of [["desktop", 1904, 957], ["laptop", 1350, 645]]) {
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    await page.evaluateOnNewDocument((value) => localStorage.setItem("radar13.appearance.v1", JSON.stringify({ theme: value })), theme);
    await installCapture(page);
    const viewport = (scale) => ({ width: Math.floor(physicalWidth / scale), height: Math.floor(physicalHeight / scale), deviceScaleFactor: scale });
    await page.setViewport(viewport(1));
    await page.goto(`${server.url}/?demo=1&freeze=1&scene=busy&lang=${locale}`, { waitUntil: "networkidle0" });
    await page.waitForSelector(".act__svg");
    for (const scale of [1, 1.25, 1.5, 1.75, 2, 1.75, 1.5, 1.25, 1]) {
      const size = viewport(scale);
      await page.setViewport(size);
      const compact = size.width < 1000 || size.height < 640;
      await page.waitForFunction((expected) => document.body.classList.contains("has-inline-prompts") === expected, { timeout: 600, polling: 20 }, compact);
      await settle(page);
      assert.deepEqual((await page.evaluate(inspectLayout)).filter((message) => !message.startsWith("WARN")), [], `${id} ${theme} ${locale} ${scale}`);
      const nav = await page.$$eval(".masthead a", (els) => els.filter((el) => el.checkVisibility()).every((el) => {
        const box = el.getBoundingClientRect();
        const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
        return box.left >= 0 && box.right <= innerWidth && box.top >= 0 && box.bottom <= innerHeight && hit && (hit === el || el.contains(hit));
      }));
      assert.ok(nav, "all navigation links remain inside the viewport");
      if (locale === "ru" && [1, 1.5, 2].includes(scale)) {
        await page.screenshot({ path: `design/shots/scales/${id}-${scale * 100}-${theme}-ru-overview.png` });
        if (scale === 2) {
          await page.$eval(".act__plot", (el) => el.scrollIntoView({ block: "start" }));
          await settle(page);
          const fits = await page.$eval(".act__svg", (el) => {
            const box = el.getBoundingClientRect();
            const footer = document.querySelector(".demobar")?.getBoundingClientRect().top ?? innerHeight;
            const queue = document.querySelector(".has-folded-prompts #prompts")?.getBoundingClientRect().bottom ?? 68;
            return box.top >= queue && box.bottom <= footer;
          });
          assert.ok(fits, "the whole compact graph and its axes fit above the footer");
          await page.screenshot({ path: `design/shots/scales/${id}-200-${theme}-ru-graph.png` });
          await page.evaluate(() => window.scrollTo(0, 0));
        }
      }
      checks++;
    }
    // Opening a question and moving back to a larger work area preserves it.
    await page.setViewport(viewport(2));
    await page.waitForSelector('[data-focus-key="pc:expand"]');
    await page.click('[data-focus-key="pc:expand"]');
    const seq = await page.$eval(".pcard", (el) => el.dataset.seq);
    await page.setViewport(viewport(1));
    await settle(page);
    assert.equal(await page.$eval(".pcard", (el) => el.dataset.seq), seq);
    assert.equal(await page.$eval(".pstack", (el) => getComputedStyle(el).position), "fixed");
    assert.deepEqual((await page.evaluate(inspectLayout)).filter((message) => !message.startsWith("WARN")), []);
    await page.setViewport(viewport(2));
    await settle(page);
    assert.equal(await page.$eval(".pcard", (el) => el.dataset.seq), seq);
    assert.equal(await page.$eval(".pstack", (el) => getComputedStyle(el).position), "static");
    assert.deepEqual((await takeSends(page)).filter((message) => !message.type.startsWith("get_")), []);
    assert.deepEqual(errors, []);
    checks++;
    console.log(`ok ${id} ${theme} ${locale}: scale up/down, immediate queue reflow and open-question preservation`);
    await page.close();
  }
  console.log(`${checks} live resize checks passed.`);
} finally { await browser.close(); await server.close(); }
