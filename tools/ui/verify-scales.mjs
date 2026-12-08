// Fixed physical work areas / OS scale, with matching devicePixelRatio.
// Unlike a DPR-only screenshot, increasing scale here reduces available CSS pixels.
import assert from "node:assert/strict";
import fs from "node:fs";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";
import { inspectLayout, settle } from "./shots.mjs";
import { installCapture, takeSends } from "./sends.mjs";

const args = process.argv.slice(2);
const option = (name, fallback) => args.includes(name) ? args[args.indexOf(name) + 1] : fallback;
const scales = option("--scales", "100,125,150,175,200").split(",").map(Number);
const themes = option("--theme", "light,space").split(",");
const locales = option("--locale", "ru,en").split(",");
const scene = option("--scene", "busy");
const profiles = [
  { id: "desktop", width: 1904, height: 957, screen: "1920x1080" },
  { id: "laptop", width: 1350, height: 645, screen: "1366x768" },
].filter((profile) => option("--profile", "all") === "all" || profile.id === option("--profile"));
const noShots = args.includes("--no-shots");
if (scales.some((n) => ![100, 125, 150, 175, 200].includes(n)) || themes.some((n) => !["light", "space"].includes(n)) || locales.some((n) => !["ru", "en"].includes(n)) || !profiles.length || !["busy", "hostile"].includes(scene)) throw new Error("Invalid scale matrix option");
const server = await startServer({ port: 0 });
const browser = await puppeteer.launch({ executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe", headless: true });
const results = [];
fs.mkdirSync("design/shots/scales", { recursive: true });
try {
  for (const theme of themes) for (const locale of locales) for (const profile of profiles) for (const scale of scales) {
    const dpr = scale / 100;
    const width = Math.floor(profile.width / dpr), height = Math.floor(profile.height / dpr);
    const name = `${profile.id}-${scale}-${theme}-${locale}`;
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("console", (message) => { if (message.type() === "error") errors.push(message.text()); });
    await page.setViewport({ width, height, deviceScaleFactor: dpr });
    await page.evaluateOnNewDocument((selected) => localStorage.setItem("radar13.appearance.v1", JSON.stringify({ theme: selected })), theme);
    await installCapture(page);
    await page.setRequestInterception(true);
    page.on("request", (request) => { if (request.url().startsWith(server.url) || request.url().startsWith("data:")) request.continue(); else { errors.push(`external request: ${request.url()}`); request.abort(); } });
    await page.goto(`${server.url}/?demo=1&freeze=1&scene=${scene}&lang=${locale}#/overview`, { waitUntil: "networkidle0" });
    await page.waitForSelector(".act__svg");
    assert.deepEqual(await page.evaluate(() => [innerWidth, innerHeight, devicePixelRatio]), [width, height, dpr]);
    async function inspect(view) {
      await settle(page);
      const problems = [...errors, ...await page.evaluate(inspectLayout)];
      results.push({ name: `${name}-${view}`, css: `${width}x${height}`, screen: profile.screen, problems });
      const bad = problems.filter((p) => !p.startsWith("WARN"));
      console.log(`${bad.length ? "FAIL" : "ok  "} ${name}-${view} CSS=${width}x${height} DPR=${dpr}${problems.length ? `\n  ${problems.slice(0, 18).join("\n  ")}` : ""}`);
      if (!noShots && (bad.length || [100, 150, 200].includes(scale) && ["overview", "settings", "drawer"].includes(view))) await page.screenshot({ path: `design/shots/scales/${name}-${view}.png` });
    }
    async function route(hash, ready) {
      await page.evaluate((value) => { location.hash = value; }, hash);
      await page.waitForSelector(ready);
      await page.evaluate(() => window.scrollTo(0, 0));
    }
    async function click(key) {
      const control = await page.$(`[data-focus-key="${key}"]`);
      assert.ok(control, `missing ${key} at ${name}`);
      await control.evaluate((el) => el.scrollIntoView({ block: "center", behavior: "instant" }));
      await control.click();
    }
    async function reachable(selector) {
      const controls = await page.$$(selector);
      assert.ok(controls.length, `missing controls ${selector} at ${name}`);
      for (const control of controls) {
        await control.evaluate((el) => { el.scrollIntoView({ block: "center", behavior: "instant" }); el.focus({ preventScroll: true }); });
        assert.ok(await control.evaluate((el) => {
          const box = el.getBoundingClientRect();
          const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
          return box.top >= 0 && box.bottom <= innerHeight && hit && (hit === el || el.contains(hit));
        }), `unreachable control ${selector} at ${name}`);
      }
    }
    await inspect("overview");
    const folded = await page.$('[data-focus-key="pc:expand"]');
    if (folded) {
      await click("pc:expand");
      await inspect("question");
      await reachable(".pcard__actions .btn:not(:disabled)");
      await click("pc:collapse");
      await page.evaluate(() => window.scrollTo(0, 0));
    }
    await page.click('.block__aside [data-value="table"]');
    await inspect("table");
    await page.click('.block__aside [data-value="chart"]');
    await page.$eval(".ev .ev__say", (el) => el.click());
    await page.waitForSelector(".drawer");
    await inspect("drawer");
    await reachable(".drawer__foot button");
    await page.keyboard.press("Escape");
    await route("#/apps", ".apps-row__name");
    await inspect("programs");
    await page.$eval(".apps-row__name", (el) => el.click());
    await inspect("dossier");
    await click("apps-tab:rules");
    await inspect("rules");
    await route("#/history", ".hist__main");
    await inspect("history");
    await route("#/remote", ".remote__main");
    await inspect("remote");
    await click("remote-tab:network");
    await inspect("network");
    await click("remote-tab:inbound");
    await inspect("inbound");
    await route("#/health", ".health-src");
    await inspect("health");
    await click("health-tab:coverage");
    await inspect("coverage");
    await click("health-tab:capabilities");
    await inspect("capabilities");
    await route("#/settings", ".settings-card");
    await inspect("settings");
    await click("settings-tab:notifications");
    await inspect("notifications");
    await click("settings-tab:advanced");
    await inspect("advanced");
    await click("settings-tab:about");
    await inspect("about");
    const writes = (await takeSends(page)).filter((message) => !message.type.startsWith("get_"));
    assert.deepEqual(writes, [], "layout checks must not change protection");
    await page.close();
    // Native popup dimensions are in DIPs; placement keeps 16 DIPs from each edge.
    const popupWidth = Math.min(600, width - 32), popupHeight = Math.min(400, height - 32);
    const popup = await browser.newPage();
    popup.on("pageerror", (error) => errors.push(error.message));
    await popup.setViewport({ width: popupWidth, height: popupHeight, deviceScaleFactor: dpr });
    await popup.goto(`${server.url}/popup.html?demo=1&freeze=1&scene=${scene}&lang=${locale}`, { waitUntil: "networkidle0" });
    await popup.waitForSelector(".pcard");
    await settle(popup);
    const problems = [...errors, ...await popup.evaluate(inspectLayout)];
    const scroll = await popup.evaluate(() => document.documentElement.scrollHeight > innerHeight + 1 || document.documentElement.scrollWidth > innerWidth + 1);
    if (scroll) problems.push("popup must fit without document scrolling");
    results.push({ name: `${name}-popup`, css: `${popupWidth}x${popupHeight}`, screen: profile.screen, problems });
    console.log(`${problems.some((p) => !p.startsWith("WARN")) ? "FAIL" : "ok  "} ${name}-popup${problems.length ? `\n  ${problems.slice(0, 18).join("\n  ")}` : ""}`);
    if (!noShots && [100, 150, 200].includes(scale)) await popup.screenshot({ path: `design/shots/scales/${name}-popup.png` });
    await popup.close();
  }
} finally { await browser.close(); await server.close(); }
const failures = results.filter((r) => r.problems.some((p) => !p.startsWith("WARN")));
fs.writeFileSync(`target/scale-results-${scene}-${option("--profile", "all")}-${option("--theme", "all")}-${option("--locale", "all")}-${scales.join("-")}.json`, JSON.stringify(results, null, 2));
console.log(`${results.length} checks; ${failures.length} failures.`);
process.exitCode = failures.length ? 1 : 0;
