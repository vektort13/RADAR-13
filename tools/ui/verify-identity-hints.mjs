// Browser regression for local program identity hints. No decisions are sent.
// node tools/ui/verify-identity-hints.mjs
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";
import { installCapture, takeSends } from "./sends.mjs";
import { identityTipData } from "../../ui/js/components/identity-tip.js";

const load = (name) => JSON.parse(fs.readFileSync(`ui/demo/${name}.json`, "utf8"));
const busy = load("busy");
const apps = load("apps-busy").find((message) => message.type === "apps").apps;
const records = new Map();
for (const message of [...busy, ...load("history-busy")]) {
  for (const record of message.type === "events" ? message.records : message.type === "event" ? [message.record] : []) records.set(String(record.seq), record);
}
const longPath = `C:\\Radar\\${"constellation-folder\\".repeat(16)}<image>\u202E\\orbit.exe`;
assert.ok(longPath.length > 300);
const longApp = { path: longPath, key: longPath.toLowerCase(), run_as: "LAB\\<astronaut>", md5: "0123456789abcdef0123456789abcdef" };
const output = path.resolve("target/identity-hints-audit");
fs.mkdirSync(output, { recursive: true });
const server = await startServer({ port: 0 });
const browser = await puppeteer.launch({ executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe", headless: true });
let checks = 0;

async function shown(page) { await page.waitForFunction(() => { const tip = document.getElementById("r13-tip"); return tip && !tip.hidden; }); }
async function hidden(page) { await page.waitForFunction(() => !document.getElementById("r13-tip") || document.getElementById("r13-tip").hidden); }
async function hoverName(page, name) {
  await name.evaluate((el) => el.scrollIntoView({ block: "center", inline: "nearest" }));
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  await page.mouse.move(1, 1);
  await name.hover();
}

async function verifyContent(page, expected, { popup = false } = {}) {
  const data = identityTipData(expected.app ?? expected, expected.running_users);
  const result = await page.evaluate(() => {
    const tip = document.getElementById("r13-tip"), rect = tip.getBoundingClientRect();
    const bounds = [];
    const walker = document.createTreeWalker(tip, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const range = document.createRange(); range.selectNodeContents(walker.currentNode);
      for (const r of range.getClientRects()) if (r.width && r.height) bounds.push([r.left, r.top, r.right, r.bottom]);
    }
    return { path: tip.querySelector(".identity-tip__path")?.textContent, users: tip.querySelectorAll("dd")[1]?.textContent,
      md5: tip.querySelector(".identity-tip__hash")?.textContent ?? null, text: tip.textContent,
      markup: tip.querySelectorAll("img, script, input, a, button").length, bounds, box: [rect.left, rect.top, rect.right, rect.bottom],
      scroll: [document.documentElement.scrollWidth, document.documentElement.scrollHeight], viewport: [innerWidth, innerHeight],
      pointerEvents: getComputedStyle(tip).pointerEvents, position: getComputedStyle(document.getElementById("tip")).position };
  });
  assert.equal(result.path, data.path);
  for (const user of data.users) assert.ok(result.users.includes(user), `missing execution user ${user}`);
  assert.equal(result.md5, data.md5);
  assert.equal(result.markup, 0, "external identity produced executable or interactive markup");
  assert.equal(result.pointerEvents, "none");
  assert.equal(result.position, "fixed", "tooltip slot participates in popup layout");
  for (const [left, top, right, bottom] of [result.box, ...result.bounds]) {
    assert.ok(left >= -1 && top >= -1 && right <= result.viewport[0] + 1 && bottom <= result.viewport[1] + 1,
      `hint content outside viewport: ${[left, top, right, bottom]} in ${result.viewport}`);
  }
  if (popup) assert.ok(result.scroll[0] <= result.viewport[0] + 1 && result.scroll[1] <= result.viewport[1] + 1, `popup scrolls ${result.scroll}`);
  checks++;
}

async function exercise(page, name, expected, popup) {
  await hoverName(page, name);
  await shown(page);
  await verifyContent(page, expected, { popup });
  assert.equal(await name.evaluate((el) => Boolean(el.getAttribute("title") || el.querySelector("[title]"))), false, "duplicate native title");
  const box = await page.$eval("#r13-tip", (el) => { const r = el.getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; });
  await page.mouse.move(box.x, box.y);
  await hidden(page); // Pointer over the tip cannot retain it after leaving its name.
  await name.evaluate((el) => (el.closest("button") ?? el).focus());
  await shown(page);
  await page.keyboard.press("Escape");
  await hidden(page);
  await hoverName(page, name);
  await shown(page);
  await page.evaluate(() => window.dispatchEvent(new Event("scroll")));
  await hidden(page);
  await hoverName(page, name);
  await shown(page);
  await page.evaluate(() => window.dispatchEvent(new Event("blur")));
  await hidden(page);
  checks += 5;
}

try {
  for (const theme of ["light", "space"]) for (const locale of ["ru", "en"]) for (const view of ["apps", "history", "popup"]) {
    const page = await browser.newPage();
    page.setDefaultTimeout(5000);
    const errors = [], requests = [];
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("request", (request) => requests.push(request.url()));
    await installCapture(page);
    await page.evaluateOnNewDocument((theme) => localStorage.setItem("radar13.appearance.v1", JSON.stringify({ theme })), theme);
    await page.setViewport({ width: view === "popup" ? 480 : 1280, height: view === "popup" ? 280 : 900 });
    if (view === "popup") {
      await page.setRequestInterception(true);
      page.on("request", (request) => {
        if (!new URL(request.url()).pathname.endsWith("/demo/busy.json")) return void request.continue();
        const messages = structuredClone(busy);
        for (const message of messages) if (message.type === "prompt") {
          Object.assign(message.prompt.app, longApp);
          message.prompt.subject.app = longApp.key;
        }
        return void request.respond({ status: 200, contentType: "application/json", body: JSON.stringify(messages) });
      });
    }
    const file = view === "popup" ? "popup.html" : "index.html";
    await page.goto(`${server.url}/${file}?demo=1&freeze=1&scene=busy&lang=${locale}${view === "popup" ? "" : `#/${view}`}`, { waitUntil: "networkidle0" });
    await page.waitForSelector(view === "apps" ? ".apps-row__name.identity-name" : view === "history" ? ".hist-ev .identity-name" : ".pcard__name.identity-name");
    await takeSends(page);
    const baselineRequests = requests.length;
    const name = await page.$(view === "apps" ? ".apps-row__name.identity-name" : view === "history" ? ".hist-ev .identity-name" : ".pcard__name.identity-name");
    let expected;
    if (view === "apps") {
      const identityPath = await name.evaluate((el) => el.dataset.identityPath);
      expected = apps.find((entry) => identityTipData(entry.app).path === identityPath);
    } else if (view === "history") {
      const seq = await name.evaluate((el) => el.closest("[data-seq]").dataset.seq);
      expected = records.get(seq)?.body?.app;
    } else expected = longApp;
    assert.ok(expected, `no fixture identity for ${view}`);
    await exercise(page, name, expected, view === "popup");
    if (view === "history") {
      // A record with no fingerprint must not borrow one from the app list.
      const missing = await page.$$(".hist-ev .identity-name");
      let checked = false;
      for (const candidate of missing) {
        const seq = await candidate.evaluate((el) => el.closest("[data-seq]").dataset.seq);
        const app = records.get(seq)?.body?.app;
        if (!app || app.md5) continue;
        await hoverName(page, candidate); await shown(page); await verifyContent(page, app); checked = true; break;
      }
      assert.ok(checked, "missing-MD5 observation was not exercised");
    }
    if (view === "popup") {
      await hoverName(page, name); await shown(page);
      await new Promise((resolve) => setTimeout(resolve, 1100));
      await verifyContent(page, expected, { popup: true });
      await page.screenshot({ path: path.join(output, `popup-${theme}-${locale}.png`) });
    }
    await hoverName(page, name); await shown(page);
    await name.evaluate((el) => {
      const bounds = el.getBoundingClientRect(), spacer = document.createElement("span");
      spacer.style.display = "inline-block";
      spacer.style.width = `${bounds.width}px`; spacer.style.height = `${bounds.height}px`;
      el.replaceWith(spacer); // Keep underlying unrelated hover targets in place.
    });
    await hidden(page);
    checks++;
    assert.equal(requests.length, baselineRequests, "identity hints made a network request");
    assert.deepEqual(await takeSends(page), [], "identity hint interactions sent an IPC request");
    assert.deepEqual(errors, []);
    assert.ok(requests.every((url) => url.startsWith(server.url) || url.startsWith("data:")), "unexpected external request");
    console.log(`PASS ${view} ${theme}/${locale}`);
    await page.close();
  }
  console.log(`${checks} identity hint checks passed; screenshots: ${output}`);
} finally {
  await browser.close();
  await server.close();
}
