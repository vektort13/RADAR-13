// RADAR-13 · captures what the page really sends to the service and writes ui/tests/page-sends.json.
//
//   node tools/ui/capture-sends.mjs           drive the demo pages, write the file
//   node tools/ui/capture-sends.mjs --check   compare only: exit 1 when the file is out of date
//
// The page is driven through every path that sends a ClientMessage: the Overview (events,
// activity), view 03 with a filter, view 02 (apps, rules, one program's dossier, a rule
// revoked), view 04 (sessions), a decision on the prompt card, and the stand-alone prompt
// window. The demo transport copies every envelope into a list (sends.mjs); one sample of
// every shape is kept, request ids renumbered from 1, so the file is the same on every run
// (?freeze=1: the clock stands at T0).
//
// The file is read by the Rust contract test (crates/r13-model/tests/ui_demo_contract.rs:
// each sample must decode as ClientMessage and encode back unchanged) and by
// ui/tests/wire.test.mjs; shots.mjs fails when a shot sends a shape the file lacks.
// Nothing leaves the machine: every request that is not to the local server is aborted.

import fs from "node:fs";
import process from "node:process";
import puppeteer from "puppeteer-core";

import { checkPageClientMessage } from "../../ui/js/transport/envelope.js";
import { startServer, UI_ROOT } from "./serve.mjs";
import { installCapture, PAGE_SEND_TYPES, readSends, sampleKeyOf, SENDS_FILE, takeSends } from "./sends.mjs";

const CHROME = process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe";
const checkOnly = process.argv.includes("--check");

const pause = (ms) => new Promise((done) => setTimeout(done, ms));

async function settle(page, ms = 400) {
  await page.evaluate(() => document.fonts.ready);
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  await pause(ms);
}

async function open(browser, server, file, query, problems) {
  const page = await browser.newPage();
  page.on("pageerror", (error) => problems.push(`page error: ${error.message}`));
  page.on("console", (message) => { if (message.type() === "error") problems.push(`console: ${message.text()}`); });
  await page.setRequestInterception(true);
  page.on("request", (request) => {
    const url = request.url();
    if (url.startsWith(server.url) || url.startsWith("data:")) request.continue();
    else {
      problems.push(`request outside the server: ${url}`);
      request.abort();
    }
  });
  await page.emulateTimezone("UTC");
  await page.setViewport({ width: 1440, height: 900 });
  await installCapture(page);
  await page.goto(`${server.url}/${file}?demo=1&freeze=1&${query}`, { waitUntil: "networkidle0" });
  await settle(page);
  return page;
}

async function click(page, selector, problems, step) {
  const target = await page.$(selector);
  if (!target) {
    problems.push(`${step}: nothing to click at ${selector}`);
    return false;
  }
  await target.evaluate((element) => element.scrollIntoView({ block: "center", behavior: "instant" }));
  await target.click();
  await settle(page);
  return true;
}

async function route(page, hash) {
  await page.evaluate((next) => { location.hash = next; }, hash);
  await settle(page, 700);
}

async function capture() {
  const server = await startServer({ root: UI_ROOT, port: 0 });
  const browser = await puppeteer.launch({ executablePath: CHROME, headless: true, args: ["--no-first-run", "--no-default-browser-check"] });
  const problems = [];
  const sent = [];
  try {
    const page = await open(browser, server, "index.html", "scene=busy", problems);
    await page.waitForSelector(".overview-summary", { timeout: 8000 }).catch(() => problems.push("overview: nothing rendered"));
    await click(page, "[data-focus-key='chart-group-menu']", problems, "activity groups");
    await click(page, "[data-focus-key='chart-group:service']", problems, "activity category");
    await click(page, "[data-focus-key='chart-group-menu']", problems, "activity groups");
    await click(page, "[data-focus-key='chart-group:all']", problems, "activity all groups");
    // view 03 narrowed by capability and level (a filtered list also asks for unfiltered pages)
    await route(page, "#/history?cap=clip.read&level=attention");
    // view 02: the programs, the rules, one program's dossier, a rule revoked
    await route(page, "#/apps");
    await click(page, ".apps-row__name", problems, "apps");
    await click(page, "[data-focus-key='apps-tab:rules']", problems, "rules tab");
    if (await click(page, "[data-focus-key^='revoke:']", problems, "revoke")) await click(page, "[data-focus-key^='revoke-yes:']", problems, "revoke");
    // view 04: the Windows sessions
    await route(page, "#/remote");
    // a decision on the front card (past the click guard of a card that has just come forward)
    await route(page, "#/");
    await click(page, "[data-focus-key='pc:expand']", problems, "question queue");
    await pause(700);
    await click(page, ".pstack .pcard__actions .btn--primary", problems, "decide");
    sent.push(...await takeSends(page));
    await page.close();

    const popup = await open(browser, server, "popup.html", "scene=busy", problems);
    sent.push(...await takeSends(popup));
    await popup.close();
  } finally {
    await browser.close();
    await server.close();
  }
  return { sent, problems };
}

const { sent, problems } = await capture();
for (const message of sent) {
  const checked = checkPageClientMessage(message);
  if (!checked.ok) problems.push(`the page sent a message its own check refuses (${checked.why}): ${JSON.stringify(message)}`);
}
// One sample per shape-and-nulls key. Some values depend on timing (which page of the journal a
// list asks for first), so a sample already in the file is kept while the page still sends its
// key: the file changes only when the page starts or stops sending a kind of message.
const current = fs.existsSync(SENDS_FILE) ? readSends() : [];
const kept = new Map(current.map((message) => [sampleKeyOf(message), message]));
const samples = [];
const seen = new Set();
for (const message of sent) {
  const key = sampleKeyOf(message);
  if (seen.has(key)) continue;
  seen.add(key);
  samples.push(kept.get(key) ?? message);
}
const order = (message) => `${PAGE_SEND_TYPES.indexOf(message.type)}`.padStart(2, "0") + sampleKeyOf(message);
samples.sort((a, b) => (order(a) < order(b) ? -1 : order(a) > order(b) ? 1 : 0));
const numbered = samples.map((message, index) => ({ ...message, request: index + 1 }));
const missing = PAGE_SEND_TYPES.filter((type) => !numbered.some((message) => message.type === type));
if (missing.length > 0) problems.push(`not captured: ${missing.join(", ")} (a step above did not reach its request)`);

const text = `${JSON.stringify(numbered, null, 2)}\n`;
console.log(`${sent.length} message(s) sent; ${numbered.length} distinct sample(s): ${numbered.map((message) => message.type).join(", ")}`);
for (const line of problems) console.log(`FAIL ${line}`);
if (checkOnly) {
  const keys = (list) => list.map(sampleKeyOf).sort().join("\n");
  if (keys(current) !== keys(numbered)) {
    console.log("ui/tests/page-sends.json is out of date: run node tools/ui/capture-sends.mjs");
    process.exitCode = 1;
  }
} else if (problems.length === 0) {
  fs.writeFileSync(SENDS_FILE, text);
  console.log(`written: ui/tests/page-sends.json`);
}
if (problems.length > 0) process.exitCode = 1;
