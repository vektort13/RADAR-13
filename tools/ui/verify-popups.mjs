// Popup layout at native dimensions and fixed physical work areas / OS scaling.
// Exercises every queued question and every details page without sending decisions.
// node tools/ui/verify-popups.mjs [--scales 100,125,150,175,200] [--no-shots]
// Demo refusal states: --scene busy --profile short --scales 100 --refusal stale_policy,elevation_required,policy_refused,store_full,internal
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";
import { installCapture, takeSends } from "./sends.mjs";
import { IPC_ERROR_CODES } from "../../ui/js/model.js";
import { createTranslator } from "../../ui/js/i18n/index.js";
import { errorKeepsPrompt } from "../../ui/js/sentences.js";

const args = process.argv.slice(2);
const option = (name, fallback) => args.includes(name) ? args[args.indexOf(name) + 1] : fallback;
const scales = option("--scales", "100,125,150,175,200").split(",").map(Number);
const themes = option("--theme", "light,space").split(",");
const locales = option("--locale", "ru,en").split(",");
const scenes = option("--scene", "busy,hostile,withheld,queue,stale,untrusted").split(",");
const refusals = option("--refusal", "none").split(",");
assert.ok(scales.every((n) => [100, 125, 150, 175, 200].includes(n)), "invalid scales");
assert.ok(themes.every((n) => ["light", "space"].includes(n)), "invalid theme");
assert.ok(locales.every((n) => ["ru", "en"].includes(n)), "invalid locale");
assert.ok(scenes.every((n) => ["busy", "hostile", "withheld", "queue", "stale", "untrusted"].includes(n)), "invalid scene");
assert.ok(refusals.every((n) => n === "none" || IPC_ERROR_CODES.includes(n) && errorKeepsPrompt(n)), "refusal code must retain the question");
assert.ok(refusals.every((n) => n === "none") || scenes.every((n) => ["busy", "hostile", "queue"].includes(n)), "refusal checks need an actionable scene");
const out = path.resolve("target/popup-audit");
fs.mkdirSync(out, { recursive: true });
const profiles = [
  { id: "desktop", workWidth: 1904, workHeight: 957, margin: 32, width: 600, height: 400 },
  { id: "laptop", workWidth: 1350, workHeight: 645, margin: 32, width: 600, height: 400 },
  { id: "minimum", workWidth: 1350, workHeight: 645, margin: 32, width: 480, height: 340 },
  { id: "short", workWidth: 1350, workHeight: 645, margin: 0, width: 480, height: 280, scales: [100] },
  { id: "wide-short", workWidth: 1350, workHeight: 645, margin: 0, width: 600, height: 280, scales: [100] },
].filter((p) => option("--profile", "all") === "all" || p.id === option("--profile", "all"));
assert.ok(profiles.length, "invalid profile");
const results = [];
const server = await startServer({ port: 0 });
const browser = await puppeteer.launch({ executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe", headless: true });

/** Run inside Chromium: require content to fit, including inside overflow:hidden. */
export function inspectPopup() {
  const problems = [];
  const visible = (el) => {
    const box = el.getBoundingClientRect(), css = getComputedStyle(el);
    return box.width > 0 && box.height > 0 && css.visibility !== "hidden" && !el.closest("[hidden]");
  };
  const label = (el) => `${el.tagName.toLowerCase()}.${String(el.className).replaceAll(" ", ".")}`;
  const root = document.documentElement;
  if (root.scrollHeight > innerHeight + 1 || root.scrollWidth > innerWidth + 1) problems.push(`document scrolls: ${root.scrollWidth}x${root.scrollHeight} in ${innerWidth}x${innerHeight}`);
  const elements = [...document.querySelectorAll("body *")].filter(visible);
  for (const el of elements) {
    if (el.closest("svg, .sr, .sr-only, .visually-hidden, #live")) continue;
    const css = getComputedStyle(el), box = el.getBoundingClientRect();
    if (/(auto|scroll)/.test(css.overflowY) && el.scrollHeight > el.clientHeight + 1) problems.push(`vertical scroll region: ${label(el)}`);
    if (/(auto|scroll)/.test(css.overflowX) && el.scrollWidth > el.clientWidth + 1) problems.push(`horizontal scroll region: ${label(el)}`);
    if (el.matches("button, a, input, summary") && (box.left < -1 || box.top < -1 || box.right > innerWidth + 1 || box.bottom > innerHeight + 1)) problems.push(`control outside viewport: ${label(el)} ${el.textContent}`);
    const ownText = [...el.childNodes].some((node) => node.nodeType === Node.TEXT_NODE && node.textContent.trim());
    const intentionalEllipsis = css.textOverflow === "ellipsis" && (el.title || el.closest("[title]"));
    if (ownText && !intentionalEllipsis) for (const node of [...el.childNodes].filter((item) => item.nodeType === Node.TEXT_NODE && item.textContent.trim())) {
      const range = document.createRange(); range.selectNodeContents(node);
      for (const textBox of range.getClientRects()) {
        if (textBox.top < -1 || textBox.bottom > innerHeight + 1 || textBox.left < -1 || textBox.right > innerWidth + 1) problems.push(`text outside viewport: ${label(el)}`);
        for (let ancestor = el; ancestor && ancestor !== document.body; ancestor = ancestor.parentElement) {
          const bounds = ancestor.getBoundingClientRect(), style = getComputedStyle(ancestor);
          if (/(hidden|clip|auto|scroll)/.test(style.overflowY) && (textBox.top < bounds.top - 2 || textBox.bottom > bounds.bottom + 2)) problems.push(`text clipped by ${label(ancestor)}: ${label(el)}`);
        }
      }
    }
    if (!ownText || css.display === "inline" || el.clientHeight === 0) continue;
    if (css.overflowY === "hidden" && el.scrollHeight > el.clientHeight + 1) problems.push(`text vertically clipped: ${label(el)}`);
    const ellipsis = css.textOverflow === "ellipsis" && (el.title || el.closest("[title]"));
    if (!ellipsis && el.scrollWidth > el.clientWidth + 1 && css.overflowX === "hidden") problems.push(`text horizontally clipped: ${label(el)}`);
  }
  const cards = [...document.querySelectorAll(".pcard:not(.pcard--peek)")].filter(visible);
  if (cards.length > 1) problems.push(`${cards.length} questions visible together`);
  if (document.querySelector(".pcard--peek")) problems.push("queued question repeats card content");
  const actions = [...document.querySelectorAll(".pcard__actions .pcard__choice")].filter(visible);
  const tops = new Set(actions.map((el) => Math.round(el.getBoundingClientRect().top)));
  if (tops.size > 1) problems.push("decision buttons wrap to more than one row");
  const orderedActions = [...actions].sort((a, b) => a.getBoundingClientRect().left - b.getBoundingClientRect().left);
  for (let index = 1; index < orderedActions.length; index++) {
    if (orderedActions[index - 1].getBoundingClientRect().right > orderedActions[index].getBoundingClientRect().left + 1) problems.push("decision button targets overlap");
  }
  for (const el of actions) {
    const box = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    const content = {
      left: box.left + parseFloat(style.borderLeftWidth) + parseFloat(style.paddingLeft),
      right: box.right - parseFloat(style.borderRightWidth) - parseFloat(style.paddingRight),
      top: box.top + parseFloat(style.borderTopWidth) + parseFloat(style.paddingTop),
      bottom: box.bottom - parseFloat(style.borderBottomWidth) - parseFloat(style.paddingBottom),
    };
    const row = el.closest(".pcard__actions").getBoundingClientRect();
    if (box.left < row.left - 1 || box.right > row.right + 1 || box.top < row.top - 1 || box.bottom > row.bottom + 1) problems.push(`decision button outside its row: ${el.textContent}`);
    const lineTops = new Map([...el.querySelectorAll(".pcard__choice-label, .pcard__choice-term")].map((line) => [line, []]));
    for (const line of lineTops.keys()) {
      if (!["nowrap", "pre"].includes(getComputedStyle(line).whiteSpace)) problems.push(`decision text permits wrapping: ${line.textContent.trim()}`);
    }
    // Inline spans have no useful clientWidth; measure every rendered text fragment.
    // An inherited nowrap can spill into a neighbour while staying inside the viewport.
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const node = walker.currentNode;
      if (!node.textContent.trim() || node.parentElement.closest("svg, .sr, .sr-only, .visually-hidden, [aria-hidden='true']")) continue;
      const range = document.createRange();
      range.selectNodeContents(node);
      for (const textBox of range.getClientRects()) {
        if (textBox.width === 0 || textBox.height === 0) continue;
        const line = node.parentElement.closest(".pcard__choice-label, .pcard__choice-term");
        lineTops.get(line)?.push(textBox.top);
        if (textBox.left < content.left - 1 || textBox.right > content.right + 1 || textBox.top < content.top - 1 || textBox.bottom > content.bottom + 1) problems.push(`decision text outside button content: ${node.textContent.trim()}`);
      }
    }
    for (const [line, tops] of lineTops) {
      if (tops.length && Math.max(...tops) - Math.min(...tops) > 1) problems.push(`decision text wraps to more than one line: ${line.textContent.trim()}`);
    }
    const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
    if (!hit || hit !== el && !el.contains(hit)) problems.push(`decision button covered: ${el.textContent}`);
    if (!el.disabled) for (const x of [box.left + Math.min(4, box.width / 4), box.right - Math.min(4, box.width / 4)]) {
      const edge = document.elementFromPoint(x, box.top + box.height / 2);
      if (!edge || edge !== el && !el.contains(edge)) problems.push(`decision button edge covered: ${el.textContent}`);
    }
  }
  if (/\[\[[^\]]+\]\]/.test(document.body.innerText)) problems.push("untranslated dictionary key");
  return { problems: [...new Set(problems)], document: { width: innerWidth, height: innerHeight, scrollWidth: root.scrollWidth, scrollHeight: root.scrollHeight }, seq: cards[0]?.dataset.seq ?? null,
    buttons: actions.map((el) => ({ text: el.innerText, label: el.getAttribute("aria-label"), top: el.getBoundingClientRect().top })), detail: Boolean(document.querySelector(".pcard__detail")) };
}

async function settle(page) {
  await page.evaluate(async () => {
    await document.fonts.ready;
    await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
    await Promise.all(document.getAnimations().filter((animation) => animation.id.startsWith("r13:")).map((animation) => animation.finished.catch(() => {})));
  });
}
try {
  for (const theme of themes) for (const locale of locales) for (const scene of scenes) for (const profile of profiles) for (const scale of scales) for (const refusal of refusals) {
    if (profile.scales && !profile.scales.includes(scale)) continue;
    const dpr = scale / 100;
    // Work sizes already exclude native frame and taskbar; placement also reserves 16 DIPs per edge.
    const width = Math.min(profile.width, Math.floor(profile.workWidth / dpr) - profile.margin);
    const height = Math.min(profile.height, Math.floor(profile.workHeight / dpr) - profile.margin);
    const name = `${profile.id}-${scale}-${theme}-${locale}-${scene}${refusal === "none" ? "" : `-${refusal}`}`;
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("console", (message) => { if (message.type() === "error") errors.push(message.text()); });
    await page.setViewport({ width, height, deviceScaleFactor: dpr });
    await page.evaluateOnNewDocument((selected) => localStorage.setItem("radar13.appearance.v1", JSON.stringify({ theme: selected })), theme);
    await installCapture(page);
    await page.setRequestInterception(true);
    page.on("request", (request) => { if (request.url().startsWith(`${server.url}/`) || request.url().startsWith("data:")) request.continue(); else { errors.push(`external request: ${request.url()}`); request.abort(); } });
    await page.goto(`${server.url}/popup.html?demo=1&freeze=1&scene=${scene}&lang=${locale}${refusal === "none" ? "" : `&decide=${refusal}`}`, { waitUntil: "networkidle0" });
    await page.waitForSelector(["stale", "untrusted"].includes(scene) ? ".popup__idle" : ".pcard");
    assert.deepEqual(await page.evaluate(() => [innerWidth, innerHeight, devicePixelRatio]), [width, height, dpr]);
    if (refusal !== "none") {
      await new Promise((done) => setTimeout(done, 650)); // the service question's 600 ms click guard
      await page.click(".pcard__actions .pcard__choice");
      const expected = createTranslator(locale)(`prompt.notice.${refusal}`);
      await page.waitForFunction((text) => document.querySelector(".pcard__critical[role='alert']")?.textContent.includes(text), {}, expected);
    }
    let views = 0;
    async function inspect(view) {
      await settle(page);
      const data = await page.evaluate(inspectPopup);
      const entry = { name: `${name}-${view}`, ...data, problems: [...errors, ...data.problems] };
      results.push(entry); views++;
      if (!args.includes("--no-shots") && (entry.problems.length || profile.id === "laptop" && scale === 200 && view === "front")) await page.screenshot({ path: path.join(out, `${entry.name}.png`) });
      return data;
    }
    await inspect("front");
    const seen = new Set();
    for (let queued = 0; queued < 24; queued++) {
      const seq = await page.$eval(".pcard:not(.pcard--peek)", (el) => el.dataset.seq).catch(() => null);
      if (!seq || seen.has(seq)) break;
      seen.add(seq);
      for (let choices = 0; choices < 16; choices++) {
        const nextChoices = await page.$('[data-focus-key="pc:choices:next"]:not(:disabled)');
        if (!nextChoices) break;
        const previous = await page.$$eval(".pcard__actions .pcard__choice", (els) => els.map((el) => el.dataset.offerIndex).join(","));
        await nextChoices.click();
        await inspect(`question-${queued}-choices-${choices + 1}`);
        assert.notEqual(await page.$$eval(".pcard__actions .pcard__choice", (els) => els.map((el) => el.dataset.offerIndex).join(",")), previous, `choices must advance: ${name}`);
        if (choices === 15) throw new Error(`choices pagination did not end: ${name}`);
      }
      const details = await page.$(`[data-focus-key="pc:${seq}:details"]`);
      if (details) {
        await details.click();
        for (let number = 0; number < 64; number++) {
          await inspect(`question-${queued}-detail-${number}`);
          const next = await page.$('[data-focus-key="pc:detail:next"]:not(:disabled)');
          if (!next) break;
          const previous = await page.$eval(".pcard__detail", (el) => el.textContent);
          await next.click();
          assert.notEqual(await page.$eval(".pcard__detail", (el) => el.textContent), previous, `details must advance: ${name}`);
          if (number === 63) throw new Error(`details pagination did not end: ${name}`);
        }
        await page.click('[data-focus-key="pc:detail:back"]');
        await inspect(`question-${queued}-back`);
      }
      const more = await page.$(".pcard__more");
      if (!more) break;
      await more.click();
      await inspect(`question-${queued}-next`);
      if (queued === 23) throw new Error(`queue navigation did not wrap: ${name}`);
    }
    const writes = (await takeSends(page)).filter((message) => !message.type.startsWith("get_"));
    if (refusal === "none") assert.deepEqual(writes, [], `layout navigation must not change protection: ${name}`);
    else assert.deepEqual(writes.map((message) => message.type), ["decide"], `only the explicit demo refusal test may send a decision: ${name}`);
    const bad = results.slice(-views).filter((entry) => entry.problems.length);
    console.log(`${bad.length ? "FAIL" : "ok  "} ${name} CSS=${width}x${height} DPR=${dpr}; ${views} views${bad.length ? `; ${bad.flatMap((entry) => entry.problems).slice(0, 5).join("; ")}` : ""}`);
    await page.close();
  }
} finally {
  const suffix = [option("--profile", "all"), scales.join("-"), themes.join("-"), locales.join("-"), scenes.join("-"), refusals.join("-")].join("_");
  fs.writeFileSync(path.join(out, `results-${suffix}.json`), JSON.stringify(results, null, 2));
  await browser.close(); await server.close();
}
const failures = results.filter((entry) => entry.problems.length);
console.log(`${results.length} popup views; ${failures.length} failures.`);
process.exitCode = failures.length ? 1 : 0;
