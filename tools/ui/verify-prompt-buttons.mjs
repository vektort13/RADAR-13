// Check the painted text of every offered decision against its own button.
// Includes the narrow floating card of the main window and native popup sizes.
// node tools/ui/verify-prompt-buttons.mjs [--profile main-normal] [--scales 100,200] [--fixture after,before,mixed]
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";
import { installCapture, takeSends } from "./sends.mjs";

const args = process.argv.slice(2);
const option = (key, fallback) => args.includes(key) ? args[args.indexOf(key) + 1] : fallback;
const scales = option("--scales", "100,125,150,175,200").split(",").map(Number);
const locales = option("--locale", "ru,en").split(",");
const themes = option("--theme", "light,space").split(",");
const scenes = option("--scene", "busy").split(",");
const fixtures = option("--fixture", "after,before,mixed").split(",");
assert.ok(scales.every((value) => [100, 125, 150, 175, 200].includes(value)));
assert.ok(locales.every((value) => ["ru", "en"].includes(value)));
assert.ok(themes.every((value) => ["light", "space"].includes(value)));
assert.ok(fixtures.every((value) => ["scene", "after", "before", "mixed"].includes(value)));
const profiles = [
  { id: "popup-minimum", page: "popup.html", width: 480, height: 280 },
  { id: "popup-default", page: "popup.html", width: 600, height: 400 },
  { id: "main-normal", page: "index.html", width: 1350, height: 900 },
  { id: "main-scaled", page: "index.html", width: 1350, height: 900, physical: true },
].filter((profile) => option("--profile", "all") === "all" || profile.id === option("--profile", "all"));
assert.ok(profiles.length, "unknown profile");
const output = path.resolve("target/prompt-buttons");
fs.mkdirSync(output, { recursive: true });
const results = [];
const server = await startServer({ port: 0 });
const browser = await puppeteer.launch({ executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe", headless: true });

export function inspectPromptButtons() {
  const problems = [];
  const card = document.querySelector(".pcard--compact:not(.motion-leaving)");
  if (!card) return { problems: ["no decision card"], buttons: [] };
  const actions = card.querySelector(".pcard__actions");
  const buttons = [...card.querySelectorAll(".pcard__actions .pcard__choice")];
  const visible = (element) => {
    const rect = element.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };
  if (new Set(buttons.map((button) => Math.round(button.getBoundingClientRect().top))).size > 1) problems.push("decisions use multiple rows");
  const measured = buttons.map((button) => {
    const rect = button.getBoundingClientRect(), css = getComputedStyle(button);
    const content = {
      left: rect.left + parseFloat(css.borderLeftWidth) + parseFloat(css.paddingLeft),
      right: rect.right - parseFloat(css.borderRightWidth) - parseFloat(css.paddingRight),
      top: rect.top + parseFloat(css.borderTopWidth) + parseFloat(css.paddingTop),
      bottom: rect.bottom - parseFloat(css.borderBottomWidth) - parseFloat(css.paddingBottom),
    };
    let textRects = 0;
    const walker = document.createTreeWalker(button, NodeFilter.SHOW_TEXT);
    for (let text = walker.nextNode(); text; text = walker.nextNode()) {
      if (!text.textContent.trim()) continue;
      const range = document.createRange();
      range.selectNodeContents(text);
      for (const bounds of range.getClientRects()) {
        if (!bounds.width || !bounds.height) continue;
        textRects++;
        if (bounds.left < content.left - 1 || bounds.right > content.right + 1
          || bounds.top < content.top - 1 || bounds.bottom > content.bottom + 1) {
          problems.push(`text escapes button content: ${button.dataset.offerIndex}: ${text.textContent}`);
        }
      }
    }
    for (const line of button.querySelectorAll(".pcard__choice-label, .pcard__choice-term")) {
      const lineRange = document.createRange();
      lineRange.selectNodeContents(line);
      const rows = new Set([...lineRange.getClientRects()].filter((bounds) => bounds.width && bounds.height).map((bounds) => Math.round(bounds.top)));
      if (getComputedStyle(line).whiteSpace !== "nowrap" || rows.size !== 1) problems.push(`decision label or duration wraps: ${line.textContent}`);
    }
    if (button.scrollWidth > button.clientWidth + 1 || button.scrollHeight > button.clientHeight + 1) problems.push(`button content overflows: ${button.innerText}`);
    const hit = document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2);
    if (!hit || hit !== button && !button.contains(hit)) problems.push(`button covered: ${button.innerText}`);
    if (rect.top < -1 || rect.left < -1 || rect.bottom > innerHeight + 1 || rect.right > innerWidth + 1) problems.push(`button outside viewport: ${button.innerText}`);
    if (actions) {
      const row = actions.getBoundingClientRect();
      if (rect.left < row.left - 1 || rect.right > row.right + 1) problems.push(`button outside action row: ${button.innerText}`);
    }
    return { text: button.innerText, ariaLabel: button.getAttribute("aria-label"), offerIndex: button.dataset.offerIndex,
      width: rect.width, height: rect.height, whiteSpace: css.whiteSpace, textRects };
  });
  for (const element of [card, ...card.querySelectorAll("*")].filter(visible)) {
    const css = getComputedStyle(element);
    if (/(auto|scroll)/.test(css.overflowY) && element.scrollHeight > element.clientHeight + 1) problems.push("decision card has vertical scrolling");
    if (/(auto|scroll)/.test(css.overflowX) && element.scrollWidth > element.clientWidth + 1) problems.push("decision card has horizontal scrolling");
  }
  const root = document.documentElement;
  if (document.body.classList.contains("popup") && (root.scrollHeight > innerHeight + 1 || root.scrollWidth > innerWidth + 1)) problems.push(`popup scrolls: ${root.scrollWidth}x${root.scrollHeight}`);
  return { problems: [...new Set(problems)], viewport: [innerWidth, innerHeight, devicePixelRatio], cardWidth: card.getBoundingClientRect().width,
    seq: card.dataset.seq, buttons: measured };
}

async function settle(page) {
  await page.evaluate(async () => {
    await document.fonts.ready;
    await Promise.all(document.getAnimations().filter((animation) => animation.id.startsWith("r13:")).map((animation) => animation.finished.catch(() => {})));
    await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
  });
}

async function installOfferFixture(page, fixture, scene) {
  if (fixture === "scene") return;
  await page.evaluateOnNewDocument(({ fixture, scene }) => {
    const listeners = new Set(), queued = [];
    let post = null, boot = null;
    const deliver = (envelope) => {
      if (envelope.t === "msg" && envelope.message.heartbeat) boot = envelope.message.heartbeat.boot;
      if (envelope.t === "msg" && envelope.message.type === "prompt") {
        const original = envelope.message.prompt;
        const forever = { type: "forever" }, untilReboot = { type: "until_reboot", boot };
        const temporary = { type: "until", utc_ms: original.expires_utc_ms + 600_000 };
        const dated = { type: "until", utc_ms: original.expires_utc_ms + 10 * 86_400_000 };
        const offer = (capability, decision, term) => ({ capability, decision, term });
        let capability = "clip.read", timing = "after", on_timeout = "ask";
        let offers = [offer(capability, "allow", untilReboot), offer(capability, "allow", forever), offer("net", "deny", forever)];
        if (fixture === "before") {
          capability = "net"; timing = "before"; on_timeout = "deny";
          offers = [offer("net", "deny", forever), offer("net", "allow", temporary), offer("net", "allow", untilReboot), offer("net", "allow", forever)];
        } else if (fixture === "mixed") {
          offers.push(offer("screen", "allow", untilReboot), offer("remote", "allow", dated), offer("kbd.poll", "ask", forever));
        }
        envelope = { ...envelope, message: { ...envelope.message, prompt: { ...original, capability, timing, on_timeout, offers } } };
      }
      for (const listener of listeners) listener({ data: envelope });
    };
    globalThis.chrome ??= {};
    globalThis.chrome.webview = {
      addEventListener: (_, listener) => listeners.add(listener),
      removeEventListener: (_, listener) => listeners.delete(listener),
      postMessage: (envelope) => post ? post(envelope) : queued.push(envelope),
    };
    void import(`${location.origin}/js/transport/demo.js`).then(({ createDemoTransport }) => {
      const demo = createDemoTransport({ scene, freeze: true });
      demo.start(deliver);
      post = (envelope) => demo.post(envelope);
      for (const envelope of queued) post(envelope);
    });
  }, { fixture, scene });
}

try {
  for (const profile of profiles) for (const scale of scales) for (const locale of locales) for (const theme of themes) for (const scene of scenes) for (const fixture of fixtures) {
    const dpr = scale / 100;
    const width = profile.physical ? Math.floor(profile.width / dpr) : profile.width;
    const height = profile.physical ? Math.floor(profile.height / dpr) : profile.height;
    const name = `${profile.id}-${scale}-${locale}-${theme}-${scene}-${fixture}`;
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    await page.setViewport({ width, height, deviceScaleFactor: dpr });
    await installCapture(page);
    await installOfferFixture(page, fixture, scene);
    await page.evaluateOnNewDocument((theme) => localStorage.setItem("radar13.appearance.v1", JSON.stringify({ theme })), theme);
    await page.goto(`${server.url}/${profile.page}?demo=1&freeze=1&scene=${scene}&lang=${locale}`, { waitUntil: "domcontentloaded" });
    await page.waitForSelector(".pcard--compact, .pstack__more");
    if (await page.$(".pstack__more")) await page.click(".pstack__more");
    await page.waitForSelector(".pcard--compact");
    const seen = new Set();
    let failed = false;
    for (let question = 0; question < 24; question++) {
      await settle(page);
      const result = await page.evaluate(inspectPromptButtons);
      if (seen.has(result.seq)) break;
      seen.add(result.seq);
      for (let choices = 0; choices < 16; choices++) {
        await settle(page);
        const data = choices === 0 ? result : await page.evaluate(inspectPromptButtons);
        const item = { name: `${name}-${question}-${choices}`, ...data, problems: [...errors, ...data.problems] };
        results.push(item);
        if (item.problems.length) {
          failed = true;
        }
        if (!args.includes("--no-shots") && (item.problems.length || args.includes("--shots") && question === 0)) await page.screenshot({ path: path.join(output, `${item.name}.png`) });
        const next = await page.$('[data-focus-key="pc:choices:next"]:not(:disabled)');
        if (!next) break;
        await next.click();
        if (choices === 15) throw new Error(`choice paging did not end: ${name}`);
      }
      const next = await page.$(".pcard__more");
      if (!next) break;
      await next.click();
      if (question === 23) throw new Error(`question queue did not wrap: ${name}`);
    }
    const changes = (await takeSends(page)).filter((message) => !message.type.startsWith("get_"));
    assert.deepEqual(changes, [], `layout checks must never send a decision: ${name}`);
    console.log(`${failed ? "FAIL" : "ok  "} ${name} viewport=${width}x${height} DPR=${dpr}`);
    await page.close();
  }
} finally {
  const suffix = [option("--profile", "all"), scales.join("-"), locales.join("-"), themes.join("-"), scenes.join("-"), fixtures.join("-")].join("_");
  fs.writeFileSync(path.join(output, `results-${suffix}.json`), JSON.stringify(results, null, 2));
  await browser.close();
  await server.close();
}
const failures = results.filter((result) => result.problems.length);
console.log(`${results.length} decision rows; ${results.reduce((count, result) => count + result.buttons.length, 0)} buttons; ${failures.length} failures.`);
process.exitCode = failures.length ? 1 : 0;
