// Reproduce the public GitHub artwork and screenshots from local, frozen demo data.
// Run: node tools/ui/release-assets.mjs
// --artwork-only keeps software screenshots; --screenshots-only keeps artwork.
// R13_CHROME may point to another installed Chromium-based browser.
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const OUT = path.join(ROOT, ".github/assets");
const CHROME = process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe";
const screenshotsOnly = process.argv.includes("--screenshots-only");
const artworkOnly = process.argv.includes("--artwork-only");
if (screenshotsOnly && artworkOnly) throw new Error("Choose either --screenshots-only or --artwork-only");
const VIEWPORT = { width: 1600, height: 1000, deviceScaleFactor: 1 };

function hero() {
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1600" height="560" viewBox="0 0 1600 560" role="img" aria-labelledby="title desc">
  <title id="title">RADAR-13 — Know what your apps are doing</title>
  <desc id="desc">A midnight-blue radar scope with the R13 monogram and coral signal beacons. Clipboard, keyboard, network and remote-session activity, by Vektor T13.</desc>
  <defs>
    <radialGradient id="sky" cx="78%" cy="45%" r="85%"><stop stop-color="#14394e"/><stop offset=".55" stop-color="#0a1b2b"/><stop offset="1" stop-color="#050c16"/></radialGradient>
    <radialGradient id="halo"><stop offset=".5" stop-color="#63bbd4" stop-opacity=".11"/><stop offset="1" stop-color="#63bbd4" stop-opacity="0"/></radialGradient>
    <linearGradient id="word" x2="0" y2="1"><stop stop-color="#f5f9ff"/><stop offset="1" stop-color="#b8d1e4"/></linearGradient>
    <linearGradient id="sweep"><stop stop-color="#87d5eb" stop-opacity="0"/><stop offset="1" stop-color="#87d5eb" stop-opacity=".16"/></linearGradient>
    <pattern id="grid" width="44" height="44" patternUnits="userSpaceOnUse"><path d="M44 0H0V44" fill="none" stroke="#85b7cf" stroke-opacity=".055"/></pattern>
    <filter id="glow"><feGaussianBlur stdDeviation="5"/></filter>
  </defs>
  <rect width="1600" height="560" fill="url(#sky)"/>
  <rect x="800" width="800" height="560" fill="url(#grid)"/>
  <path d="M40 40h26M40 40v26M1560 40h-26M1560 40v26M40 520h26M40 520v-26M1560 520h-26M1560 520v-26" fill="none" stroke="#557f98" stroke-opacity=".55"/>
  <g font-family="Segoe UI,Arial,sans-serif">
    <circle cx="99" cy="78" r="4" fill="#ef7180"/>
    <text x="117" y="83" fill="#b4cddd" font-size="14" font-weight="600" letter-spacing="4">VEKTOR T13</text>
    <text x="94" y="233" fill="url(#word)" font-size="112" font-weight="700" letter-spacing="-5">RADAR<tspan fill="#ef7180">-13</tspan></text>
    <text x="99" y="293" fill="#e0edf6" font-size="30" font-weight="400">Know what your apps are doing.</text>
    <path d="M100 324H730" stroke="#51798f" stroke-opacity=".4"/>
    <text x="100" y="370" fill="#a6c8dd" font-size="20">Clipboard. Keyboard.</text>
    <text x="100" y="405" fill="#a6c8dd" font-size="20">Network. Remote sessions.</text>
    <g fill="#91b2ca" font-size="12" font-weight="600" letter-spacing="2">
      <text x="100" y="477">WINDOWS 11</text><circle cx="229" cy="473" r="2" fill="#ef7180"/>
      <text x="249" y="477">LOCAL ACTIVITY</text><circle cx="409" cy="473" r="2" fill="#ef7180"/>
      <text x="429" y="477">RU + EN</text>
    </g>
  </g>
  <g transform="translate(1218 280)">
    <circle r="278" fill="url(#halo)"/>
    <circle r="218" fill="#0a1d2c" fill-opacity=".4" stroke="#97c1d6" stroke-opacity=".25"/>
    <circle r="197" fill="none" stroke="#93c1d7" stroke-opacity=".32" stroke-dasharray="1 9" stroke-linecap="round"/>
    <circle r="154" fill="none" stroke="#7db1ca" stroke-opacity=".2"/>
    <circle r="104" fill="none" stroke="#7db1ca" stroke-opacity=".18"/>
    <circle r="52" fill="none" stroke="#7db1ca" stroke-opacity=".15"/>
    <path d="M-238 0H238M0-238V238" stroke="#96c5dc" stroke-opacity=".18"/>
    <path d="M0 0L50-212A218 218 0 0 1 177-127Z" fill="url(#sweep)"/>
    <path d="M0 0L177-127" stroke="#9ed9ed" stroke-opacity=".5"/>
    <path d="M-218-8v16M218-8v16M-8-218h16M-8 218h16" stroke="#b9d7e7" stroke-opacity=".6"/>
    <g fill="#a8c7db" font-family="Consolas,monospace" font-size="10" letter-spacing="2"><text x="-14" y="-236">000</text><text x="237" y="4">090</text><text x="-14" y="250">180</text><text x="-271" y="4">270</text></g>
    <circle cx="-104" cy="-119" r="14" fill="#ee7081" opacity=".3" filter="url(#glow)"/>
    <circle cx="-104" cy="-119" r="4" fill="#ff8995"/>
    <circle cx="137" cy="108" r="11" fill="#9ed7f2" opacity=".3" filter="url(#glow)"/>
    <circle cx="137" cy="108" r="3" fill="#a9dff5"/>
    <path d="M-117-119h-17M-104-132v-17M124 108h-12M137 121v12" stroke="#accfe2" stroke-opacity=".4"/>
    <rect x="-112" y="-56" width="224" height="112" rx="18" fill="#091724" fill-opacity=".95" stroke="#78adc7" stroke-opacity=".27"/>
    <text x="-2" y="33" text-anchor="middle" font-family="Segoe UI,Arial,sans-serif" font-size="92" font-weight="650" letter-spacing="-5" fill="#eef7ff">R<tspan fill="#ef7180">13</tspan></text>
  </g>
  <g fill="#b5d8e9" opacity=".5"><circle cx="899" cy="74" r="1"/><circle cx="1465" cy="82" r="1.1"/><circle cx="1534" cy="367" r="1"/><circle cx="877" cy="463" r=".8"/><circle cx="1444" cy="485" r=".9"/></g>
  </svg>`;
}

function featureIcons() {
  const shapes = {
    clipboard: '<path d="M25 18h-6v30h26V18h-6M26 17v-3h12v7H26v-4Z"/><path d="M25 29h14M25 35h10M25 41h8"/>',
    keyboard: '<rect x="12" y="22" width="40" height="26" rx="5"/><path d="M19 29h2m6 0h2m6 0h2m6 0h2M19 35h2m6 0h2m6 0h2m6 0h2M22 41h20M27 16l5-5 5 5M32 12v6"/>',
    network: '<circle cx="32" cy="17" r="5"/><circle cx="17" cy="46" r="5"/><circle cx="47" cy="46" r="5"/><path d="M32 22v10M17 41v-9h30v9M32 32v12M28 40l4 4 4-4"/>',
    remote: '<rect x="12" y="14" width="40" height="29" rx="5"/><path d="M25 51h14M32 43v8M18 21h16M39 21h6M38 29l7 7m-7 0h7v-7"/>',
    identity: '<path d="M18 12h21l8 8v32H18V12ZM39 12v9h8"/><circle cx="31" cy="31" r="5"/><path d="M23 45c0-8 16-8 16 0M39 31h4M41 39h2"/>',
    history: '<path d="M14 31a19 19 0 1 1 7 17M14 21v10h10M32 19v14l9 5"/><path d="M13 42h9M13 48h7"/>',
  };
  return Object.entries(shapes).map(([name, shape]) => [`feature-${name}.svg`, `<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64"><rect x=".5" y=".5" width="63" height="63" rx="16" fill="#0b1b2b" stroke="#34566d"/><g fill="none" stroke="#9bd8ec" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${shape}</g><circle cx="52" cy="12" r="3" fill="#ef7180"/></svg>`]);
}

const allShots = [
  { name: "overview-space", theme: "space", route: "overview" },
  { name: "overview-light", theme: "light", route: "overview" },
  { name: "apps", theme: "space", route: "apps" },
  { name: "app-details", theme: "space", route: "apps?app=c%3A%5Cusers%5Cuser%5Cappdata%5Clocal%5Cnotes%5Cnotes.exe", scene: "queue", dossierTab: "identity", scroll: "#apps-inspector" },
  { name: "history", theme: "space", route: "history?level=attention" },
  { name: "detection-detail", theme: "space", route: "history?level=attention", action: "clipboard-detail" },
  { name: "port-scans", theme: "space", route: "remote?tab=inbound", scene: "scan", scroll: "#remote-in-title", height: 720 },
  { name: "settings-space", theme: "space", route: "settings", scene: "calm" },
  { name: "popup", theme: "space", page: "popup.html", scene: "busy", width: 600, height: 400 },
  { name: "windows-protection", theme: "space", route: "health?tab=windows", scene: "security", directory: "docs/screenshots" },
  { name: "security-history", theme: "space", route: "history?security=all", scene: "security", directory: "docs/screenshots" },
];
const only = process.argv.find((arg) => arg.startsWith("--only="))?.slice(7).split(",");
if (only && (!screenshotsOnly || only.some((name) => !allShots.some((shot) => shot.name === name)))) throw new Error("--only requires --screenshots-only and known screenshot names");
const shots = only ? allShots.filter((shot) => only.includes(shot.name)) : allShots;

await fs.mkdir(OUT, { recursive: true });
if (!screenshotsOnly) {
  await fs.writeFile(path.join(OUT, "hero.svg"), hero(), "utf8");
  for (const [name, svg] of featureIcons()) await fs.writeFile(path.join(OUT, name), svg, "utf8");
}
const server = await startServer();
const browser = await puppeteer.launch({ executablePath: CHROME, headless: true,
  args: ["--font-render-hinting=none", "--disable-features=Translate", "--no-first-run", "--no-default-browser-check"],
});
const report = [];
try {
  if (!screenshotsOnly) {
  const artwork = await browser.newPage();
  await artwork.setViewport({ width: 1600, height: 560, deviceScaleFactor: 1 });
  await artwork.setContent(`<html><body style="margin:0">${hero()}</body></html>`, { waitUntil: "load" });
  await artwork.screenshot({ path: path.join(OUT, "hero.png") });
  await artwork.setViewport({ width: 1280, height: 640, deviceScaleFactor: 1 });
  await artwork.setContent(`<html><body style="margin:0;background:#050b14;display:flex;align-items:center;height:640px"><div style="width:1280px;height:448px">${hero().replace('width="1600" height="560"', 'width="1280" height="448"')}</div></body></html>`, { waitUntil: "load" });
  await artwork.screenshot({ path: path.join(OUT, "social-preview.png") });
  await artwork.close();
  }

  for (const shot of artworkOnly ? [] : shots) {
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("console", (message) => { if (message.type() === "error") errors.push(message.text()); });
    await page.setRequestInterception(true);
    page.on("request", async (request) => {
      if (!request.url().startsWith(`${server.url}/`) && !request.url().startsWith("data:")) {
        errors.push(`Unexpected external request: ${request.url()}`); await request.abort(); return;
      }
      const pathname = new URL(request.url()).pathname;
      try {
        // Export the normal installed-mode presentation with the same frozen
        // fictional records. Keep the demo label; only the developer token changes.
        if (pathname === "/js/transport/demo.js") {
          const source = await fs.readFile(path.join(ROOT, "ui/js/transport/demo.js"), "utf8");
          await request.respond({ status: 200, contentType: "text/javascript; charset=utf-8", body: source.replaceAll("dev_mode: true", "dev_mode: false") });
        } else if (pathname.startsWith("/demo/") && pathname.endsWith(".json")) {
          const messages = JSON.parse(await fs.readFile(path.join(ROOT, "ui", pathname.slice(1)), "utf8"));
          const body = messages.map((message) => message.type === "welcome" ? { ...message, dev_mode: false } : message);
          await request.respond({ status: 200, contentType: "application/json", body: JSON.stringify(body) });
        } else await request.continue();
      } catch (error) { errors.push(`Screenshot fixture: ${error.message}`); await request.abort(); }
    });
    await page.evaluateOnNewDocument((theme) => {
      localStorage.setItem("radar13.appearance.v1", JSON.stringify({ theme, motion: false }));
    }, shot.theme);
    await page.emulateTimezone("UTC");
    const viewport = { ...VIEWPORT, width: shot.width ?? VIEWPORT.width, height: shot.height ?? VIEWPORT.height };
    await page.setViewport(viewport);
    const initialRoute = shot.revokeRules ? "apps?tab=rules" : shot.route;
    await page.goto(`${server.url}/${shot.page ?? "index.html"}?demo=1&freeze=1&scene=${shot.scene ?? "busy"}&lang=en${initialRoute ? `#/${initialRoute}` : ""}`, { waitUntil: "networkidle0" });
    await page.waitForSelector(shot.page === "popup.html" ? ".pcard--compact" : "#view .block, #view .panel, #view .settings", { timeout: 10000 });
    await page.evaluate(() => document.fonts.ready);
    await new Promise((resolve) => setTimeout(resolve, 350));
    if (shot.dossierTab) {
      const selector = `[data-focus-key="apps-inspector-tab:${shot.dossierTab}"]`;
      await page.waitForSelector(selector, { visible: true, timeout: 10000 });
      await page.click(selector);
      await page.waitForSelector(`${selector}[aria-checked="true"]`, { timeout: 10000 });
    }
    if (shot.revokeRules) {
      // Apply the normal rule-removal flow in the administrator demo session.
      for (const id of shot.revokeRules) {
        const selector = `[data-focus-key="revoke:${id}"]`;
        await page.waitForSelector(selector, { visible: true, timeout: 10000 });
        await page.click(selector);
        const confirm = `[data-focus-key="revoke-yes:${id}"]`;
        await page.waitForSelector(confirm, { visible: true, timeout: 10000 });
        await page.click(confirm);
        await page.waitForFunction((rule) => !document.getElementById(`apps-rule-${rule}`), { timeout: 10000 }, id);
      }
      await page.evaluate((route) => { location.hash = `#/${route}`; }, shot.route);
      await page.waitForSelector(".apps-row.is-open", { visible: true, timeout: 10000 });
      await page.waitForFunction(() => !document.querySelector(".toast"), { timeout: 10000 });
      await new Promise((resolve) => setTimeout(resolve, 350));
      const dossier = await page.$eval(".apps-row.is-open", (element) => element.innerText);
      if (/screen capture|camera|microphone|autorun/i.test(dossier)) throw new Error(`${shot.name}: unsupported capability in the program dossier`);
    }
    if (shot.action === "clipboard-detail") {
      const opened = await page.evaluate(() => {
        const row = [...document.querySelectorAll("li.hist-ev")].find((item) => /may have replaced the clipboard/.test(item.querySelector(".ev__say")?.textContent ?? ""));
        row?.querySelector(".ev__say")?.click();
        return Boolean(row);
      });
      if (!opened) throw new Error(`${shot.name}: no clipboard substitution record`);
      await page.waitForSelector(".drawer", { timeout: 10000 });
    }
    if (shot.scroll) {
      await page.evaluate((selector) => {
        const target = document.querySelector(selector);
        if (!target) throw new Error(`Missing screenshot section ${selector}`);
        const section = target.matches(".apps-row") ? target : target.closest("section") ?? target;
        window.scrollBy(0, section.getBoundingClientRect().top - 90);
      }, shot.scroll);
    }
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const meta = await page.evaluate(() => ({
      demo: Boolean(document.querySelector("#demo-flag")?.getClientRects().length),
      theme: document.documentElement.dataset.theme,
      locale: document.documentElement.lang,
      developerMarker: Boolean(document.querySelector(".devtag")),
      overflow: document.documentElement.scrollWidth > innerWidth,
      personalPath: /C:\\Devel\\|C:\\Program Files\\RADAR-13/i.test(document.body.innerText),
      missingTranslation: /\[\[[^\]]+\]\]/.test(document.body.innerText),
    }));
    if (!meta.demo || meta.theme !== shot.theme || meta.locale !== "en" || meta.developerMarker || meta.overflow || meta.personalPath || meta.missingTranslation || errors.length) {
      throw new Error(`${shot.name}: ${JSON.stringify({ ...meta, errors })}`);
    }
    const destination = shot.directory ? path.join(ROOT, shot.directory) : OUT;
    await fs.mkdir(destination, { recursive: true });
    await page.screenshot({ path: path.join(destination, `${shot.name}.png`) });
    report.push({ name: shot.name, width: viewport.width, height: viewport.height, ...meta });
    await page.close();
  }
  for (const filename of [...(screenshotsOnly ? [] : ["hero.svg", "hero.png", "social-preview.png"].map((name) => path.join(OUT, name))),
    ...(artworkOnly ? [] : shots).map((shot) => path.join(shot.directory ? path.join(ROOT, shot.directory) : OUT, `${shot.name}.png`))]) {
    console.log(`${path.relative(ROOT, filename)}: ${(await fs.stat(filename)).size} bytes`);
  }
  console.log(JSON.stringify(report, null, 2));
} finally {
  await browser.close();
  await server.close();
}
