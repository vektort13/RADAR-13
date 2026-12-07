// Reproduce the public GitHub artwork and screenshots from local, frozen demo data.
// Run: node tools/ui/release-assets.mjs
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
const VIEWPORT = { width: 1600, height: 1000, deviceScaleFactor: 1 };

function hero() {
  const stars = [[827,79,1.2],[991,109,.8],[1392,90,1],[1513,211,1.5],[874,528,.8],[1483,596,1],[998,619,.8],[1439,431,.8],[765,215,1.1],[1494,351,1],[1098,55,1],[1323,646,1.1],[908,421,.7],[1238,79,.7]];
  return `<svg xmlns="http://www.w3.org/2000/svg" width="1600" height="720" viewBox="0 0 1600 720" role="img" aria-labelledby="title desc">
  <title id="title">RADAR-13 — Windows security monitor</title>
  <desc id="desc">RADAR-13 by Vektor T13. A midnight-blue radar scope with a white R13 monogram and red signal beacons.</desc>
  <defs>
    <radialGradient id="sky" cx="76%" cy="44%" r="78%"><stop stop-color="#103047"/><stop offset=".47" stop-color="#091a2a"/><stop offset="1" stop-color="#050b14"/></radialGradient>
    <radialGradient id="scope"><stop stop-color="#122e43" stop-opacity=".1"/><stop offset=".7" stop-color="#1b4258" stop-opacity=".2"/><stop offset="1" stop-color="#518aa5" stop-opacity=".04"/></radialGradient>
    <linearGradient id="sweep" x1="0" y1="1" x2="1" y2="0"><stop stop-color="#92dcf5" stop-opacity="0"/><stop offset="1" stop-color="#92dcf5" stop-opacity=".18"/></linearGradient>
    <linearGradient id="word" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#f3f8ff"/><stop offset="1" stop-color="#aac5dc"/></linearGradient>
    <linearGradient id="rule"><stop stop-color="#ef7180"/><stop offset=".55" stop-color="#3b6b83"/><stop offset="1" stop-color="#3b6b83" stop-opacity="0"/></linearGradient>
    <pattern id="grid" width="56" height="56" patternUnits="userSpaceOnUse"><path d="M56 0H0V56" fill="none" stroke="#6aa5c0" stroke-opacity=".065"/></pattern>
    <filter id="glow" x="-150%" y="-150%" width="400%" height="400%"><feGaussianBlur stdDeviation="7"/></filter>
  </defs>
  <rect width="1600" height="720" fill="url(#sky)"/>
  <rect x="704" width="896" height="720" fill="url(#grid)"/>
  <g fill="#b8dbed" opacity=".45">${stars.map(([x,y,r]) => `<circle cx="${x}" cy="${y}" r="${r}"/>`).join("")}</g>
  <path d="M48 48h30M48 48v30M1552 48h-30M1552 48v30M48 672h30M48 672v-30M1552 672h-30M1552 672v-30" fill="none" stroke="#49718a" stroke-opacity=".45"/>
  <g font-family="Segoe UI, Arial, sans-serif">
    <g transform="translate(96 103)">
      <rect y="-13" width="5" height="16" rx="2.5" fill="#ef7180"/>
      <text x="21" font-size="14" font-weight="600" letter-spacing="4" fill="#a9c4d9">VEKTOR T13</text>
    </g>
    <text x="96" y="244" fill="#86afc8" font-size="17" font-weight="500" letter-spacing="5">WINDOWS SECURITY MONITOR</text>
    <text x="87" y="364" fill="url(#word)" font-size="110" font-weight="700" letter-spacing="-5">RADAR<tspan fill="#ef7180">-13</tspan></text>
    <path d="M96 399H716" stroke="url(#rule)"/>
    <text x="96" y="461" fill="#d5e7f5" font-size="29" font-weight="350" letter-spacing=".2">Visibility for Windows.</text>
    <text x="96" y="506" fill="#789db6" font-size="18" letter-spacing=".3">Processes. Connections. Events.</text>
    <g transform="translate(96 603)" fill="#91b2ca" font-size="12" font-weight="500" letter-spacing="2">
      <text>LOCAL TELEMETRY</text><circle cx="189" cy="-4" r="2" fill="#ef7180"/><text x="210">RU + EN</text><circle cx="307" cy="-4" r="2" fill="#ef7180"/><text x="328">WINDOWS</text>
    </g>
  </g>
  <g transform="translate(1188 352)">
    <circle r="260" fill="url(#scope)" stroke="#8ebbd4" stroke-opacity=".22"/>
    <circle r="236" fill="none" stroke="#6d9cb6" stroke-opacity=".35" stroke-dasharray="1 11" stroke-linecap="round"/>
    <circle r="194" fill="none" stroke="#79a5be" stroke-opacity=".2"/>
    <circle r="126" fill="none" stroke="#79a5be" stroke-opacity=".18"/>
    <circle r="64" fill="none" stroke="#79a5be" stroke-opacity=".13"/>
    <path d="M-284 0H284M0-284V284" fill="none" stroke="#83b5cd" stroke-opacity=".17"/>
    <path d="M0 0L72-250A260 260 0 0 1 204-161Z" fill="url(#sweep)"/>
    <path d="M0 0L204-161" stroke="#99d6ed" stroke-opacity=".5"/>
    <path d="M-260-10v20M260-10v20M-10-260h20M-10 260h20" fill="none" stroke="#b4d5e8" stroke-opacity=".6"/>
    <g fill="#81abc3" font-family="Consolas, monospace" font-size="11" letter-spacing="2"><text x="-15" y="-277">000</text><text x="276" y="4">090</text><text x="-15" y="292">180</text><text x="-309" y="4">270</text></g>
    <circle cx="-119" cy="-142" r="17" fill="#ec6a7b" opacity=".3" filter="url(#glow)"/>
    <circle cx="-119" cy="-142" r="4.5" fill="#ff8995"/>
    <circle cx="156" cy="117" r="12" fill="#9ed7f2" opacity=".4" filter="url(#glow)"/>
    <circle cx="156" cy="117" r="3" fill="#a9dff5"/>
    <path d="M-131-142h-18M-119-154v-18M144 117h-13M156 129v13" fill="none" stroke="#a5cbe0" stroke-opacity=".4"/>
    <rect x="-128" y="-66" width="256" height="130" rx="18" fill="#091724" fill-opacity=".93" stroke="#77adc8" stroke-opacity=".24"/>
    <text x="-3" y="34" text-anchor="middle" font-family="Segoe UI, Arial, sans-serif" font-size="104" font-weight="650" letter-spacing="-6" fill="#e9f4ff">R<tspan fill="#ef7180">13</tspan></text>
    <text x="0" y="98" text-anchor="middle" font-family="Consolas, monospace" font-size="10" letter-spacing="5" fill="#8bb5cd">SIGNAL / CONTEXT</text>
  </g>
  <path d="M850 650H1460" fill="none" stroke="#79a5be" stroke-opacity=".14"/>
  <g fill="#62879f" font-family="Consolas, monospace" font-size="10" letter-spacing="1.5"><text x="850" y="674">R13 / LOCAL OBSERVER</text><text x="1384" y="674">13.000</text></g>
  </svg>`;
}

const shots = [
  { name: "overview-space", theme: "space", route: "overview" },
  { name: "overview-light", theme: "light", route: "overview" },
  { name: "apps", theme: "space", route: "apps" },
  { name: "app-details", theme: "space", route: "apps?app=c%3A%5Cusers%5Cuser%5Cappdata%5Croaming%5Cpastel%5Cpastel.exe", scene: "queue", revokeRules: [15], scroll: ".apps-row.is-open" },
  { name: "history", theme: "space", route: "history?level=attention" },
  { name: "detection-detail", theme: "space", route: "history?level=attention", action: "clipboard-detail" },
  { name: "port-scans", theme: "space", route: "remote", scene: "scan", scroll: "#remote-in-title", height: 720 },
  { name: "settings-space", theme: "space", route: "settings", scene: "calm" },
];

await fs.mkdir(OUT, { recursive: true });
if (!screenshotsOnly) await fs.writeFile(path.join(OUT, "hero.svg"), hero(), "utf8");
const server = await startServer();
const browser = await puppeteer.launch({ executablePath: CHROME, headless: true,
  args: ["--font-render-hinting=none", "--disable-features=Translate", "--no-first-run", "--no-default-browser-check"],
});
const report = [];
try {
  if (!screenshotsOnly) {
  const artwork = await browser.newPage();
  await artwork.setViewport({ width: 1600, height: 720, deviceScaleFactor: 1 });
  await artwork.setContent(`<html><body style="margin:0">${hero()}</body></html>`, { waitUntil: "load" });
  await artwork.screenshot({ path: path.join(OUT, "hero.png") });
  await artwork.setViewport({ width: 1280, height: 640, deviceScaleFactor: 1 });
  await artwork.setContent(`<html><body style="margin:0;background:#050b14;display:flex;align-items:center;height:640px"><div style="width:1280px;height:576px">${hero().replace('width="1600" height="720"', 'width="1280" height="576"')}</div></body></html>`, { waitUntil: "load" });
  await artwork.screenshot({ path: path.join(OUT, "social-preview.png") });
  await artwork.close();
  }

  for (const shot of shots) {
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("console", (message) => { if (message.type() === "error") errors.push(message.text()); });
    await page.setRequestInterception(true);
    page.on("request", (request) => {
      if (request.url().startsWith(`${server.url}/`) || request.url().startsWith("data:")) request.continue();
      else { errors.push(`Unexpected external request: ${request.url()}`); request.abort(); }
    });
    await page.evaluateOnNewDocument((theme) => {
      localStorage.setItem("radar13.appearance.v1", JSON.stringify({ theme, motion: false }));
    }, shot.theme);
    await page.emulateTimezone("UTC");
    const viewport = { ...VIEWPORT, height: shot.height ?? VIEWPORT.height };
    await page.setViewport(viewport);
    const initialRoute = shot.revokeRules ? "apps?tab=rules" : shot.route;
    await page.goto(`${server.url}/index.html?demo=1&freeze=1&scene=${shot.scene ?? "busy"}&lang=en#/${initialRoute}`, { waitUntil: "networkidle0" });
    await page.waitForSelector(shot.route === "settings" ? ".settings" : shot.route.startsWith("apps") ? ".apps-what" : ".ans, .panel", { timeout: 10000 });
    await page.evaluate(() => document.fonts.ready);
    await new Promise((resolve) => setTimeout(resolve, 350));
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
      overflow: document.documentElement.scrollWidth > innerWidth,
      personalPath: /C:\\Devel\\|C:\\Program Files\\RADAR-13/i.test(document.body.innerText),
      missingTranslation: /\[\[[^\]]+\]\]/.test(document.body.innerText),
    }));
    if (!meta.demo || meta.theme !== shot.theme || meta.locale !== "en" || meta.overflow || meta.personalPath || meta.missingTranslation || errors.length) {
      throw new Error(`${shot.name}: ${JSON.stringify({ ...meta, errors })}`);
    }
    await page.screenshot({ path: path.join(OUT, `${shot.name}.png`) });
    report.push({ name: shot.name, width: viewport.width, height: viewport.height, ...meta });
    await page.close();
  }
  for (const filename of [...(screenshotsOnly ? [] : ["hero.svg", "hero.png", "social-preview.png"]), ...shots.map(({name}) => `${name}.png`)]) {
    console.log(`${filename}: ${(await fs.stat(path.join(OUT, filename))).size} bytes`);
  }
  console.log(JSON.stringify(report, null, 2));
} finally {
  await browser.close();
  await server.close();
}
