// RADAR-13 · screenshots of the interface and layout checks, from the demo transport.
//
//   node tools/ui/shots.mjs                 checks + the standard set of screenshots
//   node tools/ui/shots.mjs --only busy     only the shots whose name contains «busy»
//   node tools/ui/shots.mjs --no-shots      checks only
//   node tools/ui/shots.mjs --theme space   the same checks in the Space theme
//   node tools/ui/shots.mjs --full          additionally a full-page shot of every main-window shot
//   node tools/ui/shots.mjs --part 2/3      only every third shot, starting with the second: a long run split
//                                           into parts that can run side by side (each has its own server
//                                           and browser) and together cover the whole set
//
// One foreground command: the static server (serve.mjs) starts in this process
// on a free 127.0.0.1 port, Chrome opens the pages, and both are closed at the
// end. Nothing leaves the machine: every request that is not to that server is
// aborted and reported.
//
// Every page is opened with ?demo=1&freeze=1 (the clock stands at T0, so the
// shots are repeatable) and in the UTC time zone. For every page it checks:
//   - no console error, no page error, no Content-Security-Policy violation, no request outside the server;
//   - nothing sticks out of the window horizontally (document and every visible element);
//   - no visible text smaller than 11 px;
//   - no text clipped without an ellipsis (an element whose content is wider than its box while overflow is hidden);
//   - no missing dictionary key ("[[key]]" on the page);
//   - at most one citron and one cobalt field, and paper on at least two thirds of the view
//     (design-system.md, «Не больше одного цитронового и одного кобальтового поля на экран;
//     бумага занимает не меньше двух третей»), enforced over the whole page AND on the first
//     screen (what a person sees on opening the window); a full-window state panel is exempt;
//   - text contrast as it is seen: colour, alpha and the opacity of every ancestor over the first
//     solid background (4.5:1, 3:1 for large text and meaningful single glyphs);
//   - the floating prompt card covers no paragraph, list item, heading, chart, row or table;
//   - every message the page sends passes its own check and has a shape the Rust contract test
//     decodes (ui/tests/page-sends.json, captured by capture-sends.mjs).
// Output: design/shots/ui/*.png. Exit code 1 if a check fails.
//
// Another Chromium browser: set R13_CHROME to its executable.
// `scale` below changes raster density at a fixed CSS size. OS-scale reflow is
// checked separately by verify-scales.mjs using physical work area / scale.

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import puppeteer from "puppeteer-core";

import { checkPageClientMessage } from "../../ui/js/transport/envelope.js";
import { startServer, UI_ROOT } from "./serve.mjs";
import { installCapture, readSends, shapeOf, takeSends } from "./sends.mjs";

/** The shapes the Rust contract test decodes (ui/tests/page-sends.json, captured by capture-sends.mjs). */
const KNOWN_SHAPES = new Set(readSends().map(shapeOf));

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const OUT_DIR = path.join(REPO_ROOT, "design", "shots", "ui");
const CHROME = process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe";

const args = process.argv.slice(2);
const only = args.includes("--only") ? args[args.indexOf("--only") + 1] : null;
const noShots = args.includes("--no-shots");
const theme = args.includes("--theme") ? args[args.indexOf("--theme") + 1] : "light";
if (!["light", "space"].includes(theme)) throw new Error("--theme wants light or space");
const full = args.includes("--full");
const partArg = args.includes("--part") ? args[args.indexOf("--part") + 1] : null;
const part = partArg && /^\d+\/\d+$/.test(partArg) ? partArg.split("/").map(Number) : null;
if (partArg && (!part || part[0] < 1 || part[0] > part[1])) throw new Error(`--part wants i/n with 1 <= i <= n, got ${partArg}`);

/**
 * name, query, viewport, optional action. `check` only: no screenshot, the checks still run.
 * The required set: busy at four widths (ru), busy in English, the five states, the drawer, scale 1.5.
 */
const SHOTS = [
  ...[800, 1024, 1440, 1920].flatMap((width) => ["ru", "en"].map((locale) => ({ name: `orbit-settings-${width}-${locale}`, query: `scene=busy&lang=${locale}#/settings`, width, height: 900 }))),
  ...["ru", "en"].flatMap((locale) => [
    { name: `orbit-about-1440-${locale}`, query: `scene=busy&lang=${locale}#/settings`, width: 1440, height: 900, action: "settings-about" },
    { name: `orbit-advanced-1024-${locale}`, query: `scene=busy&lang=${locale}#/settings`, width: 1024, height: 900, action: "settings-advanced" },
    ...[1024, 1440].map((width) => ({ name: `orbit-rules-${width}-${locale}`, query: `scene=busy&lang=${locale}#/apps?tab=rules`, width, height: 900 })),
  ]),
  { name: "busy-1024-ru", query: "scene=busy", width: 1024, height: 900 },
  { name: "busy-1240-ru", query: "scene=busy", width: 1240, height: 900 },
  { name: "busy-1440-ru", query: "scene=busy", width: 1440, height: 900 },
  { name: "busy-1920-ru", query: "scene=busy", width: 1920, height: 900 },
  { name: "busy-1440-en", query: "scene=busy&lang=en", width: 1440, height: 900 },
  { name: "calm-1440", query: "scene=calm", width: 1440, height: 900 },
  { name: "stale-1440", query: "scene=stale", width: 1440, height: 900 },
  { name: "offline-1440", query: "scene=offline", width: 1440, height: 900 },
  { name: "untrusted-1440", query: "scene=untrusted", width: 1440, height: 900 },
  { name: "hostile-1440", query: "scene=hostile", width: 1440, height: 900 },
  { name: "drawer-1440", query: "scene=busy", width: 1440, height: 900, action: "drawer" },
  { name: "busy-1440-scale150", query: "scene=busy", width: 1440, height: 900, scale: 1.5 },
  // Beyond the required set.
  { name: "queue-1440", query: "scene=queue", width: 1440, height: 900 },
  { name: "table-1440", query: "scene=busy", width: 1440, height: 900, action: "table" },
  { name: "drawer-net-1024-en", query: "scene=busy&lang=en", width: 1024, height: 900, action: "drawer-net" },
  { name: "mismatch-1440", query: "scene=mismatch", width: 1440, height: 900 },
  { name: "notransport-1440", query: "", width: 1440, height: 900, demo: false },
  { name: "min-1024x640", query: "scene=busy", width: 1024, height: 640 },
  // a screen smaller than the window is made for (1366 × 768 at 150 %): the contents keep only their numbers
  { name: "narrow-910x560-ru", query: "scene=busy", width: 910, height: 560 },
  // four-digit counts and a seven-digit journal: every figure stays inside its field
  { name: "flood-1440-ru", query: "scene=flood", width: 1440, height: 900 },
  { name: "flood-history-910x560-ru", query: "scene=flood#/history", width: 910, height: 560 },
  { name: "check-flood-1024-en", query: "scene=flood&lang=en", width: 1024, height: 900, check: true },
  { name: "check-flood-history-1024x640", query: "scene=flood#/history", width: 1024, height: 640, check: true },
  { name: "check-flood-history-1920-en", query: "scene=flood&lang=en#/history", width: 1920, height: 900, check: true },
  // in a low window the card waits folded while it would lie over the side column of the top band
  { name: "remote-min-1024x640-en", query: "scene=busy&lang=en#/remote", width: 1024, height: 640 },
  { name: "history-min-1024x640", query: "scene=busy#/history", width: 1024, height: 640 },
  { name: "busy-2560", query: "scene=busy", width: 2560, height: 1200 },
  { name: "busy-1024-scale125", query: "scene=busy", width: 1024, height: 768, scale: 1.25 },
  { name: "popup-600", page: "popup.html", query: "scene=busy", width: 600, height: 400 },
  // the stand-alone window with the after-the-fact question in front (the one with withheld choices), both languages
  { name: "popup-after-600-ru", page: "popup.html", query: "scene=busy", width: 600, height: 400, action: "second" },
  { name: "popup-after-600-en", page: "popup.html", query: "scene=busy&lang=en", width: 600, height: 400, action: "second" },
  { name: "popup-hostile-480-ru", page: "popup.html", query: "scene=hostile", width: 480, height: 340 },
  // a question with nothing on offer (model v3): the withheld choice disabled, with its reason, no button
  { name: "withheld-1240-ru", query: "scene=withheld", width: 1240, height: 900 },
  { name: "popup-withheld-600-ru", page: "popup.html", query: "scene=withheld", width: 600, height: 400 },
  { name: "popup-withheld-600-en", page: "popup.html", query: "scene=withheld&lang=en", width: 600, height: 400 },
  { name: "popup-idle-600-en", page: "popup.html", query: "scene=calm&lang=en", width: 600, height: 400 },
  { name: "brand", brand: true, width: 360, height: 120 },
  // Overflow checks only, in both languages at every required width.
  ...[1024, 1240, 1440, 1920].flatMap((width) => [
    { name: `check-busy-${width}-en`, query: "scene=busy&lang=en", width, height: 900, check: true },
    { name: `check-hostile-${width}-ru`, query: "scene=hostile", width, height: 900, check: true },
    { name: `check-calm-${width}-en`, query: "scene=calm&lang=en", width, height: 900, check: true },
  ]),
  { name: "check-stale-1024-en", query: "scene=stale&lang=en", width: 1024, height: 900, check: true },
  { name: "check-untrusted-1024-en", query: "scene=untrusted&lang=en", width: 1024, height: 900, check: true },
  { name: "check-offline-1024-ru", query: "scene=offline", width: 1024, height: 900, check: true },
  { name: "check-drawer-1024-ru", query: "scene=hostile", width: 1024, height: 900, action: "drawer", check: true },
  // Views 04 «Удалённый доступ и сеть» and 05 «Состояние защиты»: the route rides at the end of the query.
  // Views 02 «Приложения и правила» and 03 «История» use the same set.
  ...["remote", "health", "apps", "history"].flatMap((view) => [
    ...[1024, 1240, 1440, 1920].map((width) => ({ name: `${view}-busy-${width}-ru`, query: `scene=busy#/${view}`, width, height: 900 })),
    { name: `${view}-busy-1440-en`, query: `scene=busy&lang=en#/${view}`, width: 1440, height: 900 },
    { name: `${view}-stale-1440`, query: `scene=stale#/${view}`, width: 1440, height: 900 },
    { name: `${view}-hostile-1440`, query: `scene=hostile#/${view}`, width: 1440, height: 900 },
    { name: `${view}-calm-1440`, query: `scene=calm#/${view}`, width: 1440, height: 900 },
    ...[1024, 1240, 1440, 1920].flatMap((width) => [
      { name: `check-${view}-busy-${width}-en`, query: `scene=busy&lang=en#/${view}`, width, height: 900, check: true },
      { name: `check-${view}-hostile-${width}-en`, query: `scene=hostile&lang=en#/${view}`, width, height: 900, check: true },
    ]),
    { name: `check-${view}-stale-1024-en`, query: `scene=stale&lang=en#/${view}`, width: 1024, height: 900, check: true },
    { name: `check-${view}-min-1024x640`, query: `scene=busy#/${view}`, width: 1024, height: 640, check: true },
  ]),
  // View 02 with one program's dossier open; view 03 over a journal whose chain did not verify.
  { name: "apps-dossier-1440", query: "scene=busy#/apps?app=c%3A%5Cusers%5Cuser%5Cappdata%5Croaming%5Cpastel%5Cpastel.exe", width: 1440, height: 900 },
  { name: "apps-dossier-1024-en", query: "scene=busy&lang=en#/apps?app=c%3A%5Cusers%5Cuser%5Cappdata%5Croaming%5Cpastel%5Cpastel.exe", width: 1024, height: 900 },
  { name: "history-tampered-1440", query: "scene=tampered#/history", width: 1440, height: 900 },
  // integrity not verified is a problem mark, never the hatch: the coverage of view 05 and the Overview chart
  { name: "health-tampered-1440", query: "scene=tampered#/health", width: 1440, height: 900, scroll: "#health-cov-title" },
  { name: "tampered-1440", query: "scene=tampered", width: 1440, height: 900 },
  { name: "check-history-tampered-1024-en", query: "scene=tampered&lang=en#/history", width: 1024, height: 900, check: true },
  // Model v4: inbound port scans (the lane «Входящие отказы», the LAN suspicion, view 04's section),
  // and the computer-wide setting being off.
  ...[1024, 1240, 1440, 1920].flatMap((width) => [
    { name: `scan-${width}-ru`, query: "scene=scan", width, height: 900 },
    { name: `remote-scan-${width}-ru`, query: "scene=scan#/remote", width, height: 900, scroll: "#remote-in-title" },
  ]),
  { name: "scan-1440-en", query: "scene=scan&lang=en", width: 1440, height: 900 },
  { name: "remote-scan-1440-en", query: "scene=scan&lang=en#/remote", width: 1440, height: 900, scroll: "#remote-in-title" },
  { name: "history-scan-1440", query: "scene=scan#/history", width: 1440, height: 900 },
  { name: "drawer-scan-1440", query: "scene=scan", width: 1440, height: 900, action: "drawer" },
  { name: "scan-off-1440", query: "scene=scan_off", width: 1440, height: 900 },
  { name: "remote-scan-off-1440", query: "scene=scan_off#/remote", width: 1440, height: 900, scroll: "#remote-in-title" },
  { name: "remote-scan-off-1440-en", query: "scene=scan_off&lang=en#/remote", width: 1440, height: 900, scroll: "#remote-in-title" },
  { name: "health-scan-off-1440", query: "scene=scan_off#/health", width: 1440, height: 900 },
  // Model v4b: the scan events off is a quiet partial — «narrowed by a setting», calm cobalt, never a problem —
  // in the Overview and view 05 at the narrowest width too; the reply-shaped drops in the record drawer.
  { name: "scan-off-1024-ru", query: "scene=scan_off", width: 1024, height: 900 },
  { name: "health-scan-off-1024-ru", query: "scene=scan_off#/health", width: 1024, height: 900 },
  { name: "health-scan-off-cov-1440", query: "scene=scan_off#/health", width: 1440, height: 900, scroll: "#health-cov-title" },
  // (minute summaries are service records: the history lists them with the switch on, ?svc=1)
  { name: "drawer-inbound-1440-ru", query: "scene=scan#/history?svc=1", width: 1440, height: 900, action: "drawer-inbound" },
  { name: "drawer-inbound-1024-en", query: "scene=scan&lang=en#/history?svc=1", width: 1024, height: 900, action: "drawer-inbound" },
  { name: "history-scan-off-1440", query: "scene=scan_off#/history", width: 1440, height: 900 },
  { name: "check-scan-off-1024-en", query: "scene=scan_off&lang=en", width: 1024, height: 900, check: true },
  { name: "check-health-scan-off-1024-en", query: "scene=scan_off&lang=en#/health", width: 1024, height: 900, check: true },
  { name: "check-remote-scan-1024-en", query: "scene=scan&lang=en#/remote", width: 1024, height: 900, check: true },
  { name: "check-remote-scan-off-1024-en", query: "scene=scan_off&lang=en#/remote", width: 1024, height: 900, check: true },
  // Model v5: the time the service did not run — a first start (nothing before the journal: no hatch, the
  // marker «журнал начинается в HH:MM») and a crash (the red hatch); the busy scene holds a clean stop (the
  // quiet cobalt hatch). The refusal counters and the digest line, the scope of rules and prompts, another
  // user's rules, a sessions reply cut to fit a frame, the drawer of a network block that changed with the file.
  ...["first", "crash"].flatMap((scene) => [
    { name: `${scene}-1440-ru`, query: `scene=${scene}`, width: 1440, height: 900 },
    { name: `${scene}-1024-en`, query: `scene=${scene}&lang=en`, width: 1024, height: 900 },
    { name: `health-${scene}-1440`, query: `scene=${scene}#/health`, width: 1440, height: 900, scroll: "#health-cov-title" },
    { name: `history-${scene}-1440`, query: `scene=${scene}#/history`, width: 1440, height: 900 },
    { name: `remote-${scene}-1440-en`, query: `scene=${scene}&lang=en#/remote`, width: 1440, height: 900, scroll: "#remote-tl-title" },
    { name: `check-health-${scene}-1024-en`, query: `scene=${scene}&lang=en#/health`, width: 1024, height: 900, check: true },
    { name: `check-history-${scene}-1024-en`, query: `scene=${scene}&lang=en#/history`, width: 1024, height: 900, check: true },
    { name: `check-${scene}-min-1024x640`, query: `scene=${scene}`, width: 1024, height: 640, check: true },
  ]),
  { name: "health-refuse-busy-1440", query: "scene=busy#/health", width: 1440, height: 900, scroll: "#health-refuse-title" },
  { name: "health-refuse-flood-1024-en", query: "scene=flood&lang=en#/health", width: 1024, height: 900, scroll: "#health-refuse-title" },
  { name: "remote-sess-hostile-1440", query: "scene=hostile#/remote", width: 1440, height: 900, scroll: "#remote-sess-title" },
  { name: "remote-sess-hostile-1024-en", query: "scene=hostile&lang=en#/remote", width: 1024, height: 900, scroll: "#remote-sess-title" },
  { name: "apps-hostile-1024-en", query: "scene=hostile&lang=en#/apps", width: 1024, height: 900 },
  { name: "drawer-netblock-1440-ru", query: "scene=busy#/history", width: 1440, height: 900, action: "drawer-match", match: "снова заблокирована" },
  { name: "drawer-netblock-1024-en", query: "scene=busy&lang=en#/history", width: 1024, height: 900, action: "drawer-match", match: "blocked again" },
  { name: "queue-1024-en", query: "scene=queue&lang=en", width: 1024, height: 900 },
  // The masthead in the widths where the navigation once ran into the clock, in both languages.
  ...[1024, 1100, 1199, 1200, 1259, 1270, 1280, 1300, 1339, 1340, 1499, 1500].flatMap((width) => [
    { name: `check-mast-${width}-ru`, query: "scene=busy", width, height: 900, check: true },
    { name: `check-mast-${width}-en`, query: "scene=busy&lang=en", width, height: 900, check: true },
  ]),
];

/** Runs inside the page: layout problems as a list of strings. */
function inspectLayout() {
  const problems = [];
  const vw = document.documentElement.clientWidth;
  const describe = (el) => {
    const cls = typeof el.className === "string" ? el.className : el.className?.baseVal ?? "";
    const text = (el.textContent ?? "").trim().replace(/\s+/g, " ").slice(0, 60);
    return `<${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ""}${cls ? `.${cls.trim().split(/\s+/).join(".")}` : ""}> "${text}"`;
  };
  const hiddenByAncestor = (el) => {
    for (let node = el; node && node !== document.body; node = node.parentElement) {
      if (node.classList?.contains("sr") || node.hidden) return true;
    }
    return false;
  };
  if (document.documentElement.scrollWidth > vw + 1) problems.push(`page is ${document.documentElement.scrollWidth}px wide in a ${vw}px window`);
  if (document.body.innerText.includes("[[")) {
    const match = /\[\[[^\]]+\]\]/.exec(document.body.innerText);
    problems.push(`missing dictionary key: ${match ? match[0] : "[["}`);
  }
  for (const el of document.body.querySelectorAll("*")) {
    if (el.closest("#r13-sprite") || el.closest("noscript") || el.tagName === "SCRIPT") continue;
    const style = getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden") continue;
    const rect = el.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) continue;
    // Visually hidden on purpose (accessible name only): the 1 px clip pattern.
    if (rect.width <= 1 && rect.height <= 1) continue;
    if (hiddenByAncestor(el)) continue;
    // A wide table may extend inside its keyboard-accessible horizontal scroll region.
    // Only painted content outside every clipping ancestor can escape the window.
    let visibleRight = rect.right;
    for (let up = el.parentElement; up; up = up.parentElement) {
      if (getComputedStyle(up).overflowX !== "visible") visibleRight = Math.min(visibleRight, up.getBoundingClientRect().right);
    }
    if (visibleRight > vw + 1 && style.position !== "fixed" && !el.closest(".tip")) problems.push(`sticks out ${Math.round(visibleRight - vw)}px: ${describe(el)}`);
    const ownText = [...el.childNodes].some((node) => node.nodeType === 3 && node.data.trim() !== "");
    if (ownText && parseFloat(style.fontSize) < 10.95) problems.push(`text ${style.fontSize}: ${describe(el)}`);
    const clips = (style.overflowX === "hidden" || style.overflowX === "clip") && style.textOverflow !== "ellipsis";
    if (clips && ownText && el.scrollWidth > el.clientWidth + 1) problems.push(`clipped text (${el.scrollWidth} > ${el.clientWidth}): ${describe(el)}`);
    // Text that runs out of its own box into the neighbour (overflow visible): a block whose content is wider than it.
    const cutOnPurpose = style.textOverflow === "ellipsis" || style.overflowX !== "visible";
    if (!cutOnPurpose && ownText && style.display !== "inline" && el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 1 && el.tagName !== "BUTTON") {
      problems.push(`text runs out of its box (${el.scrollWidth} > ${el.clientWidth}): ${describe(el)}`);
    }
    if (style.textOverflow === "ellipsis" && el.scrollWidth > el.clientWidth + 1 && !el.title && !el.closest("[title]")) {
      // An ellipsis without the full text nearby is only a warning: it is reported but not counted.
      problems.push(`WARN ellipsis without title: ${describe(el)}`);
    }
  }
  // Contrast as it is SEEN: the text colour with its alpha and the opacity of every ancestor, over the
  // first solid background below it (a pattern without a colour is looked through). The token pairs are
  // checked in contrast.mjs; this catches what tokens cannot: opacity, translucent colours, a text set
  // on another surface than intended. WCAG: 4.5:1, or 3:1 for large text (24 px, or 18.66 px bold).
  // Disabled controls are exempt (WCAG 1.4.3), and so is pure decoration: punctuation hidden from screen
  // readers (the «·» between meta fragments). A punctuation mark that carries meaning (the «·» of an empty
  // matrix cell) is a graphic: 3:1 (WCAG 1.4.11).
  const rgba = (value) => {
    const m = /rgba?\(([\d.]+),\s*([\d.]+),\s*([\d.]+)(?:,\s*([\d.]+))?\)/.exec(value);
    return m ? [+m[1], +m[2], +m[3], m[4] === undefined ? 1 : +m[4]] : null;
  };
  const lum = ([r, g, b]) => {
    const f = (c) => { const s = c / 255; return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4; };
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
  };
  const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
  const mix = (top, bottom, alpha) => top.map((c, i) => c * alpha + bottom[i] * (1 - alpha));
  for (const el of document.body.querySelectorAll("*")) {
    if (el instanceof SVGElement || el.closest("#r13-sprite") || el.closest(".sr") || el.closest("[disabled], [aria-disabled='true']")) continue;
    const ownText = [...el.childNodes].some((node) => node.nodeType === 3 && node.data.trim() !== "");
    if (!ownText) continue;
    const style = getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden") continue;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 1 || rect.height <= 1) continue;
    const glyphOnly = /^[\p{P}\p{S}\s]+$/u.test(el.textContent ?? "");
    if (glyphOnly && el.closest("[aria-hidden='true']")) continue;
    let opacity = 1;
    for (let node = el; node && node !== document.documentElement; node = node.parentElement) opacity *= parseFloat(getComputedStyle(node).opacity) || 0;
    let ground = [253, 253, 255];
    for (let node = el; node; node = node.parentElement) {
      const bg = rgba(getComputedStyle(node).backgroundColor);
      if (bg && bg[3] > 0.5) { ground = bg.slice(0, 3); break; }
    }
    const colour = rgba(style.color);
    if (!colour) continue;
    const seen = mix(colour.slice(0, 3), ground, colour[3] * opacity);
    const size = parseFloat(style.fontSize);
    const large = size >= 24 || (size >= 18.66 && parseInt(style.fontWeight, 10) >= 700);
    const need = large || glyphOnly ? 3 : 4.5;
    const got = ratio(seen, ground);
    if (got < need - 0.005) problems.push(`contrast ${got.toFixed(2)}:1 < ${need}:1${opacity < 0.999 ? ` (opacity ${opacity.toFixed(2)})` : ""}: ${describe(el)}`);
  }
  // A table column too narrow for its text: the sentence breaks into a word per line and every row grows.
  for (const cell of document.querySelectorAll(".tbl td, .tbl tbody th")) {
    const lineHeight = parseFloat(getComputedStyle(cell).lineHeight) || 20;
    if (cell.offsetHeight > 4 * lineHeight + 16) problems.push(`table cell ${cell.offsetHeight}px tall (${cell.offsetWidth}px wide): ${describe(cell)}`);
  }
  // The masthead: the last section of the table of contents must end before the clock, the
  // "local" mark and the language switch begin (they overlapped at 1259–1280 px once).
  const navItems = [...document.querySelectorAll(".masthead .nav__item")];
  const meta = document.querySelector(".masthead__meta");
  if (navItems.length > 0 && meta) {
    const navRight = Math.max(...navItems.map((item) => item.getBoundingClientRect().right));
    const metaParts = [...meta.querySelectorAll(".devtag, .local, .local .ico, .clock, .seg, .capture")].filter((el) => el.getBoundingClientRect().width > 0);
    const metaLeft = Math.min(...metaParts.map((el) => el.getBoundingClientRect().left), meta.getBoundingClientRect().right);
    // 24 px to spare, not 8: the live window (WebView2 at 150 %) set the same text up to ~26 px wider than
    // headless Chrome, and the developer tag ran into «Состояние защиты» at 1024 px there
    if (navRight > metaLeft - 24) problems.push(`masthead: the navigation (right ${Math.round(navRight)}) runs into the clock and marks (left ${Math.round(metaLeft)})`);
  }
  // A giant figure stays inside its field: its box (and the line it stands in) ends before the field's right
  // edge, and it does not run into the text beside it (a count of 4–5 digits once ran out of the citron field).
  for (const num of document.querySelectorAll(".ans .ans__num, .ans .hist-journal__num")) {
    const field = num.closest(".ans");
    if (!field || hiddenByAncestor(num) || getComputedStyle(num).display === "none") continue;
    const box = field.getBoundingClientRect();
    const glyphs = [...num.querySelectorAll(".fig")].map((el) => el.getBoundingClientRect());
    for (const r of [num.getBoundingClientRect(), ...glyphs]) {
      if (r.width === 0) continue;
      if (r.right > box.right + 0.5 || r.left < box.left - 0.5) {
        problems.push(`figure ${Math.round(r.left)}–${Math.round(r.right)} outside its field ${Math.round(box.left)}–${Math.round(box.right)}: ${describe(num)}`);
        break;
      }
    }
    if (num.scrollWidth > num.clientWidth + 1) problems.push(`figure wider than its line (${num.scrollWidth} > ${num.clientWidth}): ${describe(num)}`);
    const text = num.parentElement?.querySelector(":scope > .ans__text");
    if (text && glyphs.length > 0) {
      const t = text.getBoundingClientRect();
      // beside it: the text begins above the middle of the figure (below it, the figure's descent may reach it)
      const sideBySide = t.top < (glyphs[0].top + glyphs[0].bottom) / 2 && t.left >= glyphs[0].left;
      if (sideBySide && glyphs.some((g) => g.right > t.left + 0.5)) problems.push(`figure runs into the text beside it: ${describe(num)}`);
    }
  }
  // A floating card (the prompt stack) must not cover content the reader needs: chart, feed rows,
  // source rows, tables, the answer fields, and any paragraph, list item or heading of the sheet
  // (the side column of the top band once lay under it at 1024×640). Measured over the card's own
  // box, in the first screen; a spot counts only where the card is really on top (a drawer or a
  // tooltip above the card covers both).
  const stack = document.querySelector(".pstack");
  if (stack && stack.children.length > 0 && getComputedStyle(stack).position === "fixed") {
    const card = stack.getBoundingClientRect();
    const cardOnTop = (r) => {
      for (const fx of [0.15, 0.5, 0.85]) {
        for (const fy of [0.15, 0.5, 0.85]) {
          const hit = document.elementFromPoint(r.left + (r.right - r.left) * fx, r.top + (r.bottom - r.top) * fy);
          if (hit && stack.contains(hit)) return true;
        }
      }
      return false;
    };
    if (card.width > 0 && card.height > 0) {
      // what is visible of an element: its box clipped by every scrolling or clipping ancestor
      // (a wide table scrolls inside its wrapper; the part beyond the wrapper is not on screen)
      const visible = (el) => {
        const box = el.getBoundingClientRect();
        let r = { left: box.left, right: box.right, top: box.top, bottom: box.bottom };
        for (let up = el.parentElement; up && up !== document.body; up = up.parentElement) {
          const style = getComputedStyle(up);
          if (style.overflowX === "visible" && style.overflowY === "visible") continue;
          const clip = up.getBoundingClientRect();
          r = { left: Math.max(r.left, clip.left), right: Math.min(r.right, clip.right), top: Math.max(r.top, clip.top), bottom: Math.min(r.bottom, clip.bottom) };
        }
        return r;
      };
      const covered = ".act__plot, .ev, .src li, .tbl, .ans, p, li, h1, h2, h3, h4, h5, h6";
      for (const el of document.querySelectorAll(covered)) {
        if (stack.contains(el) || el.closest(".sr") || hiddenByAncestor(el)) continue;
        const r = visible(el);
        const w = Math.min(r.right, card.right) - Math.max(r.left, card.left);
        const h = Math.min(r.bottom, card.bottom, window.innerHeight) - Math.max(r.top, card.top);
        if (w <= 4 || h <= 4) continue;
        const spot = { left: Math.max(r.left, card.left), right: Math.min(r.right, card.right), top: Math.max(r.top, card.top), bottom: Math.min(r.bottom, card.bottom, window.innerHeight) };
        if (cardOnTop(spot)) problems.push(`prompt card covers ${Math.round(w)}×${Math.round(h)}px of ${describe(el)}`);
      }
    }
  }
  // A line of text that overlaps another visible text block of a different parent is hard to find
  // generically; the screenshots are looked at for that.
  return problems;
}

/**
 * Runs inside the page: the brand-surface rules of the design system.
 *   - at most one citron field and one cobalt field per screen (a field: an area of that colour
 *     covering at least 3 % of the window, not nested in another field of the same colour);
 *   - paper covers at least two thirds of the area. The first screen uses a 12 px grid;
 *     subsequent screens of a long journal use a coarser grid. Every screen is weighted by
 *     its area, independently of the number of samples. SVG marks count as their surface.
 */
async function measureSurfaces(page) {
  return page.evaluate(async () => {
    const space = document.documentElement.dataset.theme === "space";
    const vw = document.documentElement.clientWidth;
    const vh = window.innerHeight;
    const parse = (value) => {
      const m = /rgba?\(([\d.]+),\s*([\d.]+),\s*([\d.]+)(?:,\s*([\d.]+))?\)/.exec(value);
      return m ? { r: +m[1], g: +m[2], b: +m[3], a: m[4] === undefined ? 1 : +m[4] } : null;
    };
    const CITRON = "rgb(238, 255, 65)";
    const COBALT = "rgb(75, 92, 255)";
    const fields = (colour) => {
      const all = [...document.body.querySelectorAll("*")].filter((el) => {
        const style = getComputedStyle(el);
        if (style.backgroundColor !== colour || style.display === "none" || style.visibility === "hidden") return false;
        const rect = el.getBoundingClientRect();
        return rect.width * rect.height >= 0.03 * vw * vh;
      });
      return all.filter((el) => !all.some((other) => other !== el && other.contains(el))).length;
    };
    let backgrounds = new WeakMap();
    const surfaceAt = (x, y) => {
      let el = document.elementFromPoint(x, y);
      for (; el; el = el.parentElement) {
        if (el instanceof SVGElement) continue;
        if (backgrounds.has(el)) {
          const cached = backgrounds.get(el);
          if (cached !== null) return cached;
          continue;
        }
        const style = getComputedStyle(el);
        const colour = parse(style.backgroundColor);
        // A pattern with a transparent base (the hatch of a gap row, a fading tint) is drawn over the
        // surface below it: that surface is what is counted. A pattern on a colour counts as that colour.
        if (style.backgroundImage !== "none" && !(colour && colour.a > 0)) {
          backgrounds.set(el, null);
          continue;
        }
        if (colour && colour.a > 0) {
          const { r, g, b } = colour;
          const light = space ? Math.max(r, g, b) <= 85 && b >= r : Math.min(r, g, b) >= 225 && Math.max(r, g, b) - Math.min(r, g, b) <= 20;
          const surface = light ? "paper" : "other";
          backgrounds.set(el, surface);
          return surface;
        }
        backgrounds.set(el, null);
      }
      return "paper"; // the page ground
    };
    const sample = (step = 12) => {
      // A long journal samples each row thousands of times. Cache backgrounds
      // within one viewport, then refresh after scrolling or a UI update.
      backgrounds = new WeakMap();
      let paper = 0;
      let total = 0;
      for (let y = step / 2; y < vh; y += step) {
        for (let x = step / 2; x < vw; x += step) {
          total += 1;
          if (surfaceAt(x, y) === "paper") paper += 1;
        }
      }
      return { paper, total };
    };
    const startY = window.scrollY;
    window.scrollTo(0, 0);
    await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
    const first = sample();
    let paper = first.paper / first.total;
    let total = 1;
    const height = document.documentElement.scrollHeight;
    const pageStep = height > 20 * vh ? 36 : height > 10 * vh ? 24 : 12;
    for (let top = vh; top < height; top += vh) {
      window.scrollTo(0, top);
      await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
      const part = sample(pageStep);
      // the last screen may overlap the previous one: count only its new rows
      const fresh = Math.min(1, (height - top) / vh);
      paper += (part.paper / part.total) * fresh;
      total += fresh;
    }
    window.scrollTo(0, startY);
    return {
      citron: fields(CITRON), cobalt: fields(COBALT), firstScreen: first.paper / first.total, page: paper / total,
      panel: document.querySelector("#view > .panel") !== null,
    };
  });
}

async function settle(page) {
  await page.evaluate(() => document.fonts.ready);
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  await new Promise((done) => setTimeout(done, 250));
  // entrance animations (cards rise, the drawer slides) are finished, not caught half-way
  await page.evaluate(() => document.getAnimations().forEach((animation) => { try { animation.finish(); } catch { /* infinite */ } }));
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
}

async function run() {
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const server = await startServer({ root: UI_ROOT, port: 0 });
  const browser = await puppeteer.launch({
    executablePath: CHROME,
    headless: true,
    args: ["--font-render-hinting=none", "--disable-features=Translate", "--no-first-run", "--no-default-browser-check"],
  });
  let failures = 0;
  let warnings = 0;
  const report = [];
  try {
    for (const [index, shot] of SHOTS.entries()) {
      if (only && !shot.name.includes(only)) continue;
      if (part && index % part[1] !== part[0] - 1) continue;
      const page = await browser.newPage();
      if (theme === "space") await page.evaluateOnNewDocument(() => localStorage.setItem("radar13.appearance.v1", JSON.stringify({ theme: "space" })));
      const errors = [];
      page.on("console", (message) => { if (message.type() === "error") errors.push(`console: ${message.text()}`); });
      page.on("pageerror", (error) => errors.push(`page error: ${error.message}`));
      await page.setRequestInterception(true);
      page.on("request", (request) => {
        const url = request.url();
        if (url.startsWith(server.url) || url.startsWith("data:")) request.continue();
        else {
          errors.push(`request outside the server: ${url}`);
          request.abort();
        }
      });
      await page.emulateTimezone("UTC");
      await page.setViewport({ width: shot.width, height: shot.height, deviceScaleFactor: shot.scale ?? 1 });
      await installCapture(page);

      if (shot.brand) {
        // The marks are embedded as data URLs: the server answers only same-origin requests.
        const dataUrl = (name) => `data:image/svg+xml;base64,${fs.readFileSync(path.join(UI_ROOT, "brand", name)).toString("base64")}`;
        const favicon = dataUrl("favicon.svg");
        const mark = dataUrl("mark.svg");
        await page.setContent(`<!doctype html><body style="margin:0;padding:16px;background:#FDFDFF;display:flex;gap:24px;align-items:center">
          <img src="${favicon}" width="16" height="16"><img src="${favicon}" width="32" height="32">
          <img src="${mark}" width="32" height="32"><img src="${mark}" width="64" height="64">
          <img src="${mark}" width="96" height="96"></body>`, { waitUntil: "load" });
        if (!noShots) await page.screenshot({ path: path.join(OUT_DIR, `${shot.name}.png`) });
        report.push(`ok    ${shot.name}`);
        await page.close();
        continue;
      }

      const query = [shot.demo === false ? null : "demo=1", "freeze=1", shot.query].filter(Boolean).join("&");
      await page.goto(`${server.url}/${shot.page ?? "index.html"}?${query}`, { waitUntil: "networkidle0" });
      await page.waitForSelector(shot.page === "popup.html" ? ".pcard, .popup__idle" : "#view .block, #view .panel, #view .settings", { timeout: 8000 }).catch(() => errors.push("nothing rendered"));
      await settle(page);

      if (shot.scroll === "#remote-in-title" || shot.scroll === "#remote-net-title") {
        await page.click(`[data-focus-key="remote-tab:${shot.scroll === "#remote-in-title" ? "inbound" : "network"}"]`);
        await settle(page);
      }
      if (shot.action === "settings-about" || shot.action === "settings-advanced") {
        await page.click(`[data-focus-key="settings-tab:${shot.action === "settings-about" ? "about" : "advanced"}"]`);
        await settle(page);
      } else if (shot.action === "drawer" || shot.action === "drawer-net") {
        const preferred = shot.action === "drawer-net" ? ".ev.s-prevented .ev__say" : ".ev.s-attention .ev__say";
        const selector = (await page.$(preferred)) ? preferred : ".ev .ev__say";
        await page.click(selector).catch(() => errors.push("no feed row to open"));
        await page.waitForSelector(".drawer", { timeout: 4000 }).catch(() => errors.push("drawer did not open"));
        await settle(page);
        const focused = await page.evaluate(() => document.activeElement?.className ?? "");
        if (!String(focused).includes("drawer__title")) errors.push(`focus after opening the drawer is on "${focused}", not on its title`);
      } else if (shot.action === "drawer-inbound") {
        // view 03: the newest inbound summary that carries reply-shaped drops (model v4b), opened in the drawer
        const opened = await page.evaluate(() => {
          const rows = [...document.querySelectorAll("li.hist-ev")];
          const row = rows.find((item) => /запоздалые ответы|late replies/.test(item.querySelector(".ev__meta")?.textContent ?? ""));
          row?.querySelector(".ev__say")?.click();
          return row !== undefined;
        });
        if (!opened) errors.push("no inbound summary with reply-shaped drops in the history");
        await page.waitForSelector(".drawer", { timeout: 4000 }).catch(() => errors.push("drawer did not open"));
        await settle(page);
      } else if (shot.action === "drawer-match") {
        // the first feed or history row whose sentence matches `shot.match`, opened in the drawer
        const opened = await page.evaluate((pattern) => {
          const match = new RegExp(pattern);
          const row = [...document.querySelectorAll("li.hist-ev, .ev")].find((item) => match.test(item.querySelector(".ev__say")?.textContent ?? ""));
          row?.querySelector(".ev__say")?.click();
          return row !== undefined;
        }, shot.match);
        if (!opened) errors.push(`no row says «${shot.match}»`);
        await page.waitForSelector(".drawer", { timeout: 4000 }).catch(() => errors.push("drawer did not open"));
        await settle(page);
      } else if (shot.action === "second") {
        // bring the second question to the front (the waiting card, or "+N" when there is no peek)
        const target = (await page.$(".pcard__peek")) ? ".pcard__peek" : ".pcard__more";
        await page.click(target).catch(() => errors.push("no second question to bring forward"));
        await new Promise((done) => setTimeout(done, 700)); // past the click guard of a new front card
        await settle(page);
      } else if (shot.action === "table") {
        await page.click('.seg__opt[data-value="table"]').catch(() => errors.push("no table switch"));
        await settle(page);
        await page.evaluate(() => document.querySelector(".ov__act")?.scrollIntoView({ block: "start" }));
        await settle(page);
      }
      if (shot.scroll) {
        // a block further down the page: its section at the top of the window
        if (shot.scroll === "#health-cov-title") {
          await page.click('[data-focus-key="health-tab:coverage"]');
          await settle(page);
        } else if (shot.scroll === "#health-cap-title") {
          await page.click('[data-focus-key="health-tab:capabilities"]');
          await settle(page);
        }
        const found = await page.evaluate((selector) => {
          const target = document.querySelector(selector);
          (target?.closest("section") ?? target)?.scrollIntoView({ block: "start" });
          return target !== null;
        }, shot.scroll);
        if (!found) errors.push(`nothing to scroll to: ${shot.scroll}`);
        await settle(page);
      }

      const problems = await page.evaluate(inspectLayout);
      // what the page sent to the service: valid by its own check, and of a shape the Rust contract test decodes
      for (const message of await takeSends(page)) {
        const checked = checkPageClientMessage(message);
        if (!checked.ok) problems.push(`the page sent a message its own check refuses (${checked.why}): ${message?.type}`);
        else if (!KNOWN_SHAPES.has(shapeOf(message))) problems.push(`the page sent a shape ui/tests/page-sends.json lacks (run node tools/ui/capture-sends.mjs): ${shapeOf(message)}`);
      }
      let surfaces = "";
      if (shot.page !== "popup.html") {
        const measured = await measureSurfaces(page);
        surfaces = `  ${theme === "space" ? "night" : "paper"} ${Math.round(measured.firstScreen * 100)}% first screen, ${Math.round(measured.page * 100)}% page · citron ${measured.citron} · cobalt ${measured.cobalt}`;
        if (measured.citron > 1) problems.push(`${measured.citron} citron fields on one screen`);
        if (measured.cobalt > 1) problems.push(`${measured.cobalt} cobalt fields on one screen`);
        if (measured.page < 2 / 3) problems.push(`paper covers ${Math.round(measured.page * 100)}% of the page, less than two thirds`);
        // The first screen is what a person sees on opening the window: the rule holds there too.
        // A full-window state panel (no service, untrusted, ...) is one message, not a screen of data: exempt.
        if (measured.firstScreen < 2 / 3 && !measured.panel) problems.push(`paper covers ${Math.round(measured.firstScreen * 100)}% of the first screen, less than two thirds`);
      }
      const hard = [...errors, ...problems.filter((item) => !item.startsWith("WARN"))];
      const soft = problems.filter((item) => item.startsWith("WARN"));
      failures += hard.length > 0 ? 1 : 0;
      warnings += soft.length;
      // identical lines are printed once, with their count
      const counted = new Map();
      for (const line of [...hard, ...soft]) counted.set(line, (counted.get(line) ?? 0) + 1);
      const lines = [...counted].map(([line, n]) => (n > 1 ? `${line}  ×${n}` : line));
      report.push(`${hard.length > 0 ? "FAIL" : "ok  "}  ${shot.name}${surfaces}${lines.length > 0 ? `\n        ${lines.slice(0, 16).join("\n        ")}` : ""}`);

      if (!noShots && !shot.check) {
        await page.screenshot({ path: path.join(OUT_DIR, `${theme === "space" ? "space-" : ""}${shot.name}.png`) });
        if (full && shot.page !== "popup.html") await page.screenshot({ path: path.join(OUT_DIR, `${theme === "space" ? "space-" : ""}${shot.name}-full.png`), fullPage: true });
      }
      await page.close();
    }
  } finally {
    await browser.close();
    await server.close();
  }
  console.log(report.join("\n"));
  console.log(`\n${failures === 0 ? "All checks passed" : `${failures} page(s) failed`}; ${warnings} warning(s). Screenshots: ${noShots ? "none" : path.relative(REPO_ROOT, OUT_DIR)}`);
  process.exitCode = failures === 0 ? 0 : 1;
}

export { inspectLayout, settle };
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await run();
