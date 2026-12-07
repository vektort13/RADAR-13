// Screenshots of the documentation site and a proof that it is self-contained.
//
//   node tools/docs/shots.mjs               verify every page, then take the standard set of screenshots
//   node tools/docs/shots.mjs --only home   only the shots whose name contains «home»
//   node tools/docs/shots.mjs --tiles       additionally cut every long shot into screen-sized tiles (for close review)
//   node tools/docs/shots.mjs --no-shots    verification only
//   node tools/docs/shots.mjs --firefox     the same verification in Firefox (no screenshots)
//
// Another Chromium browser: set R13_CHROME to its executable, for example Microsoft Edge.
// Another place for Firefox: set R13_FIREFOX.
//
// Pages are opened straight from disk (file://), exactly as a reader opens them: no web server is started.
// Verification, for every page of the built site:
//   - no request leaves the file:// scheme (in Chromium any other request is aborted and reported;
//     in Firefox it is reported, and the browser is launched without a route to the network);
//   - no Content-Security-Policy violation and no console error;
//   - the three stylesheets apply, the three font families load, the client script runs.
// Output: design/shots/docs/*.png. A full run (without --only) first removes every PNG this folder holds,
// so that no picture of an older version stays next to the fresh ones. Exit code 1 if verification fails.

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';
import puppeteer from 'puppeteer-core';

import { REPO_ROOT, SITE_DIR, CONTENT_SECURITY_POLICY } from './lib/site.mjs';

const CHROME = process.env.R13_CHROME ?? 'C:/Program Files/Google/Chrome/Application/chrome.exe';
const FIREFOX = process.env.R13_FIREFOX ?? 'C:/Program Files/Mozilla Firefox/firefox.exe';
const OUT_DIR = path.join(REPO_ROOT, 'design', 'shots', 'docs');
const MAX_HEIGHT = 16000;

/** name, page, width, height of the first screen, optional action before the shot. */
const SHOTS = [
  { name: 'home-1440', page: 'index.html', width: 1440, height: 900 },
  { name: 'home-1024', page: 'index.html', width: 1024, height: 768 },
  { name: 'design-system-1440', page: 'properties/design-system.html', width: 1440, height: 900 },
  { name: 'design-system-1024', page: 'properties/design-system.html', width: 1024, height: 768 },
  { name: 'lab-1440', page: 'lab/index.html', width: 1440, height: 900 },
  { name: 'lab-1024', page: 'lab/index.html', width: 1024, height: 768 },
  { name: 'decision-1440', page: 'decisions/0003-no-driver-deny-retry.html', width: 1440, height: 900 },
  { name: 'decision-1024', page: 'decisions/0003-no-driver-deny-retry.html', width: 1024, height: 768 },
  { name: 'design-system-760', page: 'properties/design-system.html', width: 760, height: 1024 },
  { name: 'search-1440', page: 'properties/design-system.html', width: 1440, height: 900, screen: true, search: 'буфер' },
  // Beyond the required set: the first screen as a reader sees it, the widest layout, the navigation sheet, print.
  { name: 'home-1440-screen', page: 'index.html', width: 1440, height: 900, screen: true },
  { name: 'home-760', page: 'index.html', width: 760, height: 1024 },
  { name: 'home-2560', page: 'index.html', width: 2560, height: 1440 },
  { name: 'lab-2560', page: 'lab/index.html', width: 2560, height: 1440 },
  { name: 'docs-page-1440', page: 'dev/docs.html', width: 1440, height: 900 },
  { name: 'tz-1440-screen', page: 'tz/tz-1-utochnyonnyi-plan.html', width: 1440, height: 900, screen: true },
  { name: 'nav-760-screen', page: 'lab/index.html', width: 760, height: 1024, screen: true, nav: true },
  { name: 'search-760-screen', page: 'lab/index.html', width: 760, height: 1024, screen: true, search: 'событ' },
  { name: 'print-design-system', page: 'properties/design-system.html', width: 794, height: 1123, print: true },
  // Widths between the breakpoints, where a layout usually gives way first.
  { name: 'decision-1200-screen', page: 'decisions/0003-no-driver-deny-retry.html', width: 1200, height: 800, screen: true },
  { name: 'design-system-1280-screen', page: 'properties/design-system.html', width: 1280, height: 800, screen: true },
  { name: 'lab-720', page: 'lab/index.html', width: 720, height: 1024 },
  { name: 'tz-1024-screen', page: 'tz/tz-1-utochnyonnyi-plan.html', width: 1024, height: 768, screen: true },
  // Long content pages with many tables and callouts; a page that does not exist yet is skipped.
  { name: 'threat-model-1440', page: 'properties/threat-model.html', width: 1440, height: 900 },
  { name: 'threat-model-1024', page: 'properties/threat-model.html', width: 1024, height: 768 },
  { name: 'lab-build-1440', page: 'lab/build-26200-9974.html', width: 1440, height: 900 },
  { name: 'lab-build-760', page: 'lab/build-26200-9974.html', width: 760, height: 1024 },
  { name: 'threat-model-1280', page: 'properties/threat-model.html', width: 1280, height: 800 },
  { name: 'decision-12-1280-screen', page: 'decisions/0012-licence.html', width: 1280, height: 800, screen: true },
  { name: 'decision-12-1366-screen', page: 'decisions/0012-licence.html', width: 1366, height: 768, screen: true },
  // Below 1280 px the contents of the page fold under the title: closed, then opened.
  { name: 'threat-model-1200-screen', page: 'properties/threat-model.html', width: 1200, height: 800, screen: true },
  { name: 'threat-model-1024-fold-screen', page: 'properties/threat-model.html', width: 1024, height: 900, screen: true, fold: true },
  // A deep link: the heading must stand right under the top bar, with its entry marked in the side column.
  { name: 'deeplink-1440-screen', page: 'properties/design-system.html', hash: 'kak-interfeys-govorit', width: 1440, height: 900, screen: true },
];

function parseArgs(argv) {
  const options = { only: '', tiles: false, shots: true, verify: true, firefox: false };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--only') options.only = argv[++i] ?? '';
    else if (argv[i] === '--tiles') options.tiles = true;
    else if (argv[i] === '--no-shots') options.shots = false;
    else if (argv[i] === '--no-verify') options.verify = false;
    else if (argv[i] === '--firefox') options.firefox = true;
    else throw new Error(`Unknown argument: ${argv[i]}`);
  }
  // The screenshots are the reference look and are taken in one browser only.
  if (options.firefox) options.shots = false;
  return options;
}

function listHtml(dir, base = dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listHtml(abs, base));
    else if (entry.name.endsWith('.html')) out.push(path.relative(base, abs).split(path.sep).join('/'));
  }
  return out.sort();
}

const fileUrl = (rel) => pathToFileURL(path.join(SITE_DIR, rel)).href;

/**
 * Open a page with the network cut off and everything that goes wrong recorded.
 * In Chromium every request that is not file:// is aborted here. Firefox is driven through WebDriver BiDi,
 * where this tool only listens: there the network is cut off by the browser settings given at launch.
 */
async function openPage(browser, rel, width, height, { listenOnly = false, hash = '' } = {}) {
  const page = await browser.newPage();
  const record = { foreign: [], console: [], failed: [] };
  if (!listenOnly) {
    await page.setViewport({ width, height, deviceScaleFactor: 1 });
    await page.setRequestInterception(true);
  }
  page.on('request', (request) => {
    const url = request.url();
    const local = url.startsWith('file:');
    if (!local) record.foreign.push(url.slice(0, 200));
    if (listenOnly) return;
    if (local) request.continue();
    else request.abort();
  });
  page.on('requestfailed', (request) => {
    if (request.url().startsWith('file:')) record.failed.push(request.url().replace(/^.*\/docs\/site\//, ''));
  });
  page.on('console', (message) => {
    if (message.type() === 'error' || message.type() === 'warn') record.console.push(`${message.type()}: ${message.text().slice(0, 300)}`);
  });
  page.on('pageerror', (error) => record.console.push(`exception: ${error.message}`));
  await page.evaluateOnNewDocument(() => {
    window.__cspViolations = [];
    document.addEventListener('securitypolicyviolation', (event) => {
      window.__cspViolations.push(`${event.violatedDirective}: ${event.blockedURI || 'inline'}`);
    });
  });
  await page.goto(fileUrl(rel) + (hash ? `#${hash}` : ''), { waitUntil: 'load' });
  await page.evaluate(() => document.fonts.ready);
  return { page, record };
}

async function verifyPage(browser, rel, { listenOnly = false } = {}) {
  const { page, record } = await openPage(browser, rel, 1280, 800, { listenOnly });
  const state = await page.evaluate(async () => {
    // Force every family the page uses to be requested, then wait for them.
    await Promise.all([
      document.fonts.load('400 16px "Golos Text"', 'Проверка abc'),
      document.fonts.load('800 32px "Unbounded"', 'Проверка abc'),
      document.fonts.load('500 12px "Martian Mono"', 'Проверка abc'),
    ]);
    const families = {};
    document.fonts.forEach((face) => {
      const family = face.family.replace(/["']/g, '');
      if (face.status === 'loaded') families[family] = (families[family] ?? 0) + 1;
    });
    const spine = document.querySelector('.spine');
    const meta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
    return {
      paper: getComputedStyle(document.body).backgroundColor,
      spine: spine ? getComputedStyle(spine).backgroundColor : '',
      bodyFont: getComputedStyle(document.body).fontFamily,
      families,
      script: document.documentElement.classList.contains('js'),
      csp: meta ? meta.getAttribute('content') : '',
      violations: window.__cspViolations,
      inlineStyles: document.querySelectorAll('[style]').length,
    };
  });
  await page.close();

  const problems = [];
  if (record.foreign.length) problems.push(`requests outside file://: ${record.foreign.join(', ')}`);
  if (record.failed.length) problems.push(`local files that failed to load: ${record.failed.join(', ')}`);
  if (state.violations.length) problems.push(`CSP violations: ${state.violations.join('; ')}`);
  if (record.console.length) problems.push(`console: ${record.console.join(' | ')}`);
  if (state.csp !== CONTENT_SECURITY_POLICY) problems.push('the CSP meta tag is missing or differs from the policy in lib/site.mjs');
  if (state.paper !== 'rgb(253, 253, 255)') problems.push(`tokens.css/base.css did not apply (body background is ${state.paper})`);
  if (state.spine !== 'rgb(244, 59, 142)') problems.push(`base.css did not apply (spine background is ${state.spine})`);
  for (const family of ['Golos Text', 'Unbounded', 'Martian Mono']) {
    if (!state.families[family]) problems.push(`font «${family}» did not load`);
  }
  if (!state.script) problems.push('docs.js did not run');
  if (state.inlineStyles) problems.push(`${state.inlineStyles} element(s) carry an inline style attribute`);
  return { rel, problems, state };
}

async function takeShot(browser, shot, options) {
  const { page, record } = await openPage(browser, shot.page, shot.width, shot.height, { hash: shot.hash ?? '' });
  const file = path.join(OUT_DIR, `${shot.name}.png`);
  const notes = [];

  if (shot.print) {
    await page.emulateMediaType('print');
  }
  if (shot.search !== undefined) {
    await page.keyboard.down('Control');
    await page.keyboard.press('KeyK');
    await page.keyboard.up('Control');
    await page.waitForSelector('dialog.sdlg[open]');
    await page.keyboard.type(shot.search);
    await page.waitForSelector('.sres__hit', { timeout: 5000 });
  }
  if (shot.nav) {
    await page.click('[data-nav-toggle]');
    await page.waitForSelector('html.nav-open');
  }
  if (shot.fold) {
    await page.click('details.tocfold > summary');
    await page.waitForSelector('details.tocfold[open]');
    await page.mouse.move(0, shot.height - 1); // no hover colour in the picture
    await new Promise((resolve) => setTimeout(resolve, 300)); // the chevron turns in 120 ms
  }
  if (shot.hash) {
    // The page lands on its anchor by itself (docs.js); the shot records where, and what the contents mark.
    await page.waitForSelector('html.is-settled');
    const landed = await page.evaluate((id) => ({
      top: Math.round(document.getElementById(id).getBoundingClientRect().top),
      here: document.querySelector('.toc .toc__l a.is-here')?.getAttribute('href') ?? '',
    }), shot.hash);
    const expected = await page.evaluate((id) => parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop) +
      parseFloat(getComputedStyle(document.getElementById(id)).scrollMarginTop || '0'), shot.hash);
    notes.push(`anchor top ${landed.top} px (expected ${Math.round(expected)}), contents mark ${landed.here || 'nothing'}`);
    if (Math.abs(landed.top - expected) > 2 || landed.here !== `#${shot.hash}`) notes.push('DEEP LINK MISSED');
  }

  let height = shot.height;
  let docHeight = shot.height;
  if (!shot.screen) {
    // A long shot: the window grows to the height of the document, so that the spine and the columns run to the end.
    height = Math.min(MAX_HEIGHT, await page.evaluate(() => document.documentElement.scrollHeight));
    await page.setViewport({ width: shot.width, height, deviceScaleFactor: 1 });
    docHeight = await page.evaluate(() => document.documentElement.scrollHeight);
    height = Math.min(MAX_HEIGHT, docHeight);
    await page.setViewport({ width: shot.width, height, deviceScaleFactor: 1 });
    if (docHeight > MAX_HEIGHT) {
      notes.push(`CUT: the page is ${docHeight} px tall, the shot shows the first ${MAX_HEIGHT} px${options.tiles ? '; the tiles cover all of it' : '; --tiles covers all of it'}`);
    }
  }
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  await page.screenshot({ path: file, type: 'png' });

  const overflow = await page.evaluate(() => {
    const root = document.documentElement;
    // Tables and code scroll inside their own box by design; the count tells the reviewer where to look.
    const inner = (selector) => [...document.querySelectorAll(selector)].filter((box) => box.scrollWidth > box.clientWidth + 1).length;
    return { scroll: root.scrollWidth, client: root.clientWidth, tables: inner('.tablebox'), code: inner('.code pre') };
  });

  const tiles = [];
  if (options.tiles && !shot.screen) {
    const tileHeight = shot.width >= 2000 ? 1500 : 1000;
    const dir = path.join(OUT_DIR, 'tiles');
    fs.mkdirSync(dir, { recursive: true });
    // Tiles cover the whole document, also the part below the cut of the single shot.
    for (let y = 0, n = 1; y < docHeight; y += tileHeight, n += 1) {
      if (n > 1 && docHeight - y < 80) break; // a sliver at the very end shows nothing
      const tile = path.join(dir, `${shot.name}-${String(n).padStart(2, '0')}.png`);
      const clip = { x: 0, y, width: shot.width, height: Math.min(tileHeight, docHeight - y) };
      await page.screenshot({ path: tile, type: 'png', clip, captureBeyondViewport: true });
      tiles.push(tile);
    }
  }
  await page.close();
  return { file, height, overflow, tiles, record, notes };
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (!fs.existsSync(path.join(SITE_DIR, 'index.html'))) {
    throw new Error('docs/site/index.html does not exist: run «npm run docs» first');
  }
  const executable = options.firefox ? FIREFOX : CHROME;
  if (!fs.existsSync(executable)) {
    throw new Error(`browser not found at ${executable}; set ${options.firefox ? 'R13_FIREFOX' : 'R13_CHROME'} to its path`);
  }
  fs.mkdirSync(OUT_DIR, { recursive: true });

  const browser = await puppeteer.launch(options.firefox ? {
    browser: 'firefox',
    executablePath: FIREFOX,
    headless: true,
    defaultViewport: null,
    args: ['--width=1280', '--height=800'],
    extraPrefsFirefox: {
      // Every request is sent to a proxy that does not exist: the browser cannot reach the network at all.
      'network.proxy.type': 1,
      'network.proxy.http': '127.0.0.1',
      'network.proxy.http_port': 9,
      'network.proxy.ssl': '127.0.0.1',
      'network.proxy.ssl_port': 9,
      'network.proxy.no_proxies_on': '',
      'app.update.enabled': false,
      'datareporting.policy.dataSubmissionEnabled': false,
      'toolkit.telemetry.enabled': false,
    },
  } : {
    executablePath: CHROME,
    headless: true,
    args: [
      '--no-first-run', '--no-default-browser-check', '--disable-extensions', '--disable-sync',
      '--disable-background-networking', '--disable-component-update', '--disable-default-apps',
      // Whatever a page might try, no host name resolves: the browser cannot reach the network at all.
      '--host-resolver-rules=MAP * ~NOTFOUND',
      '--force-color-profile=srgb',
    ],
  });

  let failed = false;
  try {
    console.log(`Browser ${await browser.version()}, pages opened from ${path.relative(REPO_ROOT, SITE_DIR)} over file://`);

    if (options.verify) {
      const pages = listHtml(SITE_DIR);
      let bad = 0;
      let sample = null;
      for (const rel of pages) {
        const result = await verifyPage(browser, rel, { listenOnly: options.firefox });
        sample ??= result.state;
        if (result.problems.length) {
          bad += 1;
          for (const problem of result.problems) console.error(`  FAIL ${rel}: ${problem}`);
        }
      }
      console.log(`offline check: ${pages.length - bad} of ${pages.length} pages pass`);
      console.log(`  policy: ${CONTENT_SECURITY_POLICY}`);
      if (sample) {
        const fonts = Object.entries(sample.families).map(([family, count]) => `${family} ×${count}`).join(', ');
        console.log(`  first page: fonts loaded ${fonts}; script ran: ${sample.script}; CSP violations: ${sample.violations.length}`);
      }
      if (bad) failed = true;
    }

    if (options.shots) {
      const selected = SHOTS.filter((shot) => shot.name.includes(options.only));
      // A full run owns the folder: pictures of older versions (and of shots no longer taken) go first.
      if (!options.only) {
        for (const dir of [OUT_DIR, path.join(OUT_DIR, 'tiles')]) {
          if (!fs.existsSync(dir)) continue;
          for (const name of fs.readdirSync(dir)) if (name.endsWith('.png')) fs.rmSync(path.join(dir, name));
        }
      }
      for (const shot of selected) {
        if (!fs.existsSync(path.join(SITE_DIR, shot.page))) {
          console.warn(`  skip ${shot.name}: ${shot.page} is not in the site`);
          continue;
        }
        const result = await takeShot(browser, shot, options);
        const wide = result.overflow.scroll > result.overflow.client ? `  HORIZONTAL OVERFLOW ${result.overflow.scroll} > ${result.overflow.client}` : '';
        const noise = result.record.console.length ? `  console: ${result.record.console.join(' | ')}` : '';
        const inner = [
          result.overflow.tables ? `${result.overflow.tables} table(s) scroll sideways` : '',
          result.overflow.code ? `${result.overflow.code} code block(s) scroll sideways` : '',
        ].filter(Boolean).join(', ');
        const notes = result.notes.length ? `  ${result.notes.join('; ')}` : '';
        console.log(`  ${path.relative(REPO_ROOT, result.file).split(path.sep).join('/')}  ${shot.width}×${result.height}${wide}${noise}${inner ? `  (${inner})` : ''}${notes}`);
        if (wide && !shot.print) failed = true;
        if (result.notes.includes('DEEP LINK MISSED')) failed = true;
      }
    }
  } finally {
    await browser.close();
  }
  if (failed) process.exitCode = 1;
}

main().catch((error) => {
  console.error(`docs shots failed: ${error.message}`);
  process.exitCode = 2;
});
