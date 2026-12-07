// The documentation site as data: sections, pages, assets and everything rendered from them.
//
//   loadSite()    reads docs/src/_nav.json, docs/src/**/*.md and the source specifications in docs/tz/
//   renderSite()  turns the model into a map «output path → content» without touching the disk
//   writeSite()   synchronises that map with docs/site/
//
// build.mjs writes the result, check.mjs inspects the same result in memory, so the two cannot disagree.

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

import { parseFrontMatter } from './frontmatter.mjs';
import { renderMarkdown, renderInline, controlCharacters } from './markdown.mjs';
import { renderPage, templateIds } from './templates.mjs';
import { STATUS_NAMES } from './statuses.mjs';

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
// R13_DOCS_SRC points the tools at another source folder. It exists for one purpose: the checker is
// tried on a folder of deliberately broken pages, which must never live in docs/src.
export const SRC_DIR = process.env.R13_DOCS_SRC
  ? path.resolve(process.env.R13_DOCS_SRC)
  : path.join(REPO_ROOT, 'docs', 'src');
export const SRC_IS_OVERRIDDEN = Boolean(process.env.R13_DOCS_SRC);
export const SITE_DIR = path.join(REPO_ROOT, 'docs', 'site');
export const THEME_DIR = path.join(REPO_ROOT, 'tools', 'docs', 'theme');
const UI_STYLES = path.join(REPO_ROOT, 'ui', 'styles');
const UI_FONTS = path.join(REPO_ROOT, 'ui', 'fonts');
const SITE_MARKER = '.r13-docs-site';

/** The policy every page carries. See docs/src/dev/docs.md for why each directive is there. */
export const CONTENT_SECURITY_POLICY =
  "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'";

export const REQUIRED_FIELDS = ['title', 'nav', 'order', 'status', 'summary', 'updated'];
/** Characters of a `nav` name that fit one line of the navigation column (docs/src/dev/docs.md says the same). */
const NAV_LIMIT = 30;
export const OPTIONAL_FIELDS = ['build', 'facts', 'numbered'];

const posix = (p) => p.split(path.sep).join('/');
const key = (abs) => path.resolve(abs).toLowerCase();
const repoRel = (abs) => posix(path.relative(REPO_ROOT, abs));

function walk(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('_') || entry.name.startsWith('.')) continue;
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(abs));
    else if (entry.isFile()) out.push(abs);
  }
  return out.sort((a, b) => a.localeCompare(b, 'en'));
}

function readVersion(fallback) {
  try {
    const cargo = fs.readFileSync(path.join(REPO_ROOT, 'Cargo.toml'), 'utf8');
    const block = /\[workspace\.package\]([\s\S]*?)(?:\n\[|$)/.exec(cargo);
    const version = block && /^\s*version\s*=\s*"([^"]+)"/m.exec(block[1]);
    if (version) return version[1];
  } catch {
    // The documentation can be built without the Rust workspace next to it.
  }
  return fallback ?? '';
}

/**
 * Read the sources. Never throws on a bad page: problems are collected so that
 * one broken file does not hide the rest from the author.
 */
export function loadSite() {
  const problems = [];
  const report = (level, code, file, message, line = 0) => problems.push({ level, code, file, message, line });

  const navPath = path.join(SRC_DIR, '_nav.json');
  let config;
  try {
    config = JSON.parse(fs.readFileSync(navPath, 'utf8'));
  } catch (error) {
    throw new Error(`Cannot read ${repoRel(navPath)}: ${error.message}`);
  }
  if (!Array.isArray(config.sections)) throw new Error(`${repoRel(navPath)}: "sections" must be a list`);

  const sections = config.sections.map((raw) => ({
    id: String(raw.id),
    title: String(raw.title ?? raw.id),
    summary: String(raw.summary ?? ''),
    home: raw.id === 'index',
    sourceDir: raw.source ? path.resolve(SRC_DIR, raw.source) : null,
    banner: raw.banner ? String(raw.banner) : '',
    numbered: raw.numbered !== false,
    overrides: raw.pages ?? {},
    pages: [],
    number: 0,
  }));
  const sectionById = new Map(sections.map((s) => [s.id, s]));

  const pages = [];
  const assets = [];
  const orphans = [];

  const addPage = (abs, section, relInSection, { external }) => {
    const text = fs.readFileSync(abs, 'utf8');
    const fm = parseFrontMatter(text);
    const label = repoRel(abs);
    for (const { line, message } of fm.problems) report('error', 'front-matter', label, message, line);

    const data = { ...fm.data };
    let body = fm.body;
    let bodyLine = fm.bodyLine;

    if (external) {
      // A source specification has no front matter: its title is its first H1.
      const override = section.overrides[path.basename(abs)] ?? {};
      const h1 = /^\s*#[ \t]+(.+?)[ \t]*#*[ \t]*\n/.exec(body);
      if (h1) {
        const before = body.slice(0, h1.index + h1[0].length);
        bodyLine += (before.match(/\n/g) ?? []).length;
        body = body.slice(h1.index + h1[0].length);
      }
      data.title = override.title ?? data.title ?? (h1 ? h1[1] : path.basename(abs, '.md'));
      data.nav = override.nav ?? data.nav ?? data.title;
      data.order = override.order ?? data.order ?? 99;
      data.summary = override.summary ?? data.summary ?? '';
      data.updated = override.updated ?? data.updated ?? '';
    }

    const base = path.basename(relInSection, '.md');
    const dir = path.posix.dirname(relInSection);
    const outName = external && base.toLowerCase() === 'readme' ? 'index' : base;
    const outRel = section
      ? path.posix.join(section.home ? '' : section.id, dir === '.' ? '' : dir, `${outName}.html`)
      : path.posix.join(dir === '.' ? '' : dir, `${outName}.html`);

    const page = {
      abs,
      label,
      section,
      out: outRel,
      external,
      hasFrontMatter: fm.hasFrontMatter,
      data,
      fieldLines: fm.lines ?? {},
      body,
      bodyLine,
      title: String(data.title ?? '').trim(),
      nav: String(data.nav ?? data.title ?? '').trim(),
      order: Number(data.order),
      status: String(data.status ?? '').trim(),
      summary: String(data.summary ?? '').trim(),
      updated: String(data.updated ?? '').trim(),
      build: String(data.build ?? '').trim(),
      facts: Array.isArray(data.facts) ? data.facts : data.facts ? [String(data.facts)] : [],
      numbered: section ? section.numbered && String(data.numbered ?? 'true') !== 'false' : true,
      isHome: Boolean(section && section.home),
      number: '',
      render: null,
    };
    if (!page.title) page.title = base;
    if (!page.nav) page.nav = page.title;
    // Next to a generated number («4.3») the nav name drops a number of its own («3. Без драйвера»):
    // the navigation would otherwise read «4.3 3. Без драйвера». Breadcrumbs keep the name as written.
    page.navShort = page.nav.replace(/^\d{1,3}[.)][ \t]+(?=\S)/, '');
    pages.push(page);
    if (section) section.pages.push(page);
    else orphans.push(page);
  };

  // docs/src: the first folder of a path is the section; index.md in the root is the home page.
  for (const abs of walk(SRC_DIR)) {
    const rel = posix(path.relative(SRC_DIR, abs));
    const parts = rel.split('/');
    if (!rel.toLowerCase().endsWith('.md')) {
      assets.push({ abs, out: rel });
      continue;
    }
    if (parts.length === 1) {
      const home = sectionById.get('index');
      if (rel === 'index.md' && home) addPage(abs, home, rel, { external: false });
      else addPage(abs, null, rel, { external: false });
      continue;
    }
    const section = sectionById.get(parts[0]);
    if (section && !section.sourceDir && !section.home) addPage(abs, section, parts.slice(1).join('/'), { external: false });
    else addPage(abs, null, rel, { external: false });
  }

  // Source specifications: folders outside docs/src rendered as sections of their own.
  for (const section of sections) {
    if (!section.sourceDir) continue;
    if (!fs.existsSync(section.sourceDir)) {
      report('error', 'nav', '_nav.json', `section «${section.id}»: source folder ${repoRel(section.sourceDir)} does not exist`);
      continue;
    }
    for (const abs of walk(section.sourceDir)) {
      const rel = posix(path.relative(section.sourceDir, abs));
      if (rel.toLowerCase().endsWith('.md')) addPage(abs, section, rel, { external: true });
      else assets.push({ abs, out: path.posix.join(section.id, rel) });
    }
  }

  for (const page of orphans) {
    report('error', 'not-in-navigation', page.label,
      'the page is in no section of docs/src/_nav.json: move it into a section folder or add the section');
  }

  // Order and numbering. Sections without pages are not shown and take no number.
  let sectionNo = 0;
  const shown = [];
  for (const section of sections) {
    section.pages.sort((a, b) =>
      (Number.isFinite(a.order) ? a.order : 1e9) - (Number.isFinite(b.order) ? b.order : 1e9) || a.out.localeCompare(b.out, 'en'));
    if (section.pages.length === 0) continue;
    if (section.home) {
      section.number = 0;
      section.pages[0].number = '0';
    } else {
      sectionNo += 1;
      section.number = sectionNo;
      section.pages.forEach((page, i) => { page.number = `${sectionNo}.${i + 1}`; });
    }
    shown.push(section);
  }

  const ordered = shown.flatMap((s) => s.pages);
  ordered.forEach((page, i) => {
    page.prev = i > 0 ? ordered[i - 1] : null;
    page.next = i < ordered.length - 1 ? ordered[i + 1] : null;
  });

  const site = {
    config,
    name: String(config.site?.name ?? 'RADAR-13'),
    subtitle: String(config.site?.subtitle ?? 'Документация'),
    version: readVersion(config.site?.version),
    spineMeta: String(config.site?.spine ?? ''),
    sidebarNote: String(config.site?.note ?? ''),
    sections,
    shownSections: shown,
    pages,
    orderedPages: ordered,
    orphans,
    assets,
    problems,
    byAbs: new Map(pages.map((p) => [key(p.abs), p])),
    assetsByAbs: new Map(assets.map((a) => [key(a.abs), a])),
    home: sectionById.get('index')?.pages[0] ?? null,
  };

  validateFrontMatter(site, report);
  return site;
}

function validateFrontMatter(site, report) {
  for (const page of site.pages) {
    if (page.external) continue;
    if (!page.hasFrontMatter) {
      report('error', 'front-matter', page.label, 'the page has no front matter (--- … --- at the very top)');
      continue;
    }
    for (const field of REQUIRED_FIELDS) {
      const value = page.data[field];
      if (value === undefined || value === '' || (Array.isArray(value) && value.length === 0)) {
        report('error', 'front-matter', page.label, `required field «${field}» is missing or empty`);
      }
    }
    const lineOf = (field) => page.fieldLines[field] ?? 0;
    if (page.data.status !== undefined && page.data.status !== '' && !STATUS_NAMES.includes(page.status)) {
      report('error', 'status', page.label, `status «${page.status}» is not allowed; use one of: ${STATUS_NAMES.join(', ')}`, lineOf('status'));
    }
    if (page.data.order !== undefined && page.data.order !== '' && !Number.isFinite(page.order)) {
      report('error', 'front-matter', page.label, `«order» must be a number, got «${page.data.order}»`, lineOf('order'));
    }
    if (page.updated && !isIsoDate(page.updated)) {
      report('error', 'front-matter', page.label, `«updated» must be a date like 2026-12-06, got «${page.updated}»`, lineOf('updated'));
    }
    for (const field of Object.keys(page.data)) {
      if (!REQUIRED_FIELDS.includes(field) && !OPTIONAL_FIELDS.includes(field)) {
        report('warning', 'front-matter', page.label, `unknown field «${field}» is ignored`, lineOf(field));
      }
    }
    if (page.status === 'verified' && !page.build) {
      report('warning', 'status', page.label,
        'status «verified» should name the Windows build it was verified on: add `build: 26200.9974`', lineOf('status'));
    }
    // Measured as shown in the column, without a number of its own (see navShort).
    if (page.navShort.length > NAV_LIMIT) {
      report('warning', 'front-matter', page.label, `«nav» is ${page.navShort.length} characters long; one line of the navigation column fits ${NAV_LIMIT}`, lineOf('nav'));
    }
    // The home page is the exception: its summary is the three-sentence answer to «what is this program».
    if (page.summary.length > 320 && !page.isHome) {
      report('warning', 'front-matter', page.label, `«summary» is ${page.summary.length} characters long; keep the lead to one or two sentences`, lineOf('summary'));
    }
  }

  for (const section of site.sections) {
    const seen = new Map();
    for (const page of section.pages) {
      if (!Number.isFinite(page.order)) continue;
      if (seen.has(page.order)) {
        report('warning', 'order', page.label, `same «order: ${page.order}» as ${seen.get(page.order).label}; the order between them falls back to file names`);
      } else {
        seen.set(page.order, page);
      }
    }
  }
}

function isIsoDate(value) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!m) return false;
  const date = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3])));
  return date.getUTCMonth() === Number(m[2]) - 1 && date.getUTCDate() === Number(m[3]);
}

// ---------------------------------------------------------------- links

function relativeHref(fromOut, toOut) {
  const rel = path.posix.relative(path.posix.dirname(fromOut), toOut);
  return rel === '' ? path.posix.basename(toOut) : rel;
}

/** Folders in which a page may legitimately appear later. */
function isFuturePagePath(site, abs) {
  const inside = (dir) => {
    const rel = path.relative(dir, abs);
    return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
  };
  if (inside(SRC_DIR)) {
    const rel = posix(path.relative(SRC_DIR, abs));
    const first = rel.split('/')[0];
    if (!rel.includes('/')) return false; // only index.md lives in the root
    const section = site.sections.find((s) => s.id === first);
    return Boolean(section && !section.sourceDir && !section.home);
  }
  return site.sections.some((s) => s.sourceDir && inside(s.sourceDir));
}

function makeResolvers(site, page) {
  const resolveLink = (href) => {
    const raw = String(href ?? '').trim();
    if (raw === '') return { kind: 'broken', reason: 'empty link' };
    if (/^(https?:|mailto:)/i.test(raw)) return { kind: 'external', href: raw };
    if (/^[a-z][a-z0-9+.-]*:/i.test(raw) || raw.startsWith('//')) return { kind: 'broken', reason: 'this kind of address is not allowed' };
    if (raw.startsWith('#')) return { kind: 'anchor', href: raw, anchor: decodeAnchor(raw.slice(1)) };
    if (raw.startsWith('/') || raw.startsWith('\\')) return { kind: 'broken', reason: 'absolute paths do not work when the site is opened from disk' };

    const cut = raw.indexOf('#');
    const pathPart = cut === -1 ? raw : raw.slice(0, cut);
    const anchor = cut === -1 ? '' : decodeAnchor(raw.slice(cut + 1));
    let decoded = pathPart;
    try {
      decoded = decodeURIComponent(pathPart);
    } catch {
      // keep the path as written
    }
    let abs = path.resolve(path.dirname(page.abs), decoded);

    // A link to a folder means its index page.
    if (/[\\/]$/.test(decoded) || (fs.existsSync(abs) && fs.statSync(abs).isDirectory())) {
      const index = ['index.md', 'README.md'].map((name) => path.join(abs, name)).find((candidate) => site.byAbs.has(key(candidate)));
      abs = index ?? path.join(abs, 'index.md');
    }

    const target = site.byAbs.get(key(abs));
    if (target) {
      const suffix = anchor ? `#${anchor}` : '';
      return { kind: 'page', href: relativeHref(page.out, target.out) + suffix, target, anchor };
    }
    const asset = site.assetsByAbs.get(key(abs));
    if (asset) return { kind: 'asset', href: relativeHref(page.out, asset.out) };
    if (/\.md$/i.test(abs)) {
      if (isFuturePagePath(site, abs)) return { kind: 'missing', target: repoRel(abs), anchor };
      return { kind: 'broken', reason: `${repoRel(abs)} is outside the documentation sections` };
    }
    if (fs.existsSync(abs)) {
      return { kind: 'broken', reason: `${repoRel(abs)} is not part of the site; name the file as code instead of linking to it` };
    }
    return { kind: 'broken', reason: `${repoRel(abs)} does not exist` };
  };

  const resolveImage = (href) => {
    const raw = String(href ?? '').trim();
    if (/^[a-z][a-z0-9+.-]*:/i.test(raw) || raw.startsWith('//')) {
      return { ok: false, reason: 'images are served from the site only; copy the file next to the page' };
    }
    let decoded = raw.split('#')[0].split('?')[0];
    try {
      decoded = decodeURIComponent(decoded);
    } catch {
      // keep the path as written
    }
    const abs = path.resolve(path.dirname(page.abs), decoded);
    const asset = site.assetsByAbs.get(key(abs));
    if (asset) return { ok: true, href: relativeHref(page.out, asset.out), asset };
    return { ok: false, reason: `${repoRel(abs)} does not exist or is outside docs/src` };
  };

  return { resolveLink, resolveImage };
}

function decodeAnchor(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

// ---------------------------------------------------------------- rendering

/**
 * Render everything in memory.
 * @returns {{ files: Map<string, { text?: string, copy?: string }>, problems: object[], notWritten: object[] }}
 */
export function renderSite(site) {
  const problems = [...site.problems];
  const report = (level, code, file, message, line = 0) => problems.push({ level, code, file, message, line });
  const files = new Map();

  // 1. Markdown of every page.
  for (const page of site.pages) {
    const { resolveLink, resolveImage } = makeResolvers(site, page);
    page.render = renderMarkdown(page.body, {
      resolveLink,
      resolveImage,
      numbered: page.numbered,
      pageBuild: page.build,
      dropLeadingH1: !page.external,
      reservedIds: templateIds(site, page),
    });
    for (const p of page.render.problems) {
      report(p.level, p.code, page.label, p.message, p.line ? p.line + page.bodyLine - 1 : 0);
    }
    if (page.render.droppedTitle !== null) {
      report('warning', 'leading-h1', page.label,
        `the body starts with «# ${page.render.droppedTitle}»; the title comes from the front matter, so this heading is dropped`);
    }
    for (const problem of scanSource(page.body)) {
      report(problem.level, problem.code, page.label, problem.message, problem.line + page.bodyLine - 1);
    }
    // The lead is Markdown too: the same rules for raw HTML; links and images are not shown there.
    const leadProblems = [];
    renderInline(page.summary, leadProblems);
    for (const p of leadProblems) report(p.level, p.code, page.label, `«summary»: ${p.message}`, page.fieldLines.summary ?? 0);
    for (const field of ['title', 'nav', 'summary']) {
      const found = controlCharacters(page.data[field] ?? '');
      if (found.length) {
        report('warning', 'control-character', page.label,
          `«${field}» contains invisible or text-direction characters (${found.join(', ')}); the page shows their codes instead`, page.fieldLines[field] ?? 0);
      }
    }
  }
  for (const section of site.sections) {
    for (const [field, text] of [['summary', section.summary], ['banner', section.banner]]) {
      const found = [];
      renderInline(text, found);
      for (const p of found) report(p.level, p.code, '_nav.json', `section «${section.id}», «${field}»: ${p.message}`);
    }
  }

  // 2. Anchors can be checked only when every page knows its ids.
  const notWritten = [];
  for (const page of site.pages) {
    for (const link of page.render.links) {
      const line = link.line ? link.line + page.bodyLine - 1 : 0;
      if (link.kind === 'anchor' && link.anchor && !page.render.ids.has(link.anchor)) {
        report('error', 'broken-anchor', page.label, `«${link.href}»: there is no element with this id on the page`, line);
      } else if (link.kind === 'page' && link.anchor && !link.target.render.ids.has(link.anchor)) {
        report('error', 'broken-anchor', page.label, `«${link.href}»: ${link.target.label} has no element with id «${link.anchor}»`, line);
      } else if (link.kind === 'missing') {
        notWritten.push({ from: page.label, target: link.target, text: link.text, line });
      }
    }
  }

  // 3. Pages.
  for (const page of site.pages) {
    files.set(page.out, { text: renderPage(site, page, { csp: CONTENT_SECURITY_POLICY }) });
  }

  // 4. Search index: a classic script that sets one global, so it loads from file:// without fetch().
  files.set('assets/js/search-index.js', { text: renderSearchIndex(site) });

  // 5. Styles, fonts and the client script. tokens.css refers to ../fonts/, hence styles/ and fonts/ are siblings.
  files.set('assets/styles/tokens.css', { copy: path.join(UI_STYLES, 'tokens.css') });
  files.set('assets/styles/base.css', { copy: path.join(UI_STYLES, 'base.css') });
  files.set('assets/styles/docs.css', { copy: path.join(THEME_DIR, 'docs.css') });
  files.set('assets/js/docs.js', { copy: path.join(THEME_DIR, 'docs.js') });
  for (const abs of walk(UI_FONTS)) {
    files.set(path.posix.join('assets/fonts', posix(path.relative(UI_FONTS, abs))), { copy: abs });
  }

  // 6. Images and other files that live next to the pages.
  for (const asset of site.assets) {
    if (files.has(asset.out)) report('error', 'asset', repoRel(asset.abs), `two sources produce the same file ${asset.out}`);
    files.set(asset.out, { copy: asset.abs });
  }

  for (const [out, file] of files) {
    if (file.copy && !fs.existsSync(file.copy)) {
      report('error', 'asset', out, `source file ${repoRel(file.copy)} does not exist`);
      files.delete(out);
    }
  }

  return { files, problems, notWritten };
}

/**
 * Problems that are easier to see in the raw text than in tokens: callouts that never close,
 * fences that never close, invisible and text-direction control characters.
 */
function scanSource(body) {
  const problems = [];
  const lines = body.split('\n');
  let fence = null;
  let callout = null;
  lines.forEach((line, i) => {
    const controls = controlCharacters(line);
    if (controls.length) {
      problems.push({ level: 'warning', code: 'control-character', line: i + 1,
        message: `invisible or text-direction characters ${controls.join(', ')}: the page shows their codes instead of applying them` });
    }
    const fenceMatch = /^ {0,3}(`{3,}|~{3,})/.exec(line);
    if (fence) {
      if (fenceMatch && fenceMatch[1][0] === fence[0] && fenceMatch[1].length >= fence.length && line.trim() === fenceMatch[1]) fence = null;
      return;
    }
    if (fenceMatch) {
      fence = fenceMatch[1];
      return;
    }
    const open = /^:::[ \t]*(\S+)?/.exec(line);
    if (!open) return;
    if (open[1]) {
      if (callout) {
        problems.push({ level: 'error', code: 'callout-unclosed', line: callout.line, message: `callout «${callout.kind}» is not closed with a line «:::» before the next one starts` });
      }
      callout = { kind: open[1], line: i + 1 };
    } else if (callout) {
      callout = null;
    } else {
      problems.push({ level: 'error', code: 'callout-unopened', line: i + 1, message: 'a line «:::» closes a callout that was never opened' });
    }
  });
  if (callout) {
    problems.push({ level: 'error', code: 'callout-unclosed', line: callout.line, message: `callout «${callout.kind}» is never closed with a line «:::»` });
  }
  if (fence) {
    problems.push({ level: 'error', code: 'fence-unclosed', line: lines.length, message: 'a fenced block is never closed' });
  }
  return problems;
}

function renderSearchIndex(site) {
  const pages = site.orderedPages.map((page) => ({
    u: page.out,
    t: page.title,
    s: page.section ? page.section.title : '',
    n: page.number,
    // A source specification is not a description of the program: the search shows it after the documentation.
    o: page.external ? 1 : 0,
    b: [
      ['', '', [page.summary, page.render.searchBlocks.find((b) => b.id === '' && b.heading === '')?.text ?? ''].filter(Boolean).join('\n')],
      ...page.render.searchBlocks.filter((b) => !(b.id === '' && b.heading === '')).map((b) => [b.id, b.heading, b.text]),
    ],
  }));
  // U+2028 and U+2029 are valid in JSON but end a line in older JavaScript parsers: write them as escapes.
  const json = JSON.stringify({ v: 1, pages })
    .split(String.fromCharCode(0x2028)).join('\\u2028')
    .split(String.fromCharCode(0x2029)).join('\\u2029');
  return `/* RADAR-13 documentation: search index. Generated by tools/docs/build.mjs; do not edit. */\nwindow.R13_SEARCH_INDEX = ${json};\n`;
}

// ---------------------------------------------------------------- writing

function listFiles(dir, base = dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listFiles(abs, base));
    else out.push(posix(path.relative(base, abs)));
  }
  return out;
}

function removeEmptyDirs(dir) {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) removeEmptyDirs(path.join(dir, entry.name));
  }
  if (fs.readdirSync(dir).length === 0) fs.rmdirSync(dir);
}

/**
 * Make `outDir` equal to the rendered map: write what changed, delete what is no longer produced.
 * A folder that this tool did not create is never cleaned.
 */
export function writeSite(files, outDir = SITE_DIR) {
  const marker = path.join(outDir, SITE_MARKER);
  const existing = listFiles(outDir);
  if (existing.length > 0 && !fs.existsSync(marker) && path.resolve(outDir) !== path.resolve(SITE_DIR)) {
    throw new Error(`${outDir} is not empty and was not created by this tool; refusing to write into it`);
  }
  fs.mkdirSync(outDir, { recursive: true });

  let written = 0;
  let unchanged = 0;
  for (const [out, file] of files) {
    const target = path.join(outDir, out);
    const content = file.copy ? fs.readFileSync(file.copy) : Buffer.from(file.text, 'utf8');
    if (fs.existsSync(target) && fs.readFileSync(target).equals(content)) {
      unchanged += 1;
      continue;
    }
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content);
    written += 1;
  }

  let removed = 0;
  for (const rel of existing) {
    if (rel === SITE_MARKER || files.has(rel)) continue;
    fs.rmSync(path.join(outDir, rel), { force: true });
    removed += 1;
  }
  for (const entry of fs.readdirSync(outDir, { withFileTypes: true })) {
    if (entry.isDirectory()) removeEmptyDirs(path.join(outDir, entry.name));
  }
  fs.writeFileSync(marker, 'Generated by tools/docs/build.mjs. Files here are overwritten and removed on every build.\n');
  return { written, unchanged, removed, total: files.size };
}

/** `docs/src/a.md:12` for messages. */
export function formatProblem(problem) {
  const where = problem.line ? `${problem.file}:${problem.line}` : problem.file;
  return `${where}: [${problem.code}] ${problem.message}`;
}
