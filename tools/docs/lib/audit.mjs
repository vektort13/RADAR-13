// Audit of the rendered site: what a reader's browser will actually be given.
//
// The Markdown renderer already reports what is wrong in a source file (lib/markdown.mjs, lib/site.mjs).
// This module looks at the result instead: every generated HTML page, every stylesheet and script.
// It answers three questions:
//   1. Does anything point outside the site folder? (the site must make no network request)
//   2. Does anything contradict the Content-Security-Policy? (it would silently stop working)
//   3. Does every link, file reference, anchor and id inside the site hold together?
//
// No HTML parser is installed in this repository, and none is needed: the pages are produced by our own
// templates and by marked, so a tag-level scan is exact enough. Text inside <pre> is entity-escaped.

import fs from 'node:fs';
import path from 'node:path';

const TAG_RE = /<!--[\s\S]*?-->|<(\/?)([A-Za-z][\w:-]*)((?:\s+[^\s"'<>\/=]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+))?)*)\s*\/?>/g;
const ATTR_RE = /([^\s"'<>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

/** Attributes that make the browser load a file, on any element. */
const RESOURCE_ATTRIBUTES = ['src', 'poster', 'data', 'background', 'manifest', 'xlink:href'];
/** Elements whose `href` loads a file (unlike <a>, which only points somewhere). */
const HREF_LOADS = new Set(['link', 'use', 'image', 'script', 'feimage']);
/** Elements the policy leaves no source for: `default-src 'none'` covers frames, objects and media. */
const BLOCKED_ELEMENTS = new Set(['iframe', 'frame', 'object', 'embed', 'audio', 'video']);
/** Script types that are data, not code: the policy does not apply to them. */
const DATA_SCRIPT_TYPES = new Set(['application/json', 'application/ld+json', 'text/plain']);
/** XML namespaces look like addresses but are never requested. */
const NAMESPACE_PREFIX = 'http://www.w3.org/';
const NETWORK_APIS = [
  [/\bfetch\s*\(/, 'fetch()'],
  [/\bXMLHttpRequest\b/, 'XMLHttpRequest'],
  [/\bWebSocket\b/, 'WebSocket'],
  [/\bEventSource\b/, 'EventSource'],
  [/\bsendBeacon\b/, 'navigator.sendBeacon()'],
  [/\bimportScripts\s*\(/, 'importScripts()'],
  [/\bimport\s*\(/, 'dynamic import()'],
  [/\bRTCPeerConnection\b/, 'RTCPeerConnection'],
  [/\bserviceWorker\b/, 'service worker'],
];

function decodeEntities(value) {
  return String(value)
    .replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
}

function decodeUri(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/** Tags of a document in order, with decoded attributes and the line each tag starts on. */
export function scanHtml(html) {
  const tags = [];
  let line = 1;
  let counted = 0;
  TAG_RE.lastIndex = 0;
  let m;
  while ((m = TAG_RE.exec(html)) !== null) {
    if (m[2] === undefined) continue; // a comment
    for (; counted < m.index; counted += 1) if (html.charCodeAt(counted) === 10) line += 1;
    const attrs = new Map();
    if (m[1] !== '/') {
      ATTR_RE.lastIndex = 0;
      let a;
      while ((a = ATTR_RE.exec(m[3])) !== null) {
        const name = a[1].toLowerCase();
        if (!attrs.has(name)) attrs.set(name, decodeEntities(a[2] ?? a[3] ?? a[4] ?? ''));
      }
    }
    tags.push({ name: m[2].toLowerCase(), closing: m[1] === '/', attrs, line, raw: m[0].length > 140 ? `${m[0].slice(0, 137)}…` : m[0] });
  }
  return tags;
}

/** What kind of address is this, seen from a page that lives in a folder on disk? */
export function classifyAddress(value) {
  const raw = String(value ?? '').trim();
  if (raw === '') return { kind: 'empty' };
  if (raw.startsWith('#')) return { kind: 'fragment', fragment: decodeUri(raw.slice(1)) };
  if (raw.startsWith('//')) return { kind: 'foreign', why: 'a protocol-relative address' };
  const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(raw);
  if (scheme) return { kind: 'scheme', scheme: scheme[1].toLowerCase() };
  if (raw.startsWith('/') || raw.startsWith('\\')) return { kind: 'absolute' };
  const hash = raw.indexOf('#');
  const beforeHash = hash === -1 ? raw : raw.slice(0, hash);
  const query = beforeHash.indexOf('?');
  return {
    kind: 'relative',
    path: decodeUri(query === -1 ? beforeHash : beforeHash.slice(0, query)),
    fragment: hash === -1 ? '' : decodeUri(raw.slice(hash + 1)),
  };
}

function resolveInSite(fromOut, relative) {
  return path.posix.normalize(path.posix.join(path.posix.dirname(fromOut), relative));
}

function readFile(file) {
  if (file.text !== undefined) return file.text;
  return fs.readFileSync(file.copy, 'utf8');
}

/**
 * @param {object} site    the model from loadSite(), already rendered
 * @param {Map<string, {text?: string, copy?: string}>} files  the output of renderSite()
 * @param {{ policy: string, siteLabel?: string }} options
 * @returns {{ problems: object[], stats: object }}
 */
export function auditSite(site, files, { policy, siteLabel = 'docs/site' }) {
  const problems = [];
  const stats = { htmlPages: 0, tags: 0, internalLinks: 0, externalLinks: 0, resources: 0, stylesheets: 0, scripts: 0, searchPages: 0, searchBlocks: 0 };
  const sourceOf = new Map(site.pages.map((page) => [page.out, page.label]));
  const pageOf = new Map(site.pages.map((page) => [page.out, page]));
  const orphans = new Set((site.orphans ?? []).map((page) => page.out));
  const report = (level, code, out, message, line = 0) => {
    const source = sourceOf.get(out);
    problems.push({ level, code, file: `${siteLabel}/${out}`, line, message: source ? `${message} (page source: ${source})` : message });
  };

  // ---------- pass 1: tags and ids of every page
  const documents = new Map();
  for (const [out, file] of files) {
    if (!out.endsWith('.html')) continue;
    const tags = scanHtml(readFile(file));
    const ids = new Map();
    for (const tag of tags) {
      if (tag.closing || !tag.attrs.has('id')) continue;
      const id = tag.attrs.get('id');
      if (!ids.has(id)) ids.set(id, []);
      ids.get(id).push(tag.line);
    }
    documents.set(out, { tags, ids });
    stats.htmlPages += 1;
    stats.tags += tags.length;
  }

  // Broken anchors the Markdown pass has already reported with a source line: do not say it twice.
  const alreadyReported = new Map();
  for (const page of site.pages) {
    const set = new Set();
    // `resolved` is the address the page links to; `href` is the one the author wrote in the source.
    for (const link of page.render?.links ?? []) {
      if (link.kind === 'anchor' && link.anchor && !page.render.ids.has(link.anchor)) set.add(link.resolved ?? link.href);
      if (link.kind === 'page' && link.anchor && !link.target.render.ids.has(link.anchor)) set.add(link.resolved ?? link.href);
    }
    alreadyReported.set(page.out, set);
  }

  const navigationTargets = new Map(); // page out → Set of pages its navigation column links to

  // ---------- pass 2: every page against the policy and against the rest of the site
  for (const [out, { tags, ids }] of documents) {
    const inNavigation = new Set();
    navigationTargets.set(out, inNavigation);
    let navDepth = 0;
    let policyTags = 0;

    const knownDuplicates = pageOf.get(out)?.render?.ids.duplicates ?? [];
    for (const [id, lines] of ids) {
      // A repeated `{#id}` is already reported against the source line.
      if (lines.length > 1 && !knownDuplicates.includes(id)) {
        report('error', 'duplicate-id', out, `id «${id}» is used ${lines.length} times in the generated page (lines ${lines.join(', ')})`, lines[1]);
      }
      if (id === '') report('error', 'empty-id', out, 'an element has an empty id', lines[0]);
    }

    /** A file the browser will load: it must be inside the site. */
    const checkResource = (tag, attribute, value) => {
      stats.resources += 1;
      const address = classifyAddress(value);
      const where = `<${tag.name} ${attribute}="${value.length > 90 ? `${value.slice(0, 87)}…` : value}">`;
      switch (address.kind) {
        case 'empty':
          report('error', 'empty-reference', out, `${where}: the address is empty`, tag.line);
          break;
        case 'fragment':
          if (!ids.has(address.fragment)) report('error', 'missing-symbol', out, `${where}: there is no element with this id on the page`, tag.line);
          break;
        case 'foreign':
          report('error', 'external-resource', out, `${where}: ${address.why}; the site may load files from its own folder only`, tag.line);
          break;
        case 'scheme':
          report('error', 'external-resource', out,
            `${where}: «${address.scheme}:» is not a file of the site; ${address.scheme === 'data' || address.scheme === 'blob' ? 'the policy allows \'self\' only' : 'the site makes no network request'}`, tag.line);
          break;
        case 'absolute':
          report('error', 'absolute-path', out, `${where}: an absolute path does not work when the site is opened from disk`, tag.line);
          break;
        default: {
          const target = resolveInSite(out, address.path);
          if (target.startsWith('..')) report('error', 'outside-site', out, `${where}: points outside the site folder`, tag.line);
          else if (!files.has(target)) report('error', 'missing-file', out, `${where}: ${siteLabel}/${target} is not produced by the build`, tag.line);
        }
      }
    };

    /** A link the reader may follow. */
    const checkLink = (tag, value) => {
      const address = classifyAddress(value);
      const where = `<${tag.name} href="${value.length > 90 ? `${value.slice(0, 87)}…` : value}">`;
      switch (address.kind) {
        case 'empty':
          report('error', 'empty-reference', out, `${where}: the address is empty`, tag.line);
          break;
        case 'fragment':
          stats.internalLinks += 1;
          if (address.fragment !== '' && !ids.has(address.fragment) && !alreadyReported.get(out)?.has(value)) {
            report('error', 'broken-anchor', out, `${where}: there is no element with this id on the page`, tag.line);
          }
          break;
        case 'foreign':
          report('error', 'external-link', out, `${where}: ${address.why}; write the full https:// address`, tag.line);
          break;
        case 'scheme': {
          if (address.scheme === 'http' || address.scheme === 'https') {
            stats.externalLinks += 1;
            const rel = (tag.attrs.get('rel') ?? '').toLowerCase().split(/\s+/);
            if (!rel.includes('noopener') || !rel.includes('noreferrer')) {
              report('error', 'external-link-rel', out, `${where}: an external link must carry rel="noopener noreferrer"`, tag.line);
            }
          } else if (address.scheme !== 'mailto') {
            report('error', 'link-scheme', out, `${where}: links with «${address.scheme}:» are not allowed`, tag.line);
          }
          break;
        }
        case 'absolute':
          report('error', 'absolute-path', out, `${where}: an absolute path does not work when the site is opened from disk`, tag.line);
          break;
        default: {
          stats.internalLinks += 1;
          const target = resolveInSite(out, address.path);
          if (target.startsWith('..')) {
            report('error', 'outside-site', out, `${where}: points outside the site folder`, tag.line);
          } else if (!files.has(target)) {
            report('error', 'broken-link', out, `${where}: ${siteLabel}/${target} is not produced by the build`, tag.line);
          } else {
            if (navDepth > 0) inNavigation.add(target);
            const targetDocument = documents.get(target);
            if (address.fragment !== '' && targetDocument && !targetDocument.ids.has(address.fragment) && !alreadyReported.get(out)?.has(value)) {
              report('error', 'broken-anchor', out, `${where}: ${siteLabel}/${target} has no element with id «${address.fragment}»`, tag.line);
            }
          }
        }
      }
    };

    for (const tag of tags) {
      if (tag.name === 'nav') {
        if (tag.closing) navDepth = Math.max(0, navDepth - 1);
        else if (tag.attrs.get('id') === 'nav' || navDepth > 0) navDepth += 1;
      }
      if (tag.closing) continue;
      const { name, attrs } = tag;

      // --- what the policy forbids
      if (attrs.has('style')) report('error', 'inline-style', out, `${tag.raw}: a style attribute is blocked by the policy (style-src 'self'); use a class`, tag.line);
      for (const attribute of attrs.keys()) {
        if (/^on[a-z]+$/.test(attribute)) report('error', 'inline-handler', out, `${tag.raw}: «${attribute}» is an inline script, blocked by the policy`, tag.line);
      }
      if (BLOCKED_ELEMENTS.has(name)) {
        report('error', 'blocked-element', out, `<${name}> cannot work under the policy of the site (default-src 'none')`, tag.line);
      }
      if (name === 'style') report('error', 'inline-style', out, 'a <style> element is blocked by the policy (style-src \'self\'); put the rules into the theme stylesheet', tag.line);
      if (name === 'base') report('error', 'blocked-element', out, '<base> is blocked by the policy (base-uri \'none\') and would break relative links', tag.line);
      if (name === 'script') {
        const type = (attrs.get('type') ?? '').toLowerCase();
        if (!attrs.has('src') && !DATA_SCRIPT_TYPES.has(type)) {
          report('error', 'inline-script', out, 'an inline <script> is blocked by the policy (script-src \'self\'); put the code into a file', tag.line);
        }
        if (type === 'module') {
          report('error', 'module-script', out, 'a module script does not load from file://; the site uses classic scripts', tag.line);
        }
      }
      if (name === 'form') report('error', 'blocked-element', out, '<form> cannot be submitted under the policy (form-action \'none\')', tag.line);
      if (name === 'meta') {
        const equiv = (attrs.get('http-equiv') ?? '').toLowerCase();
        if (equiv === 'refresh') report('error', 'meta-refresh', out, '<meta http-equiv="refresh"> is not allowed', tag.line);
        if (equiv === 'content-security-policy') {
          policyTags += 1;
          if (attrs.get('content') !== policy) report('error', 'policy', out, 'the Content-Security-Policy of the page differs from the one in lib/site.mjs', tag.line);
        }
      }

      // --- what the browser loads
      for (const attribute of RESOURCE_ATTRIBUTES) {
        if (attrs.has(attribute)) checkResource(tag, attribute, attrs.get(attribute));
      }
      if (attrs.has('srcset')) {
        for (const candidate of attrs.get('srcset').split(',')) {
          const address = candidate.trim().split(/\s+/)[0];
          if (address) checkResource(tag, 'srcset', address);
        }
      }
      if (attrs.has('href')) {
        if (HREF_LOADS.has(name)) checkResource(tag, 'href', attrs.get('href'));
        else if (name === 'a' || name === 'area') checkLink(tag, attrs.get('href'));
      }
      if (name === 'img' && !attrs.has('alt')) report('warning', 'image-alt', out, `${tag.raw}: an image without an alt attribute`, tag.line);
    }

    if (policyTags !== 1) report('error', 'policy', out, `the page carries ${policyTags} Content-Security-Policy meta tags, expected exactly one`);
  }

  // ---------- every page of the site must be reachable from the navigation column
  const reference = site.home && navigationTargets.has(site.home.out) ? site.home.out : [...navigationTargets.keys()][0];
  if (reference !== undefined) {
    const linked = navigationTargets.get(reference);
    for (const page of site.pages) {
      // A page outside every section is already reported against its source file.
      if (page.out !== reference && !linked.has(page.out) && documents.has(page.out) && !orphans.has(page.out)) {
        report('error', 'not-in-navigation', page.out, `the page is built, but the navigation column of ${siteLabel}/${reference} does not link to it`);
      }
    }
    if (!linked.has(reference) && site.pages.length > 1) {
      report('error', 'not-in-navigation', reference, 'the navigation column does not link to the page it is shown on');
    }
  }

  // ---------- stylesheets
  for (const [out, file] of files) {
    if (!out.endsWith('.css')) continue;
    stats.stylesheets += 1;
    const css = readFile(file).replace(/\/\*[\s\S]*?\*\//g, (comment) => comment.replace(/[^\n]/g, ' '));
    const lineAt = (index) => css.slice(0, index).split('\n').length;
    for (const m of css.matchAll(/@import\b[^;]*;?/g)) {
      report('error', 'css-import', out, `${m[0].trim().slice(0, 100)}: @import is not used; the three stylesheets are linked from the page`, lineAt(m.index));
    }
    for (const m of css.matchAll(/url\(\s*(?:"([^"]*)"|'([^']*)'|([^)\s]*))\s*\)/g)) {
      const value = m[1] ?? m[2] ?? m[3] ?? '';
      stats.resources += 1;
      const address = classifyAddress(value);
      const where = `url(${value.length > 90 ? `${value.slice(0, 87)}…` : value})`;
      if (address.kind === 'fragment') continue;
      if (address.kind === 'relative') {
        const target = resolveInSite(out, address.path);
        if (target.startsWith('..')) report('error', 'outside-site', out, `${where}: points outside the site folder`, lineAt(m.index));
        else if (!files.has(target)) report('error', 'missing-file', out, `${where}: ${siteLabel}/${target} is not produced by the build`, lineAt(m.index));
      } else if (address.kind === 'scheme' && (address.scheme === 'data' || address.scheme === 'blob')) {
        report('error', 'external-resource', out, `${where}: «${address.scheme}:» is blocked by the policy, which allows 'self' only`, lineAt(m.index));
      } else {
        report('error', 'external-resource', out, `${where}: a stylesheet may refer to files of the site only`, lineAt(m.index));
      }
    }
  }

  // ---------- scripts
  for (const [out, file] of files) {
    if (!out.endsWith('.js')) continue;
    stats.scripts += 1;
    const source = readFile(file);

    if (out === 'assets/js/search-index.js') {
      // The index is data: one assignment of a JSON value. Anything else in this file would be code that nobody reviews.
      const m = /^\s*(?:\/\*[\s\S]*?\*\/\s*)?window\.R13_SEARCH_INDEX\s*=\s*([\s\S]*?);\s*$/.exec(source);
      let index = null;
      try {
        index = m ? JSON.parse(m[1]) : null;
      } catch {
        index = null;
      }
      if (!index || !Array.isArray(index.pages)) {
        report('error', 'search-index', out, 'the file is not «window.R13_SEARCH_INDEX = <JSON>;»');
        continue;
      }
      for (const entry of index.pages) {
        stats.searchPages += 1;
        const target = documents.get(entry.u);
        if (!target) {
          report('error', 'search-index', out, `the index lists «${entry.u}», which is not a page of the site`);
          continue;
        }
        for (const block of entry.b ?? []) {
          stats.searchBlocks += 1;
          if (block[0] !== '' && !target.ids.has(block[0])) {
            report('error', 'search-index', out, `a search result would lead to ${entry.u}#${block[0]}, but the page has no such id`);
          }
        }
      }
      for (const page of site.orderedPages) {
        if (!index.pages.some((entry) => entry.u === page.out)) report('error', 'search-index', out, `${page.out} is missing from the search index`);
      }
      continue;
    }

    // Comments may name what the script deliberately avoids; only the code is examined.
    const lines = source.replace(/\/\*[\s\S]*?\*\//g, (comment) => comment.replace(/[^\n]/g, ' ')).split('\n');
    lines.forEach((text, i) => {
      for (const m of text.matchAll(/https?:\/\/[^\s'"`)<>]+/g)) {
        if (m[0].startsWith(NAMESPACE_PREFIX)) continue;
        report('error', 'external-resource', out, `the script mentions ${m[0].slice(0, 100)}; the site makes no network request`, i + 1);
      }
      const code = text.replace(/(^|\s)\/\/.*$/, '');
      for (const [pattern, name] of NETWORK_APIS) {
        if (pattern.test(code)) report('error', 'network-api', out, `the script uses ${name}; the site makes no network request and must work from file://`, i + 1);
      }
    });
  }

  return { problems, stats };
}
