// Markdown → HTML for one documentation page.
//
// Built on marked 17 with these additions (all documented for authors in docs/src/dev/docs.md):
//   - stable transliterated heading ids, `{#explicit-id}` at the end of a heading;
//   - every top-level H2 becomes a numbered section with a thick rule;
//   - tables are wrapped so that they scroll instead of breaking the layout;
//   - build-time syntax highlighting (highlight.js) in the light code style;
//   - fenced `flow`, `layers`, `statuses` and `answers` blocks;
//   - callouts: `::: kind` … `:::`;
//   - inline status badges: `:planned:`;
//   - links are resolved by the caller: page, not-written-yet, external, anchor, asset or broken;
//   - raw HTML is not passed through: a short allow-list is rebuilt from parsed attributes, comments are
//     dropped, anything else is shown as text and reported as an error;
//   - invisible and text-direction control characters are shown as their code (U+202E), never applied.

import { Marked, Lexer, Renderer } from 'marked';
import hljs from 'highlight.js/lib/core';
import langRust from 'highlight.js/lib/languages/rust';
import langJson from 'highlight.js/lib/languages/json';
import langPowershell from 'highlight.js/lib/languages/powershell';
import langJavascript from 'highlight.js/lib/languages/javascript';
import langIni from 'highlight.js/lib/languages/ini';
import langXml from 'highlight.js/lib/languages/xml';
import langCss from 'highlight.js/lib/languages/css';
import langMarkdown from 'highlight.js/lib/languages/markdown';
import langYaml from 'highlight.js/lib/languages/yaml';
import langC from 'highlight.js/lib/languages/c';
import langCpp from 'highlight.js/lib/languages/cpp';
import langPlaintext from 'highlight.js/lib/languages/plaintext';

import { IdRegistry } from './slug.mjs';
import { icon } from './icons.mjs';
import { STATUSES, STATUS_NAMES, CALLOUTS, BUILD_PATTERN, CODE_LANGUAGES, SPECIAL_BLOCKS } from './statuses.mjs';

hljs.registerLanguage('rust', langRust);
hljs.registerLanguage('json', langJson);
hljs.registerLanguage('powershell', langPowershell);
hljs.registerLanguage('javascript', langJavascript);
hljs.registerLanguage('ini', langIni);
hljs.registerLanguage('xml', langXml);
hljs.registerLanguage('css', langCss);
hljs.registerLanguage('markdown', langMarkdown);
hljs.registerLanguage('yaml', langYaml);
hljs.registerLanguage('c', langC);
hljs.registerLanguage('cpp', langCpp);
hljs.registerLanguage('plaintext', langPlaintext);

// ---------------------------------------------------------------- text helpers

const ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

/**
 * Invisible characters and characters that change the direction of the text after them.
 * A file name with U+202E inside reads backwards («file‮gnp.exe» looks like «fileexe.png»), so the
 * design system shows them as their code instead of applying them (design-system.md, «Чужие строки»).
 */
const CONTROL_RE = /[؜᠎​-‏‪-‮⁠-⁤⁦-⁩﻿]/g;
const codePoint = (ch) => `U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`;

/** Control characters of a text, as «U+202E» codes: for the build log and for the check. */
export function controlCharacters(text) {
  return [...new Set(String(text).match(CONTROL_RE) ?? [])].map(codePoint);
}

/** Plain-text form, for places where no markup can go: attributes, <title>, the search index. */
export function plainControls(text) {
  return String(text).replace(CONTROL_RE, (ch) => `[${codePoint(ch)}]`);
}

/** Visible form inside already escaped HTML text: a small code badge. */
function markControls(html) {
  return String(html).replace(CONTROL_RE, (ch) => `<span class="cp" title="Невидимый управляющий символ">${codePoint(ch)}</span>`);
}

function escHtml(value) {
  return String(value).replace(/[&<>"']/g, (ch) => ESCAPES[ch]);
}

/** Escape for HTML text and attributes. Control characters become their plain code, so nothing invisible survives. */
export function esc(value) {
  return plainControls(escHtml(value));
}

/** Escape running text but keep the entities the author wrote (&nbsp;, &#8212;), as marked itself does. */
function escText(value) {
  return String(value)
    .replace(/&(?!(?:#\d{1,7}|#[Xx][a-fA-F0-9]{1,6}|\w+);)/g, '&amp;')
    .replace(/[<>"']/g, (ch) => ESCAPES[ch]);
}

// ---------------------------------------------------------------- raw HTML

/** The only HTML an author may write, and the attributes each tag may carry. Everything is rebuilt, never copied. */
const ALLOWED_TAGS = {
  kbd: [],
  sup: [],
  sub: [],
  br: [],
  wbr: [],
  abbr: ['title'],
  span: ['class', 'title'],
};
const ALLOWED_CLASSES = { span: ['notyet'] };
const VOID_TAGS = new Set(['br', 'wbr']);
export const ALLOWED_HTML_NOTE = 'allowed are only kbd, sup, sub, br, wbr, abbr title, span class="notyet" and comments';

/** A comment, or a run of comments and blank space: dropped from the page. */
const COMMENTS_ONLY_RE = /^(?:\s*<!--[\s\S]*?-->)+\s*$/;

/** Rebuild one allowed tag, or return null. */
function allowedTag(raw) {
  const text = String(raw).trim();
  const close = /^<\/([A-Za-z]+)\s*>$/.exec(text);
  if (close) {
    const name = close[1].toLowerCase();
    return Object.hasOwn(ALLOWED_TAGS, name) && !VOID_TAGS.has(name) ? `</${name}>` : null;
  }
  const open = /^<([A-Za-z]+)((?:\s+[A-Za-z-]+\s*=\s*"[^"<>]*")*)\s*\/?>$/.exec(text);
  if (!open) return null;
  const name = open[1].toLowerCase();
  if (!Object.hasOwn(ALLOWED_TAGS, name)) return null;
  let out = `<${name}`;
  for (const [, rawName, value] of open[2].matchAll(/([A-Za-z-]+)\s*=\s*"([^"]*)"/g)) {
    const attribute = rawName.toLowerCase();
    if (!ALLOWED_TAGS[name].includes(attribute)) return null;
    const decoded = decodeEntities(value);
    if (attribute === 'class' && !(ALLOWED_CLASSES[name] ?? []).includes(decoded)) return null;
    out += ` ${attribute}="${esc(decoded)}"`;
  }
  return `${out}>`;
}

/**
 * Raw HTML found in Markdown: comments vanish, allowed tags are rebuilt, anything else is shown as text.
 * `open` lists the allowed tags opened so far in the current block: a closing tag is accepted only for one
 * of them, so that a stray `</span>` can never close an element of the page around it.
 * @returns {{ html: string, rejected: string | null }}
 */
function sanitizeHtml(token, open) {
  const text = String(token.text ?? token.raw ?? '');
  if (COMMENTS_ONLY_RE.test(text)) return { html: '', rejected: null };
  if (!token.block) {
    const rebuilt = allowedTag(text);
    if (rebuilt !== null) {
      const name = /^<\/?([a-z]+)/.exec(rebuilt)[1];
      if (rebuilt.startsWith('</')) {
        const at = open.lastIndexOf(name);
        if (at !== -1) {
          open.splice(at);
          return { html: rebuilt, rejected: null };
        }
      } else {
        if (!VOID_TAGS.has(name)) open.push(name);
        return { html: rebuilt, rejected: null };
      }
    }
  }
  const shown = markControls(escHtml(text.replace(/\n+$/, '')));
  return { html: token.block ? `<p class="rawhtml">${shown}</p>\n` : shown, rejected: text.trim() };
}

function rawHtmlMessage(text) {
  const first = text.split('\n')[0];
  const shown = first.length > 60 ? `${first.slice(0, 57)}…` : first;
  return `raw HTML «${shown}» is shown as text: put code in backticks; ${ALLOWED_HTML_NOTE}`;
}

const NBSP = String.fromCharCode(0xA0); // no-break space, written by code so that it stays visible in the source
// Short Russian words that must not be left hanging at the end of a line.
const SHORT_WORDS = 'а|в|и|к|о|с|у|я|бы|во|да|до|же|за|из|ко|ли|на|не|ни|но|об|от|по|со|то|для|или|при|без|над|под|про|что|как|это|его|она|они|мы|вы|он';
const SHORT_WORD_RE = new RegExp(`(^|[\\s(«„${NBSP}])(${SHORT_WORDS}) (?=\\S)`, 'giu');
const SHORT_WORD_END_RE = new RegExp(`(^|[\\s(«„${NBSP}])(${SHORT_WORDS}) $`, 'iu');
const TINY_WORDS = 'а|в|и|к|о|с|у|я|во|до|за|из|ко|на|не|ни|но|об|от|по|со';
// …and only to a word of moderate length: a two-letter word tied to a twenty-letter one is wider than a table column.
const TINY_WORD_RE = new RegExp(`(^|[\\s(«„${NBSP}])(${TINY_WORDS}) (?=\\S{1,12}(?:\\s|$))`, 'giu');

/**
 * Russian typography for already escaped text: a short word is tied to the next one,
 * a dash is tied to the previous word. Only spaces are replaced; no visible character changes.
 * `tieEnd` also ties a short word that ends the run to the inline element that follows it.
 * `narrow` is for table cells and diagram steps: only words of one or two letters are tied there,
 * because a chain of tied words («что это для них») cannot be broken and would widen a narrow column.
 */
export function typo(text, { tieEnd = false, narrow = false } = {}) {
  let out = String(text);
  const tie = narrow ? TINY_WORD_RE : SHORT_WORD_RE;
  if (tieEnd && !narrow) out = out.replace(SHORT_WORD_END_RE, `$1$2${NBSP}`);
  return out
    .replace(tie, `$1$2${NBSP}`)
    .replace(tie, `$1$2${NBSP}`) // second pass: «и в доме» has two short words in a row
    .replace(/ (—|–)(?=\s)/g, `${NBSP}$1`)
    .replace(/(№|§) (?=\d)/g, `$1${NBSP}`);
}

/** Plain text of inline tokens, without markup. */
function inlineText(tokens) {
  if (!tokens) return '';
  let out = '';
  for (const t of tokens) {
    if (t.type === 'statusBadge') out += STATUSES[t.status].word;
    else if (t.type === 'br') out += ' ';
    else if (t.type === 'html') out += '';
    else if (t.tokens && t.tokens.length) out += inlineText(t.tokens);
    else out += decodeEntities(t.text ?? '');
  }
  return out;
}

function decodeEntities(text) {
  return String(text)
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
}

/** Plain text of block tokens: what the search index stores. */
function blockText(tokens) {
  const parts = [];
  for (const t of tokens ?? []) {
    switch (t.type) {
      case 'space': case 'hr': case 'def': case 'html':
        break;
      case 'code':
        if (SPECIAL_BLOCKS.includes(firstWord(t.lang))) parts.push(t.text.replace(/\s*\|\s*/g, '. '));
        else parts.push(t.text);
        break;
      case 'table':
        parts.push(t.header.map((c) => inlineText(c.tokens)).join(' · '));
        for (const row of t.rows) parts.push(row.map((c) => inlineText(c.tokens)).join(' · '));
        break;
      case 'list':
        for (const item of t.items) parts.push(blockText(item.tokens));
        break;
      case 'callout':
        parts.push(`${(CALLOUTS[t.kind] ?? CALLOUTS.note).word}. ${blockText(t.tokens)}`);
        break;
      case 'blockquote':
        parts.push(blockText(t.tokens));
        break;
      default:
        if (t.tokens) parts.push(inlineText(t.tokens));
        else if (t.text) parts.push(decodeEntities(t.text));
    }
  }
  return plainControls(parts.join('\n')).split(NBSP).join(' ').replace(/[ \t]+/g, ' ').replace(/\n{2,}/g, '\n').trim();
}

function firstWord(text) {
  return String(text ?? '').trim().split(/\s+/)[0].toLowerCase();
}

/**
 * Inline code as HTML. A name is kept whole: «SetWindowsHookExW» never wraps into «SetWindows / HookExW»,
 * which would read as two words. Only a long one may wrap, and only where a reader would pause anyway:
 *   - a path or a qualified name longer than 18 characters, after a separator (`\`, `/`, `::`);
 *   - a single segment longer than 30 characters, after `_` and between the words of a camel-case name.
 * Headings never get break points. Nothing visible is added, and copying gives the exact text.
 */
const SEGMENT_BREAK = 30;
function breakableCode(text, { breaks = true } = {}) {
  let html = escHtml(text);
  if (breaks && text.length > 18) {
    html = html
      .split(/([\/\\]|::|\s+)/)
      .map((part, i) => {
        if (i % 2 === 1) return part; // a separator
        if (part.length <= SEGMENT_BREAK) return part;
        return part
          .replace(/_(?=[^\s_])/g, '_<wbr>')
          .replace(/([a-z0-9])(?=[A-Z][a-z])/g, '$1<wbr>');
      })
      .join('')
      .replace(/([\/\\]|::)(?=[^\s\/\\:])/g, '$1<wbr>');
  }
  return markControls(html);
}

/** `title="x" hl="2,4-6"` after the language of a fence. */
function fenceAttributes(info) {
  const attrs = {};
  const rest = String(info ?? '').trim().replace(/^\S+\s*/, '');
  for (const m of rest.matchAll(/([a-z]+)=(?:"([^"]*)"|'([^']*)'|(\S+))/gi)) {
    attrs[m[1].toLowerCase()] = m[2] ?? m[3] ?? m[4] ?? '';
  }
  return attrs;
}

function parseLineSet(spec) {
  const set = new Set();
  for (const part of String(spec ?? '').split(',')) {
    const range = /^\s*(\d+)\s*(?:-\s*(\d+))?\s*$/.exec(part);
    if (!range) continue;
    const from = Number(range[1]);
    const to = Number(range[2] ?? range[1]);
    for (let n = from; n <= to && n < from + 500; n += 1) set.add(n);
  }
  return set;
}

/**
 * Split highlighted HTML into lines, closing and reopening the spans that cross a line break,
 * so that every line is a well-formed fragment.
 */
function splitHighlightedLines(html) {
  const lines = [];
  const open = [];
  let current = '';
  const re = /(<span\b[^>]*>)|(<\/span>)|(\n)|([^<\n]+)/g;
  let m;
  while ((m = re.exec(html)) !== null) {
    if (m[1]) {
      open.push(m[1]);
      current += m[1];
    } else if (m[2]) {
      open.pop();
      current += m[2];
    } else if (m[3]) {
      lines.push(current + '</span>'.repeat(open.length));
      current = open.join('');
    } else {
      current += m[4];
    }
  }
  lines.push(current + '</span>'.repeat(open.length));
  return lines;
}

/**
 * A callout at the start of `src`: the opener `::: kind text`, then every line up to the first line that is
 * only `:::`. A fenced code block inside is skipped as a whole, so a `:::` line in an example does not close it.
 * The empty form (opener, closer) is read as an empty callout, never as the start of a longer one.
 * Returns null when the opener is never closed: the check reports that against the opener's line.
 */
export function readCallout(src) {
  const open = /^:::[ \t]*([A-Za-z][\w-]*)?[ \t]*([^\n]*)\n/.exec(src);
  if (!open) return null;
  let pos = open[0].length;
  let fence = null;
  while (pos < src.length) {
    const nl = src.indexOf('\n', pos);
    const end = nl === -1 ? src.length : nl;
    const line = src.slice(pos, end);
    if (fence) {
      const close = /^ {0,3}(`{3,}|~{3,})[ \t]*$/.exec(line);
      if (close && close[1][0] === fence[0] && close[1].length >= fence.length) fence = null;
    } else {
      const fenceOpen = /^ {0,3}(`{3,}|~{3,})/.exec(line);
      if (fenceOpen) fence = fenceOpen[1];
      else if (/^:::[ \t]*$/.test(line)) {
        return {
          raw: src.slice(0, end),
          kind: (open[1] ?? '').toLowerCase(),
          arg: (open[2] ?? '').trim(),
          body: src.slice(open[0].length, pos).replace(/\n$/, ''),
        };
      }
    }
    if (nl === -1) break;
    pos = nl + 1;
  }
  return null;
}

/** Where the first « | » outside a code span is: it separates the title of a diagram step from its description. */
function stepCut(line) {
  if (line.startsWith('|')) return 0;
  let tick = 0; // length of the backtick run that opened the current code span
  for (let i = 0; i < line.length; i += 1) {
    if (line[i] === '`') {
      let n = 1;
      while (line[i + n] === '`') n += 1;
      if (tick === 0) tick = n;
      else if (n === tick) tick = 0;
      i += n - 1;
    } else if (tick === 0 && line.startsWith(' | ', i)) {
      return i;
    }
  }
  return -1;
}

// ---------------------------------------------------------------- components shared with templates

/** A status badge: mark + word, with the line style of the state as its border. */
export function statusBadge(status, { prefix = '' } = {}) {
  const def = STATUSES[status];
  if (!def) return `<span class="st st--unknown s-problem">${icon('m-hatch', 'ico--14')}${esc(status)}</span>`;
  const lead = prefix ? `<span class="st__k">${esc(prefix)}</span>` : '';
  return `<span class="st st--${status} ${def.state}" data-status="${status}">${icon(def.icon, 'ico--14')}${lead}<b>${def.word}</b></span>`;
}

/** The legend of statuses: every badge next to what a page with it is allowed to claim. */
export function statusLegend() {
  const rows = STATUS_NAMES.map((name) => {
    const def = STATUSES[name];
    return `<div class="legend__i"><dt>${statusBadge(name)}<code class="legend__c">${name}</code></dt><dd>${typo(esc(def.claim))}</dd></div>`;
  }).join('');
  return `<dl class="legend">${rows}</dl>`;
}

// ---------------------------------------------------------------- the renderer

/**
 * @typedef {object} RenderEnv
 * @property {(href: string) => { kind: 'page'|'missing'|'external'|'anchor'|'asset'|'broken', href?: string, reason?: string }} resolveLink
 * @property {(href: string) => { ok: boolean, href?: string, reason?: string }} resolveImage
 * @property {boolean} [numbered]   number the H2 sections (default true)
 * @property {string} [pageBuild]   Windows build named in the front matter, used by `::: verified`
 * @property {boolean} [dropLeadingH1]
 * @property {string[]} [reservedIds] ids the page shell uses itself; headings never take them
 */

/**
 * Render the body of one page.
 * @param {string} source Markdown without front matter
 * @param {RenderEnv} env
 */
export function renderMarkdown(source, env) {
  const ids = new IdRegistry(env.reservedIds ?? []);
  const problems = [];
  const links = [];
  const images = [];
  const toc = [];
  const callouts = [];
  const headings = [];
  const numbered = env.numbered !== false;
  let currentLine = 1;
  let lastDepth = 1;
  let calloutSeq = 0;
  let headingDepth = 0; // > 0 while the inline content of a heading is rendered

  // The top-level block being rendered: its source text and first line. A problem found inside it
  // (a link in the twelfth line of a paragraph, a cell in a table row) is located by finding its own
  // source text in the block, after the previous hit, so that the author is sent to the exact line.
  let block = null;
  let openTags = []; // allowed HTML tags opened by the author in the current block (see sanitizeHtml)
  const enterBlock = (token) => {
    currentLine = token.line ?? currentLine;
    block = { raw: String(token.raw ?? ''), line: currentLine, pos: 0 };
    openTags = [];
  };
  const lineOf = (raw, { advance = true } = {}) => {
    if (!block || !raw) return currentLine;
    let at = block.raw.indexOf(raw, block.pos);
    if (at === -1) at = block.raw.indexOf(raw);
    if (at === -1) return currentLine;
    if (advance) block.pos = at + raw.length;
    return block.line + (block.raw.slice(0, at).match(/\n/g) ?? []).length;
  };
  /** Inline content of a heading: inline code there gets no break points. */
  const headingInline = (list, parse) => {
    headingDepth += 1;
    try {
      return parse(list);
    } finally {
      headingDepth -= 1;
    }
  };

  const problem = (level, code, message, line = currentLine) => problems.push({ level, code, message, line });

  const noteHeading = (depth, text) => {
    if (depth > lastDepth + 1) {
      problem('error', 'heading-jump', `heading level jumps from H${lastDepth} to H${depth}: «${text}»`);
    }
    lastDepth = depth;
  };

  const headingId = (token, text) => {
    if (token.customId) return ids.explicit(token.customId);
    return ids.fromText(text);
  };

  const md = new Marked({ gfm: true, breaks: false });

  // ---------- extensions: callouts and inline status badges
  md.use({
    extensions: [
      {
        name: 'callout',
        level: 'block',
        start(src) {
          const m = /^:::/m.exec(src);
          return m ? m.index : undefined;
        },
        tokenizer(src) {
          const callout = readCallout(src);
          if (!callout) return undefined;
          const token = { type: 'callout', raw: callout.raw, kind: callout.kind, arg: callout.arg, tokens: [] };
          this.lexer.blockTokens(callout.body, token.tokens);
          return token;
        },
        renderer(token) {
          return renderCallout(this.parser, token);
        },
      },
      {
        name: 'statusBadge',
        level: 'inline',
        start(src) {
          const m = STATUS_INLINE_SEARCH.exec(src);
          return m ? m.index : undefined;
        },
        tokenizer(src) {
          const m = STATUS_INLINE_START.exec(src);
          if (!m) return undefined;
          return { type: 'statusBadge', raw: m[0], status: m[1] };
        },
        renderer(token) {
          return statusBadge(token.status);
        },
      },
    ],
  });

  function renderCallout(parser, token) {
    const line = lineOf(token.raw, { advance: false });
    const known = Object.hasOwn(CALLOUTS, token.kind);
    const kind = known ? token.kind : 'note';
    const def = CALLOUTS[kind];
    if (!known) {
      problem('error', 'callout-kind', `unknown callout kind «${token.kind || '(empty)'}»; allowed: ${Object.keys(CALLOUTS).join(', ')}`, line);
    }
    calloutSeq += 1;
    const id = ids.unique(`${kind}-${callouts.filter((c) => c.kind === kind).length + 1}`);
    const text = blockText(token.tokens);
    if (text === '') problem('error', 'callout-empty', `callout «${kind}» has no text`, line);

    let meta = token.arg;
    if (kind === 'verified') {
      const inArg = BUILD_PATTERN.exec(token.arg);
      const inBody = BUILD_PATTERN.exec(text);
      if (inArg) {
        meta = /сборк|build/i.test(token.arg) ? token.arg : token.arg.replace(inArg[0], `сборка ${inArg[0]}`);
      } else if (env.pageBuild) {
        meta = [`сборка ${env.pageBuild}`, token.arg].filter(Boolean).join(' · ');
      } else if (inBody) {
        meta = [`сборка ${inBody[0]}`, token.arg].filter(Boolean).join(' · ');
      } else {
        meta = ['сборка не названа', token.arg].filter(Boolean).join(' · ');
        problem('error', 'verified-without-build',
          'a «verified» callout must name the Windows build: write `::: verified 26200.9974` or set `build:` in the front matter', line);
      }
    }

    callouts.push({ kind, id, word: def.word });
    const metaHtml = meta ? `<span class="callout__meta">${typo(esc(meta))}</span>` : '';
    const body = parser.parse(token.tokens);
    return `<aside class="callout callout--${kind} ${def.state}" id="${id}" role="note" aria-label="${def.word}">` +
      `<p class="callout__t">${icon(def.icon)}<b>${def.word}</b>${metaHtml}</p>` +
      `<div class="callout__b">${body}</div></aside>\n`;
  }

  // ---------- fenced blocks that are diagrams, not code
  function parseSteps(text, blockName) {
    const steps = [];
    for (const raw of text.split('\n')) {
      const line = raw.trim();
      if (line === '') continue;
      // «Title | description»; a line that starts with the bar has no title. A bar inside `code` does not count.
      const cut = stepCut(line);
      const title = (cut === -1 ? line : line.slice(0, cut)).trim();
      const description = cut === -1 ? '' : line.slice(cut).replace(/^\s*\|\s*/, '').trim();
      if (title === '') {
        problem('error', 'block-line', `«${blockName}» block: a line has no title before « | »`, lineOf(raw));
        continue;
      }
      steps.push({ title, description });
    }
    if (steps.length === 0) problem('error', 'block-empty', `«${blockName}» block is empty`);
    return steps;
  }

  // Text of table cells and diagram steps sits in narrow columns: see `narrow` in typo().
  let narrowDepth = 0;
  const inNarrow = (render) => {
    narrowDepth += 1;
    try {
      return render();
    } finally {
      narrowDepth -= 1;
    }
  };
  const inline = (text) => inNarrow(() => md.parseInline(text));

  function renderFlow(text) {
    const steps = parseSteps(text, 'flow');
    const long = steps.length > 5 ? ' flow--long' : '';
    const items = steps.map((step, i) => {
      const arrow = i < steps.length - 1 ? icon('i-arrow-r', 'ico--20 flow__a') : '';
      const desc = step.description ? `<span class="flow__d">${inline(step.description)}</span>` : '';
      return `<li class="flow__step"><span class="flow__n" aria-hidden="true">${i + 1}</span>` +
        `<b class="flow__t">${inline(step.title)}</b>${desc}${arrow}</li>`;
    }).join('');
    return `<div class="flowbox"><ol class="flow flow--n${Math.min(steps.length, 6)}${long}">${items}</ol></div>\n`;
  }

  function renderLayers(text) {
    const steps = parseSteps(text, 'layers');
    const items = steps.map((step, i) => {
      const desc = step.description ? `<span class="layers__d">${inline(step.description)}</span>` : '';
      return `<li class="layers__l"><span class="layers__n" aria-hidden="true">${String(i + 1).padStart(2, '0')}</span>` +
        `<b class="layers__t">${inline(step.title)}</b>${desc}</li>`;
    }).join('');
    return `<div class="layersbox"><ol class="layers">${items}</ol></div>\n`;
  }

  function renderAnswers(text) {
    const steps = parseSteps(text, 'answers');
    if (steps.length !== 2) {
      problem('error', 'answers-count', `«answers» block must have exactly two lines, got ${steps.length}`);
    }
    const items = steps.slice(0, 2).map((step, i) => {
      const cls = i === 0 ? 'answer answer--what' : 'answer answer--how on-cobalt';
      const id = ids.fromText(inlineText(Lexer.lexInline(step.title)));
      return `<section class="${cls}" aria-labelledby="${id}"><p class="answer__n" aria-hidden="true">${i + 1}</p>` +
        `<h2 class="answer__t" id="${id}">${inline(step.title)}</h2>` +
        `<p class="answer__d">${inline(step.description)}</p></section>`;
    }).join('');
    lastDepth = 2;
    return `<div class="answers">${items}</div>\n`;
  }

  function renderCode(token) {
    const lang = firstWord(token.lang);
    if (lang === 'flow') return renderFlow(token.text);
    if (lang === 'layers') return renderLayers(token.text);
    if (lang === 'answers') return renderAnswers(token.text);
    if (lang === 'statuses') return statusLegend();

    const attrs = fenceAttributes(token.lang);
    const known = Object.hasOwn(CODE_LANGUAGES, lang);
    if (lang !== '' && !known) {
      problem('warning', 'code-language', `unknown code language «${lang}»: rendered without highlighting`);
    }
    const [grammar, label] = known ? CODE_LANGUAGES[lang] : ['plaintext', ''];
    const source = token.text.replace(/\n+$/, '');
    const highlighted = grammar === 'plaintext'
      ? escHtml(source)
      : hljs.highlight(source, { language: grammar, ignoreIllegals: true }).value;
    const marked = parseLineSet(attrs.hl);
    const lines = splitHighlightedLines(highlighted);
    const body = lines.map((line, i) => `<span class="${marked.has(i + 1) ? 'l hl' : 'l'}">${markControls(line)}</span>`).join('');

    const caption = [];
    if (label && lang !== 'plaintext' && lang !== 'text' && lang !== 'txt') caption.push(`<b>${esc(label)}</b>`);
    if (attrs.title) caption.push(`<span class="code__file">${esc(attrs.title)}</span>`);
    const cap = caption.length ? `<figcaption class="code__cap kicker">${caption.join('')}</figcaption>` : '';
    const numbered = lines.length >= 5 ? ' code--numbered' : '';
    const captionless = caption.length ? '' : ' code--bare';
    return `<figure class="code${numbered}${captionless}" data-lang="${esc(grammar)}">${cap}` +
      `<pre tabindex="0"><code>${body}</code></pre></figure>\n`;
  }

  // ---------- renderer overrides
  md.use({
    renderer: {
      code(token) {
        return renderCode(token);
      },

      heading(token) {
        // Top-level H2 never reaches this point: sections are assembled below.
        const text = inlineText(token.tokens);
        const depth = Math.max(2, token.depth);
        noteHeading(token.depth, text);
        if (token.depth === 1) {
          problem('error', 'h1-in-body', `H1 in the body («${text}»): the page title comes from the front matter, start sections with ##`);
        }
        const id = headingId(token, text);
        headings.push({ depth, text, id });
        if (depth === 3 && toc.length > 0 && token.topLevel) toc[toc.length - 1].children.push({ id, text });
        const html = headingInline(token.tokens, (list) => this.parser.parseInline(list));
        return `<h${depth} id="${id}">${html}<a class="anchor" href="#${id}" aria-label="Ссылка на этот заголовок">#</a></h${depth}>\n`;
      },

      html(token) {
        const { html, rejected } = sanitizeHtml(token, openTags);
        if (rejected) problem('error', 'raw-html', rawHtmlMessage(rejected), lineOf(token.raw));
        return html;
      },

      table(token) {
        const table = inNarrow(() => Renderer.prototype.table.call(this, token));
        const columns = token.header.length;
        const caption = token.header.map((c) => inlineText(c.tokens)).filter(Boolean).join(', ');
        return `<div class="tablebox" data-cols="${columns}" role="region" tabindex="0" aria-label="Таблица: ${esc(caption)}">${table}</div>\n`;
      },

      codespan(token) {
        const text = token.text; // raw, not escaped
        const colour = /^#(?:[0-9a-fA-F]{6})$/.exec(text);
        if (colour) {
          // A swatch drawn with an SVG presentation attribute: inline styles are forbidden by the page CSP.
          return `<code class="c c--colour"><svg class="sw" viewBox="0 0 12 12" aria-hidden="true" focusable="false">` +
            `<rect x=".5" y=".5" width="11" height="11" rx="2" fill="${colour[0]}"/></svg>${esc(colour[0])}</code>`;
        }
        return `<code class="c">${breakableCode(text, { breaks: headingDepth === 0 })}</code>`;
      },

      link(token) {
        const line = lineOf(token.raw);
        const text = this.parser.parseInline(token.tokens);
        const plain = inlineText(token.tokens);
        const target = env.resolveLink(token.href);
        // `href` stays as the author wrote it (the messages quote it); `resolved` is what the page links to.
        links.push({ ...target, href: token.href, resolved: target.href, text: plain, line });
        const title = token.title ? ` title="${esc(token.title)}"` : '';
        switch (target.kind) {
          case 'page':
          case 'asset':
          case 'anchor':
            return `<a href="${esc(target.href)}"${title}>${text}</a>`;
          case 'external':
            return `<a class="ext" href="${esc(target.href)}" rel="noopener noreferrer"${title}>${text}${icon('i-ext', 'ico--ext')}<span class="sr"> (внешний сайт)</span></a>`;
          case 'missing':
            return `<span class="notyet" title="страница ещё не написана">${text}<span class="sr"> (страница ещё не написана)</span></span>`;
          default:
            problem('error', 'broken-link', `broken link «${token.href}»: ${target.reason ?? 'target not found'}`, line);
            return `<span class="broken" title="ссылка никуда не ведёт">${text}</span>`;
        }
      },

      image(token) {
        const line = lineOf(token.raw);
        const target = env.resolveImage(token.href);
        images.push({ ...target, href: token.href, resolved: target.href, line });
        const alt = esc(token.text ?? '');
        if (!target.ok) {
          problem('error', 'image', `image «${token.href}»: ${target.reason ?? 'file not found'}`, line);
          return `<span class="broken" title="изображение не найдено">[нет изображения: ${alt}]</span>`;
        }
        if (alt === '') problem('warning', 'image-alt', `image «${token.href}» has no alternative text`, line);
        const title = token.title ? ` title="${esc(token.title)}"` : '';
        return `<img src="${esc(target.href)}" alt="${alt}"${title} loading="lazy" decoding="async">`;
      },

      paragraph(token) {
        // An indented «:::» line is not a callout: Markdown prints it as text. Say so instead of printing it silently.
        const indented = /(?:^|\n)([ \t]+:::[^\n]*)/.exec(token.raw ?? '');
        if (indented) {
          problem('error', 'callout-indented',
            `«${indented[1].trim()}» is printed as text: the lines of a callout start at the very beginning of the line`,
            lineOf(indented[1]));
        }
        const only = token.tokens.length === 1 ? token.tokens[0] : null;
        if (only && only.type === 'image') {
          const img = this.parser.parseInline(token.tokens);
          const caption = only.title ? `<figcaption>${typo(esc(only.title))}</figcaption>` : '';
          return `<figure class="fig">${img}${caption}</figure>\n`;
        }
        return `<p>${this.parser.parseInline(token.tokens)}</p>\n`;
      },

      text(token) {
        if (token.tokens && token.tokens.length) return this.parser.parseInline(token.tokens);
        // Always escaped: text after a rejected <script> or <pre> tag (marked marks it «escaped») is text too.
        return markControls(typo(escText(token.text), { tieEnd: true, narrow: narrowDepth > 0 }));
      },
    },
  });

  // ---------- lexing and sectioning
  const tokens = md.lexer(source);

  // `## Heading {#custom-id}`: take the id out of the visible text.
  const stripCustomIds = (list, topLevel) => {
    for (const token of list) {
      if (token.type === 'heading') {
        token.topLevel = topLevel;
        const m = /\s*\{#([A-Za-z][\w:.-]*)\}\s*$/.exec(token.text);
        if (m) {
          token.customId = m[1];
          token.text = token.text.slice(0, m.index);
          token.tokens = Lexer.lexInline(token.text);
        }
      } else if (token.type === 'callout' || token.type === 'blockquote') {
        stripCustomIds(token.tokens ?? [], false);
      } else if (token.type === 'list') {
        for (const item of token.items) stripCustomIds(item.tokens ?? [], false);
      }
    }
  };
  stripCustomIds(tokens, true);

  // Line of every top-level token, counted from the first line of the body.
  let lineCursor = 1;
  for (const token of tokens) {
    token.line = lineCursor;
    lineCursor += (token.raw.match(/\n/g) ?? []).length;
  }

  // A leading H1 repeats the title of the front matter: drop it instead of printing the title twice.
  let start = 0;
  let droppedTitle = null;
  while (start < tokens.length && tokens[start].type === 'space') start += 1;
  if (env.dropLeadingH1 && tokens[start] && tokens[start].type === 'heading' && tokens[start].depth === 1) {
    droppedTitle = inlineText(tokens[start].tokens);
    start += 1;
  }

  const parts = [];
  const searchBlocks = [{ id: '', heading: '', text: '' }];
  let sectionNo = 0;
  let open = null; // { id, number, headingHtml, tokens }
  let loose = [];

  const pushSearch = (blockTokens) => {
    const text = blockText(blockTokens);
    if (text === '') return;
    const block = searchBlocks[searchBlocks.length - 1];
    block.text = block.text ? `${block.text}\n${text}` : text;
  };

  const renderTokens = (list) => {
    let html = '';
    for (const token of list) {
      enterBlock(token);
      html += md.parser([token]);
      if (token.type !== 'heading') pushSearch([token]);
      else if (token.depth >= 3) {
        const text = inlineText(token.tokens);
        const last = headings[headings.length - 1];
        if (token.depth === 3 && last) {
          const parent = open ? `${open.plain} · ` : '';
          searchBlocks.push({ id: last.id, heading: `${parent}${text}`, text: '' });
        } else {
          pushSearch([{ type: 'paragraph', tokens: token.tokens }]);
        }
      }
    }
    return html;
  };

  const closeSection = () => {
    if (open) {
      const body = renderTokens(open.tokens);
      const num = open.number ? `<span class="sec__n" aria-hidden="true">${open.number}</span>` : '';
      parts.push(
        `<section class="sec${open.number ? '' : ' sec--plain'}" aria-labelledby="${open.id}">` +
        `<header class="sec__head">${num}<h2 id="${open.id}">${open.headingHtml}` +
        `<a class="anchor" href="#${open.id}" aria-label="Ссылка на этот раздел">#</a></h2></header>` +
        `<div class="sec__body prose">${body}</div></section>\n`,
      );
      open = null;
    } else if (loose.length) {
      const body = renderTokens(loose);
      if (body.trim() !== '') parts.push(`<div class="intro prose">${body}</div>\n`);
      loose = [];
    }
  };

  for (let i = start; i < tokens.length; i += 1) {
    const token = tokens[i];
    if (token.type === 'heading' && token.depth === 2) {
      closeSection();
      enterBlock(token);
      const text = inlineText(token.tokens);
      noteHeading(2, text);
      const id = headingId(token, text);
      sectionNo += 1;
      const number = numbered ? String(sectionNo).padStart(2, '0') : '';
      headings.push({ depth: 2, text, id });
      toc.push({ id, number, text, children: [] });
      searchBlocks.push({ id, heading: text, text: '' });
      const headingHtml = headingInline(token.tokens, (list) => md.Parser.parseInline(list, md.defaults));
      open = { id, number, plain: text, headingHtml, tokens: [] };
    } else if (open) {
      open.tokens.push(token);
    } else {
      loose.push(token);
    }
  }
  closeSection();

  for (const id of ids.duplicates) {
    problems.push({ level: 'error', code: 'duplicate-id', message: `id «${id}» is used more than once on the page`, line: 0 });
  }

  return {
    html: parts.join(''),
    toc,
    callouts,
    headings,
    ids,
    links,
    images,
    problems,
    droppedTitle,
    searchBlocks: searchBlocks.filter((b) => b.text !== '' || b.heading !== ''),
    plainText: searchBlocks.map((b) => b.text).join('\n'),
  };
}

const STATUS_INLINE_START = new RegExp(`^:(${STATUS_NAMES.join('|')}):`);
const STATUS_INLINE_SEARCH = new RegExp(`:(?:${STATUS_NAMES.join('|')}):`);

/**
 * Render a short inline string (a summary, a card text) with the same typography and the same rules for
 * HTML, code and control characters as the body. Problems (raw HTML) are pushed into `problems` when given.
 */
export function renderInline(text, problems = null) {
  const md = new Marked({ gfm: true });
  const openTags = [];
  md.use({
    renderer: {
      html(token) {
        const { html, rejected } = sanitizeHtml({ ...token, block: false }, openTags);
        if (rejected && problems) problems.push({ level: 'error', code: 'raw-html', message: rawHtmlMessage(rejected) });
        return html;
      },
      text(token) {
        if (token.tokens && token.tokens.length) return this.parser.parseInline(token.tokens);
        return markControls(typo(escText(token.text), { tieEnd: true }));
      },
      codespan(token) {
        return `<code class="c">${breakableCode(token.text)}</code>`;
      },
      // A summary is also the description of the page and a search entry: it carries no links and no images.
      link(token) {
        if (problems) problems.push({ level: 'warning', code: 'summary-link', message: `the link «${token.href}» in a short text is shown as plain text; link from the body of the page instead` });
        return this.parser.parseInline(token.tokens);
      },
      image(token) {
        if (problems) problems.push({ level: 'warning', code: 'summary-link', message: `the image «${token.href}» in a short text is not shown` });
        return markControls(escHtml(token.text ?? ''));
      },
    },
  });
  return md.parseInline(String(text ?? ''));
}
