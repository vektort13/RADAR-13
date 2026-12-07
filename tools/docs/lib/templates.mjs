// Page templates: the shell (spine, top bar, navigation), the article page and the home page.
// Everything here is plain string building; no inline styles and no inline scripts are emitted,
// because the Content-Security-Policy of the site forbids both.

import path from 'node:path';

import { icon, sprite, ICON_NAMES } from './icons.mjs';
import { esc, typo, renderInline, statusBadge } from './markdown.mjs';
import { STATUSES, CALLOUTS } from './statuses.mjs';

const NBSP = String.fromCharCode(0xA0);
const MONTHS = ['января', 'февраля', 'марта', 'апреля', 'мая', 'июня', 'июля', 'августа', 'сентября', 'октября', 'ноября', 'декабря'];

const CARDS_ID = 'razdely-dokumentatsii';

/**
 * Ids the page shell uses itself (the sprite, the landmarks, the search sheet built by docs.js,
 * the section cards of the home page). The Markdown renderer keeps headings away from them.
 */
export function templateIds(site, page) {
  const ids = ['article', 'nav', 'sdlg-results', ...ICON_NAMES];
  if (page.isHome) {
    ids.push(CARDS_ID);
    for (const section of site.shownSections) if (!section.home) ids.push(`card-${section.id}`);
  }
  return ids;
}

/** 2026-12-06 → «6 декабря 2026». Anything else is returned as written. */
export function formatDate(iso) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(iso));
  if (!m || Number(m[2]) < 1 || Number(m[2]) > 12) return String(iso ?? '');
  return `${Number(m[3])}${NBSP}${MONTHS[Number(m[2]) - 1]} ${m[1]}`;
}

function plural(n, one, few, many) {
  const mod10 = n % 10;
  const mod100 = n % 100;
  if (mod10 === 1 && mod100 !== 11) return one;
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return few;
  return many;
}

function rootOf(page) {
  const depth = page.out.split('/').length - 1;
  return depth === 0 ? '' : '../'.repeat(depth);
}

function href(page, targetOut) {
  const rel = path.posix.relative(path.posix.dirname(page.out), targetOut);
  return rel === '' ? path.posix.basename(targetOut) : rel;
}

/** «RADAR-13» with the numeral set apart, as on the spine. */
function wordmark(name) {
  const m = /^(.*?)(-\d+)$/.exec(name);
  return m ? `${esc(m[1])}<b>${esc(m[2])}</b>` : esc(name);
}

/** «Решение 1. Rust для…» → a light pre-title and the title proper. */
function splitTitle(title) {
  const m = /^([^.:]{2,22}[.:])\s+(\S.{7,})$/u.exec(title);
  if (!m) return { pre: '', main: title };
  return { pre: m[1], main: m[2] };
}

// ---------------------------------------------------------------- shell

function renderHead(site, page, csp) {
  const root = rootOf(page);
  const title = page.isHome ? `${site.name} — ${site.subtitle.toLowerCase()}` : `${page.title} — ${site.name}`;
  const description = page.summary ? `<meta name="description" content="${esc(page.summary)}">\n` : '';
  return `<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${esc(csp)}">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="only light">
<title>${esc(title)}</title>
${description}<link rel="stylesheet" href="${root}assets/styles/tokens.css">
<link rel="stylesheet" href="${root}assets/styles/base.css">
<link rel="stylesheet" href="${root}assets/styles/docs.css">
<script src="${root}assets/js/docs.js" defer></script>`;
}

function renderSpine(site, page) {
  const meta = site.spineMeta ? `<span class="spine__meta">${esc(site.spineMeta)}</span>` : '';
  const version = site.version ? ` · ${esc(site.version)}` : '';
  return `<aside class="spine on-peony" aria-label="${esc(site.name)}">
  <div class="spine__rot">
    <a class="spine__word" href="${href(page, 'index.html')}" aria-label="${esc(site.name)}: на первую страницу документации">${wordmark(site.name)}</a>
    ${meta}
    <span class="spine__ver">${esc(site.subtitle)}${version}</span>
  </div>
</aside>`;
}

function renderTopbar(site, page) {
  const version = site.version ? `<span class="ver" title="Версия программы, которую описывает документация">${esc(site.version)}</span>` : '';
  return `<header class="topbar">
  <button class="navbtn" type="button" hidden data-nav-toggle aria-controls="nav" aria-expanded="false">${icon('i-menu', 'ico--18')}<span>Содержание</span></button>
  <a class="brand" href="${href(page, 'index.html')}"><span class="brand__word">${wordmark(site.name)}</span><span class="brand__sub">${esc(site.subtitle)}</span></a>
  ${version}
  <button class="search" type="button" hidden data-search-open aria-haspopup="dialog">${icon('i-search')}<span>Поиск по документации</span><kbd>Ctrl K</kbd></button>
</header>`;
}

function renderSidebar(site, page) {
  const groups = site.shownSections.map((section) => {
    if (section.home) {
      const home = section.pages[0];
      const current = home === page ? ' is-active" aria-current="page' : '';
      return `<div class="navg navg--home"><a class="navg__t${current}" href="${href(page, home.out)}"><span>0</span>${esc(section.title)}</a></div>`;
    }
    const items = section.pages.map((p) => {
      const current = p === page ? ' is-active" aria-current="page' : '';
      return `<li><a class="navi${current}" href="${href(page, p.out)}"><span>${p.number}</span>${esc(p.navShort)}</a></li>`;
    }).join('\n        ');
    const here = page.section === section ? ' is-here' : '';
    return `<div class="navg${here}">
      <a class="navg__t" href="${href(page, section.pages[0].out)}"><span>${section.number}</span>${esc(section.title)}</a>
      <ul>
        ${items}
      </ul>
    </div>`;
  }).join('\n    ');

  const note = site.sidebarNote ? `<p class="sidebar__note">${typo(esc(site.sidebarNote))}</p>` : '';
  return `<nav class="sidebar" id="nav" aria-label="Содержание документации">
  <div class="sidebar__in">
    ${groups}
    <p class="sidebar__13" aria-hidden="true">13</p>
    ${note}
  </div>
</nav>`;
}

function renderColophon(site, page) {
  const status = STATUSES[page.status];
  const rows = [];
  if (status) rows.push(`<div><dt>Статус «${status.word}»</dt><dd>${typo(esc(status.claim))}</dd></div>`);
  rows.push(`<div><dt>Файл</dt><dd><code>${esc(page.label)}</code></dd></div>`);
  if (page.updated) rows.push(`<div><dt>Обновлено</dt><dd>${esc(formatDate(page.updated))}</dd></div>`);
  return `<footer class="colophon">
        <dl class="colophon__meta">${rows.join('')}</dl>
        <p class="colophon__line kicker"><span>${esc(site.name)} · ${esc(site.subtitle.toLowerCase())}${site.version ? ` ${esc(site.version)}` : ''}</span><span>Сайт не обращается к сети</span></p>
      </footer>`;
}

function renderPager(page) {
  if (!page.prev && !page.next) return '';
  const prev = page.prev
    ? `<a class="pager__prev" href="${href(page, page.prev.out)}"><span class="kicker">${icon('i-arrow-l', 'ico--14')}Назад · ${page.prev.number}</span><b>${typo(esc(page.prev.navShort))}</b></a>`
    : '<span class="pager__none"></span>';
  const next = page.next
    ? `<a class="pager__next on-cobalt" href="${href(page, page.next.out)}"><span class="kicker">Дальше · ${page.next.number}${icon('i-arrow-r', 'ico--14')}</span><b>${typo(esc(page.next.navShort))}</b></a>`
    : '<span class="pager__none"></span>';
  return `<nav class="pager" aria-label="Соседние страницы">${prev}${next}</nav>`;
}

function renderBadges(page) {
  const items = [];
  if (page.external) {
    items.push(`<li><span class="badge">${icon('i-source', 'ico--14')}Исходное задание, <b>не описание программы</b></span></li>`);
  } else if (page.status) {
    const claim = STATUSES[page.status] ? ` title="${esc(STATUSES[page.status].claim)}"` : '';
    items.push(`<li${claim}>${statusBadge(page.status, { prefix: 'Статус:' })}</li>`);
  }
  if (page.build) items.push(`<li><span class="badge">${icon('i-windows', 'ico--14')}Сборка Windows <b>${esc(page.build)}</b></span></li>`);
  for (const fact of page.facts) {
    const cut = fact.indexOf(':');
    const label = cut === -1 ? '' : fact.slice(0, cut + 1);
    const value = cut === -1 ? fact : fact.slice(cut + 1).trim();
    items.push(`<li><span class="badge">${label ? `${esc(label)} ` : ''}<b>${esc(value)}</b></span></li>`);
  }
  if (page.updated) items.push(`<li><span class="badge">${icon('i-calendar', 'ico--14')}Обновлено <b>${esc(formatDate(page.updated))}</b></span></li>`);
  return items.length ? `<ul class="badges" aria-label="Сведения о странице">${items.join('')}</ul>` : '';
}

/** The sections of a page and the callouts on it, as two lists shared by the side column and the folded block. */
function tocParts(page) {
  const { toc } = page.render;
  const list = toc.map((entry) => {
    const num = entry.number ? `<span>${entry.number}</span>` : '<span></span>';
    const sub = entry.children.length
      ? `<ol>${entry.children.map((c) => `<li><a class="toc__sub" href="#${c.id}">${typo(esc(c.text))}</a></li>`).join('')}</ol>`
      : '';
    return `<li><a href="#${entry.id}">${num}${typo(esc(entry.text))}</a>${sub}</li>`;
  }).join('');

  const kinds = [];
  for (const [kind, def] of Object.entries(CALLOUTS)) {
    const found = page.render.callouts.filter((c) => c.kind === kind);
    if (found.length === 0) continue;
    const count = found.length > 1 ? `<b>${found.length}</b>` : '';
    kinds.push(`<li class="${def.state}"><a href="#${found[0].id}">${icon(def.icon, 'ico--14')}${def.word}${count}</a></li>`);
  }
  return { sections: toc.length, list: toc.length ? `<ol class="toc__l">${list}</ol>` : '', marks: kinds.length ? `<ul class="toc__marks">${kinds.join('')}</ul>` : '' };
}

function renderToc(page) {
  const { list, marks } = tocParts(page);
  if (!list && !marks) return '';
  return `<aside class="toc" aria-label="На этой странице">
      <div class="toc__in">
        ${list ? `<p class="toc__t kicker">На этой странице</p>${list}` : ''}
        ${marks ? `<p class="toc__t toc__t--marks kicker">Отметки</p>${marks}` : ''}
      </div>
    </aside>`;
}

/**
 * The same contents, folded under the title, for screens where the side column does not fit (below 1280 px).
 * A <details> element: it opens and closes without a script. CSS shows either this block or the side column.
 */
function renderTocFold(page) {
  const { sections, list, marks } = tocParts(page);
  if (sections < 3) return '';
  const count = `${sections} ${plural(sections, 'раздел', 'раздела', 'разделов')}`;
  return `<details class="tocfold">
        <summary class="tocfold__s"><span class="kicker">На этой странице</span><span class="tocfold__n">${count}</span>${icon('i-chevron', 'ico--14 tocfold__i')}</summary>
        <nav class="tocfold__b" aria-label="На этой странице">
          ${list}
          ${marks ? `<p class="toc__t toc__t--marks kicker">Отметки</p>${marks}` : ''}
        </nav>
      </details>`;
}

// ---------------------------------------------------------------- article page

function renderArticle(site, page) {
  const section = page.section;
  const crumbs = [`<a href="${href(page, 'index.html')}">${esc(site.subtitle)}</a>`];
  if (section && !section.home) {
    const first = section.pages[0];
    if (first === page) crumbs.push(`<span>${esc(section.title)}</span>`);
    else crumbs.push(`<a href="${href(page, first.out)}">${esc(section.title)}</a>`);
  }
  crumbs.push(`<span aria-current="page">${esc(page.nav)}</span>`);

  const { pre, main } = splitTitle(page.title);
  const long = main.length > 44 ? ' hero--long' : main.length > 26 ? ' hero--mid' : '';
  const h1 = pre
    ? `<h1><span class="hero__pre">${typo(esc(pre))}</span> ${typo(esc(main))}</h1>`
    : `<h1>${typo(esc(main))}</h1>`;
  const lead = page.summary ? `<p class="lead">${renderInline(page.summary)}</p>` : '';
  const numberSize = page.number.length > 3 ? ' hero__num--long' : '';
  const number = page.number ? `<p class="hero__num${numberSize}" aria-hidden="true">${esc(page.number)}</p>` : '';
  const banner = section && section.banner && page.external
    ? `<aside class="callout callout--source" role="note" aria-label="Исходное задание"><p class="callout__t">${icon('i-source')}<b>Исходное задание</b></p><div class="callout__b"><p>${renderInline(section.banner)}</p></div></aside>`
    : '';
  const toc = renderToc(page);
  const fold = renderTocFold(page);

  return `<main class="main${toc ? '' : ' main--solo'}" id="article">
  <header class="hero${long}">
    <div class="hero__in">
      <nav class="crumbs kicker" aria-label="Путь">${crumbs.join('<span class="sep" aria-hidden="true">/</span>')}</nav>
      ${h1}
      ${lead}
      ${renderBadges(page)}
    </div>
    ${number}
  </header>
  <div class="cols${toc ? '' : ' cols--solo'}">
    <article class="body${page.numbered ? '' : ' body--plain'}">
      ${fold}
      ${banner}
      ${page.render.html}
      ${renderPager(page)}
      ${renderColophon(site, page)}
    </article>
    ${toc}
  </div>
</main>`;
}

// ---------------------------------------------------------------- home page

function renderCards(site, page) {
  const cards = site.shownSections.filter((s) => !s.home).map((section) => {
    const count = section.pages.length;
    const shown = section.pages.slice(0, 5);
    const rest = count - shown.length;
    const items = shown.map((p) => `<li><a href="${href(page, p.out)}"><span>${p.number}</span>${typo(esc(p.navShort))}</a></li>`).join('');
    const more = rest > 0 ? `<li class="card__more">и ещё ${rest}</li>` : '';
    const summary = section.summary ? `<p class="card__d">${renderInline(section.summary)}</p>` : '';
    return `<section class="card" aria-labelledby="card-${esc(section.id)}">
          <p class="card__n kicker"><b>${section.number}</b><span>${count} ${plural(count, 'страница', 'страницы', 'страниц')}</span></p>
          <h3 class="card__t" id="card-${esc(section.id)}"><a href="${href(page, section.pages[0].out)}">${esc(section.title)}</a></h3>
          ${summary}
          <ul class="card__l">${items}${more}</ul>
        </section>`;
  }).join('\n        ');

  const next = String(page.render.toc.length + 1).padStart(2, '0');
  return `<section class="sec sec--cards" aria-labelledby="${CARDS_ID}">
        <header class="sec__head"><span class="sec__n" aria-hidden="true">${next}</span><h2 id="${CARDS_ID}">Разделы документации</h2></header>
        <div class="cards">
        ${cards}
        </div>
      </section>`;
}

function renderHome(site, page) {
  const lead = page.summary ? `<p class="lead">${renderInline(page.summary)}</p>` : '';
  const version = site.version ? ` · версия ${esc(site.version)}` : '';
  return `<main class="main main--home" id="article">
  <header class="homehero">
    <p class="homehero__k kicker">${esc(site.subtitle)}${version}</p>
    <h1 class="homehero__t">${wordmark(page.title)}</h1>
    ${lead}
    ${renderBadges(page)}
  </header>
  <article class="body body--home">
    ${page.render.html}
    ${renderCards(site, page)}
    ${renderColophon(site, page)}
  </article>
</main>`;
}

// ---------------------------------------------------------------- entry point

export function renderPage(site, page, { csp }) {
  const root = rootOf(page);
  const main = page.isHome ? renderHome(site, page) : renderArticle(site, page);
  return `<!doctype html>
<html lang="ru" data-root="${root}">
<head>
${renderHead(site, page, csp)}
</head>
<body class="docs${page.isHome ? ' docs--home' : ''}">
${sprite()}
<a class="skip" href="#article">К тексту страницы</a>
${renderSpine(site, page)}
${renderTopbar(site, page)}
${renderSidebar(site, page)}
${main}
</body>
</html>
`;
}
