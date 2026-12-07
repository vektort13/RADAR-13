/* RADAR-13 documentation: the client script.
 *
 * A classic script, not a module: the site must work when a page is opened from disk (file://),
 * where module scripts and fetch() are blocked. Nothing here talks to the network.
 * Every string that comes from the search index is inserted as text, never as markup.
 *
 * Parts: landing on a deep link · navigation sheet · «on this page» tracking · copy buttons for code ·
 * search (Ctrl+K).
 */
(function () {
  'use strict';

  var doc = document;
  var html = doc.documentElement;
  var root = html.getAttribute('data-root') || '';
  html.classList.add('js');

  // ------------------------------------------------------------ landing on a deep link
  // The browser jumps to #anchor while the page is still being laid out: the fonts arrive afterwards and
  // move the text, so the heading would end up hundreds of pixels away. The jump is repeated, at once and
  // without animation, when the fonts are ready and when the page has loaded, unless the reader has started
  // to scroll. Smooth scrolling is switched on only after that, for links followed inside the page.
  (function landing() {
    function settle() { html.classList.add('is-settled'); }
    var hash = window.location.hash;
    var navigation = window.performance && performance.getEntriesByType ? performance.getEntriesByType('navigation')[0] : null;
    // On reload and on «back» the browser restores the reader's own position: leave it alone.
    var restored = navigation && (navigation.type === 'reload' || navigation.type === 'back_forward');
    var target = null;
    if (hash.length > 1 && !restored) {
      var id = hash.slice(1);
      try { id = decodeURIComponent(id); } catch (error) { /* keep the id as written */ }
      target = doc.getElementById(id);
    }
    var moved = false;
    function onIntent() { moved = true; }
    function land() {
      if (target && !moved) target.scrollIntoView({ block: 'start', behavior: 'instant' });
    }
    if (target) {
      ['wheel', 'touchstart', 'mousedown', 'keydown'].forEach(function (type) {
        window.addEventListener(type, onIntent, { passive: true, once: true });
      });
      land();
    }
    var fontsReady = doc.fonts && doc.fonts.ready ? doc.fonts.ready : Promise.resolve();
    var loaded = new Promise(function (resolve) {
      if (doc.readyState === 'complete') resolve(); else window.addEventListener('load', function () { resolve(); });
    });
    fontsReady.then(land);
    Promise.all([fontsReady, loaded]).then(function () {
      land();
      window.requestAnimationFrame(settle);
    });
  })();

  function $(selector, scope) { return (scope || doc).querySelector(selector); }
  function $all(selector, scope) { return Array.prototype.slice.call((scope || doc).querySelectorAll(selector)); }
  function el(tag, className, text) {
    var node = doc.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }
  function svgIcon(name, extra) {
    var ns = 'http://www.w3.org/2000/svg';
    var svg = doc.createElementNS(ns, 'svg');
    svg.setAttribute('class', 'ico' + (extra ? ' ' + extra : ''));
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    var use = doc.createElementNS(ns, 'use');
    use.setAttribute('href', '#' + name);
    svg.appendChild(use);
    return svg;
  }

  // ------------------------------------------------------------ navigation sheet (narrow screens)
  (function navigation() {
    var button = $('[data-nav-toggle]');
    var sidebar = $('#nav');
    if (!sidebar) return;

    // Bring the current page into view inside the navigation column without scrolling the page itself.
    var holder = $('.sidebar__in', sidebar);
    var active = $('.is-active', sidebar);
    // The column moves only when the current page would otherwise be out of sight, and only as far as needed.
    function revealActive() {
      if (!holder || !active || holder.scrollHeight <= holder.clientHeight) return;
      var top = active.getBoundingClientRect().top - holder.getBoundingClientRect().top + holder.scrollTop;
      var bottom = top + active.offsetHeight;
      if (bottom + 20 > holder.scrollTop + holder.clientHeight) holder.scrollTop = bottom + 20 - holder.clientHeight;
      else if (top - 20 < holder.scrollTop) holder.scrollTop = Math.max(0, top - 20);
    }
    revealActive();
    // The fonts arrive after this script has run and change the height of the entries: measure once more.
    if (doc.fonts && doc.fonts.ready) doc.fonts.ready.then(revealActive);

    if (!button) return;
    button.hidden = false;
    var veil = el('div', 'navveil');
    doc.body.appendChild(veil);

    function setOpen(open) {
      html.classList.toggle('nav-open', open);
      button.setAttribute('aria-expanded', open ? 'true' : 'false');
      if (open) {
        revealActive();
        var first = $('.is-active', sidebar) || $('a', sidebar);
        if (first) first.focus({ preventScroll: true });
      }
    }
    button.addEventListener('click', function () { setOpen(!html.classList.contains('nav-open')); });
    veil.addEventListener('click', function () { setOpen(false); });
    sidebar.addEventListener('click', function (event) {
      if (event.target.closest && event.target.closest('a')) setOpen(false);
    });
    doc.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && html.classList.contains('nav-open')) {
        setOpen(false);
        button.focus();
      }
    });
    window.addEventListener('resize', function () {
      if (window.innerWidth >= 1024 && html.classList.contains('nav-open')) setOpen(false);
    });
  })();

  // ------------------------------------------------------------ «on this page» folded under the title
  // After a jump the folded list has done its job: close it, so that it does not stay open at the top.
  $all('details.tocfold').forEach(function (fold) {
    fold.addEventListener('click', function (event) {
      if (event.target.closest && event.target.closest('a')) fold.open = false;
    });
  });

  // ------------------------------------------------------------ «on this page»: follow the scroll
  (function tracking() {
    var links = $all('.toc .toc__l a');
    if (!links.length) return;
    var targets = [];
    links.forEach(function (link) {
      var id = decodeURIComponent((link.getAttribute('href') || '').slice(1));
      var target = id ? doc.getElementById(id) : null;
      if (target) targets.push({ link: link, target: target });
    });
    if (!targets.length) return;

    var current = null;
    var scheduled = false;
    var column = $('.toc__in');

    /** A long list scrolls inside its own column: keep the current entry in sight. */
    function reveal(link) {
      if (!column || column.scrollHeight <= column.clientHeight) return;
      var box = column.getBoundingClientRect();
      var item = link.getBoundingClientRect();
      if (item.top < box.top + 48) column.scrollTop -= box.top + 48 - item.top;
      else if (item.bottom > box.bottom - 28) column.scrollTop += item.bottom - (box.bottom - 28);
    }

    function update() {
      scheduled = false;
      var line = 112; // under the top bar: a heading reached by a link stands at 76–92 px
      var found = targets[0];
      for (var i = 0; i < targets.length; i += 1) {
        if (targets[i].target.getBoundingClientRect().top <= line) found = targets[i];
        else break;
      }
      // At the very bottom the last heading may never reach the line.
      if (window.innerHeight + window.scrollY >= doc.body.scrollHeight - 4) found = targets[targets.length - 1];
      if (found === current) return;
      if (current) {
        current.link.classList.remove('is-here');
        current.link.removeAttribute('aria-current');
      }
      current = found;
      current.link.classList.add('is-here');
      current.link.setAttribute('aria-current', 'location');
      reveal(current.link);
    }
    function schedule() {
      if (scheduled) return;
      scheduled = true;
      window.requestAnimationFrame(update);
    }
    window.addEventListener('scroll', schedule, { passive: true });
    window.addEventListener('resize', schedule);
    // The fonts change the height of the text without a scroll event.
    if (doc.fonts && doc.fonts.ready) doc.fonts.ready.then(schedule);
    update();
  })();

  // ------------------------------------------------------------ copy buttons for code
  (function copyButtons() {
    function copyText(text) {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        return navigator.clipboard.writeText(text).catch(function () { return legacyCopy(text); });
      }
      return legacyCopy(text);
    }
    function legacyCopy(text) {
      return new Promise(function (resolve, reject) {
        var area = el('textarea', 'sr');
        area.value = text;
        area.setAttribute('readonly', '');
        doc.body.appendChild(area);
        area.select();
        var ok = false;
        try { ok = doc.execCommand('copy'); } catch (error) { ok = false; }
        doc.body.removeChild(area);
        if (ok) resolve(); else reject(new Error('copy failed'));
      });
    }

    $all('figure.code').forEach(function (figure) {
      var code = $('code', figure);
      if (!code) return;
      var button = el('button', 'code__copy');
      button.type = 'button';
      var label = el('span', '', 'Копировать');
      button.appendChild(svgIcon('i-copy', 'ico--14'));
      button.appendChild(label);
      var timer = 0;
      button.addEventListener('click', function () {
        var lines = $all('.l', code).map(function (line) { return line.textContent; });
        copyText(lines.join('\n')).then(
          function () { label.textContent = 'Скопировано'; },
          function () { label.textContent = 'Не удалось скопировать'; }
        ).then(function () {
          window.clearTimeout(timer);
          timer = window.setTimeout(function () { label.textContent = 'Копировать'; }, 1800);
        });
      });
      var caption = $('.code__cap', figure);
      if (caption) caption.appendChild(button);
      else figure.insertBefore(button, figure.firstChild);
    });
  })();

  // ------------------------------------------------------------ search
  (function search() {
    var openers = $all('[data-search-open]');
    openers.forEach(function (button) { button.hidden = false; });

    var dialog = null;
    var input = null;
    var results = null;
    var count = null;
    var index = null;        // prepared index
    var loading = false;
    var failed = false;
    var hits = [];           // <a> elements in display order
    var activeIndex = -1;
    // Latin letters, digits and the whole Cyrillic block make a word; everything else separates words.
    var SPLIT = new RegExp('[^0-9A-Za-z_\\u0400-\\u04FF]+');

    // Words that carry no meaning on their own. As a prefix «и» or «на» would match half of the words of
    // every page and mark the beginning of each of them, so they are left out of a query that has other words.
    var STOP = {};
    ('а в во и к ко с со о об обо у я но да не ни на по за из от до для при без над под про что как или же ли бы ' +
      'то это его ее их мы вы он она они оно все так уже a an the of to in on at and or is are for by with as')
      .split(' ').forEach(function (word) { STOP[word] = true; });

    /** Lower case, «ё» → «е». The length of the string does not change. */
    function fold(text) { return String(text).toLowerCase().replace(/ё/g, 'е'); }
    function words(text) { return fold(text).split(SPLIT).filter(Boolean); }
    /** The words of a query that are searched for, and the ones that were left out. */
    function queryWords(text) {
      var all = words(text);
      var long = all.filter(function (word) { return word.length > 1; });
      var meaningful = long.filter(function (word) { return !STOP[word]; });
      var used = meaningful.length ? meaningful : long; // a query of stop words only is still searched
      return { used: used, ignored: all.filter(function (word) { return used.indexOf(word) === -1; }) };
    }
    function plural(n, one, few, many) {
      var mod10 = n % 10;
      var mod100 = n % 100;
      if (mod10 === 1 && mod100 !== 11) return one;
      if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return few;
      return many;
    }
    /** « word1 word2»: a word starts with the query token if « token» is a substring. */
    function haystack(text) { return ' ' + words(text).join(' '); }

    function prepare(raw) {
      return raw.pages.map(function (page, order) {
        return {
          url: page.u, title: page.t, section: page.s, number: page.n, order: order, source: page.o ? 1 : 0,
          titleHay: haystack(page.t + ' ' + page.s),
          blocks: page.b.map(function (block) {
            return { id: block[0], heading: block[1], text: block[2], headingHay: haystack(block[1]), textHay: haystack(block[2]) };
          })
        };
      });
    }

    function loadIndex(done) {
      if (index || failed) { done(); return; }
      if (window.R13_SEARCH_INDEX) { index = prepare(window.R13_SEARCH_INDEX); done(); return; }
      if (loading) return;
      loading = true;
      var script = doc.createElement('script');
      script.src = root + 'assets/js/search-index.js';
      script.onload = function () {
        loading = false;
        if (window.R13_SEARCH_INDEX) index = prepare(window.R13_SEARCH_INDEX); else failed = true;
        done();
      };
      script.onerror = function () { loading = false; failed = true; done(); };
      doc.head.appendChild(script);
    }

    function run(query) {
      var parsed = queryWords(query);
      var tokens = parsed.used;
      if (!tokens.length) return { tokens: tokens, ignored: parsed.ignored, pages: [] };
      var needles = tokens.map(function (t) { return ' ' + t; });
      var found = [];

      index.forEach(function (page) {
        var inTitle = needles.map(function (n) { return page.titleHay.indexOf(n) !== -1; });
        var titleScore = inTitle.filter(Boolean).length;
        var blocks = [];
        page.blocks.forEach(function (block, position) {
          var score = 0;
          var own = 0;
          for (var i = 0; i < needles.length; i += 1) {
            var inHeading = block.headingHay.indexOf(needles[i]) !== -1;
            var inText = block.textHay.indexOf(needles[i]) !== -1;
            if (!inHeading && !inText && !inTitle[i]) return; // every word of the query must be found
            if (inHeading) { score += 6; own += 1; }
            if (inText) { score += 2; own += 1; }
            if (block.textHay.indexOf(needles[i] + ' ') !== -1) score += 1; // the whole word, not only its beginning
          }
          // A block that matches through the page title alone is shown only as the page itself.
          if (own === 0 && position !== 0) return;
          blocks.push({ block: block, score: score, position: position });
        });
        if (!blocks.length) return;
        blocks.sort(function (a, b) { return b.score - a.score || a.position - b.position; });
        found.push({ page: page, blocks: blocks.slice(0, 4), more: Math.max(0, blocks.length - 4), score: blocks[0].score + titleScore * 10 });
      });

      // The documentation first, the source specifications after it: they are not a description of the program.
      found.sort(function (a, b) { return a.page.source - b.page.source || b.score - a.score || a.page.order - b.page.order; });
      return { tokens: tokens, ignored: parsed.ignored, pages: found.slice(0, 12), total: found.length };
    }

    /** A piece of text around the first match, with the matched beginnings of words marked. */
    function snippet(text, tokens) {
      var holder = el('span', 'sres__x');
      if (!text) return null;
      var folded = fold(text);
      if (folded.length !== text.length) { holder.textContent = text.slice(0, 160); return holder; }
      var pattern = new RegExp('(^|[^0-9a-z_\\u0400-\\u04FF])(' + tokens.map(function (t) {
        return t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      }).join('|') + ')', 'g');
      var first = pattern.exec(folded);
      var start = 0;
      if (first) {
        start = Math.max(0, first.index - 56);
        if (start > 0) {
          var space = text.indexOf(' ', start);
          if (space !== -1 && space < first.index) start = space + 1;
        }
      }
      var end = Math.min(text.length, start + 170);
      if (end < text.length) {
        var lastSpace = text.lastIndexOf(' ', end);
        if (lastSpace > start + 80) end = lastSpace;
      }
      var piece = text.slice(start, end).replace(/\n/g, ' ');
      var pieceFolded = folded.slice(start, end);
      if (start > 0) holder.appendChild(doc.createTextNode('… '));
      pattern.lastIndex = 0;
      var cursor = 0;
      var match;
      while ((match = pattern.exec(pieceFolded)) !== null) {
        var from = match.index + match[1].length;
        var to = from + match[2].length;
        if (from > cursor) holder.appendChild(doc.createTextNode(piece.slice(cursor, from)));
        holder.appendChild(el('mark', '', piece.slice(from, to)));
        cursor = to;
        if (match[0].length === 0) pattern.lastIndex += 1;
      }
      if (cursor < piece.length) holder.appendChild(doc.createTextNode(piece.slice(cursor)));
      if (end < text.length) holder.appendChild(doc.createTextNode(' …'));
      return holder;
    }

    function setActive(next, scroll) {
      if (hits[activeIndex]) {
        hits[activeIndex].classList.remove('is-active');
        hits[activeIndex].setAttribute('aria-selected', 'false');
      }
      activeIndex = next;
      if (hits[activeIndex]) {
        hits[activeIndex].classList.add('is-active');
        hits[activeIndex].setAttribute('aria-selected', 'true');
        input.setAttribute('aria-activedescendant', hits[activeIndex].id);
        if (scroll) hits[activeIndex].scrollIntoView({ block: 'nearest' });
      } else {
        input.removeAttribute('aria-activedescendant');
      }
    }

    function message(parts) {
      var box = el('p', 'sdlg__empty');
      parts.forEach(function (part) {
        if (typeof part === 'string') box.appendChild(doc.createTextNode(part));
        else box.appendChild(el('b', '', part.b));
      });
      return box;
    }

    function render() {
      var query = input.value;
      results.textContent = '';
      hits = [];
      activeIndex = -1;
      input.removeAttribute('aria-activedescendant');

      if (failed) {
        results.appendChild(message(['Не удалось прочитать индекс поиска. Пересоберите сайт: ', { b: 'npm run docs' }, '.']));
        count.textContent = '';
        return;
      }
      if (!index) {
        results.appendChild(message(['Читаю индекс…']));
        count.textContent = '';
        return;
      }
      var outcome = run(query);
      if (!outcome.tokens.length) {
        var short = outcome.ignored.length ? 'Нужно хотя бы две буквы. ' : '';
        results.appendChild(message([short + 'Введите слово или его начало: ', { b: 'буф' }, ' найдёт «буфер» и «буфера», ', { b: 'etw' }, ' — все страницы об ETW. Буквы «е» и «ё» не различаются.']));
        count.textContent = '';
        return;
      }
      if (!outcome.pages.length) {
        results.appendChild(message(['По запросу ', { b: '«' + query.trim() + '»' }, ' ничего не найдено. Поиск идёт по началу слов и требует, чтобы на странице нашлись все слова запроса.']));
        count.textContent = 'Ничего не найдено';
        return;
      }

      outcome.pages.forEach(function (entry) {
        var group = el('div', 'sres');
        var head = el('div', 'sres__page');
        head.appendChild(el('span', 'sres__n', entry.page.number));
        head.appendChild(el('span', 'sres__t', entry.page.title));
        head.appendChild(el('span', 'sres__s', entry.page.section));
        group.appendChild(head);
        entry.blocks.forEach(function (item) {
          var link = el('a', 'sres__hit');
          link.href = root + entry.page.url + (item.block.id ? '#' + encodeURIComponent(item.block.id) : '');
          link.id = 'sres-' + hits.length;
          link.setAttribute('role', 'option');
          link.setAttribute('aria-selected', 'false');
          link.appendChild(el('span', 'sres__h', item.block.heading || 'Начало страницы'));
          var piece = snippet(item.block.text, outcome.tokens);
          if (piece) link.appendChild(piece);
          link.addEventListener('click', function () { dialog.close(); });
          link.addEventListener('mousemove', function () {
            var position = hits.indexOf(link);
            if (position !== activeIndex) setActive(position, false);
          });
          hits.push(link);
          group.appendChild(link);
        });
        if (entry.more > 0) {
          group.appendChild(el('p', 'sres__more', 'и ещё ' + entry.more + ' ' + plural(entry.more, 'место', 'места', 'мест') + ' на этой странице'));
        }
        results.appendChild(group);
      });

      var pagesWord = outcome.total % 10 === 1 && outcome.total % 100 !== 11 ? 'странице'
        : 'страницах';
      var ignored = outcome.ignored.length
        ? ' · без ' + (outcome.ignored.length === 1 ? 'слова ' : 'слов ') + outcome.ignored.map(function (word) { return '«' + word + '»'; }).join(', ')
        : '';
      count.textContent = 'Найдено на ' + outcome.total + ' ' + pagesWord + (outcome.total > outcome.pages.length ? ', показаны первые ' + outcome.pages.length : '') + ignored;
      setActive(0, false);
      results.scrollTop = 0;
    }

    function build() {
      dialog = el('dialog', 'sdlg');
      dialog.setAttribute('aria-label', 'Поиск по документации');

      var bar = el('div', 'sdlg__bar');
      bar.appendChild(svgIcon('i-search', 'ico--20'));
      input = el('input', 'sdlg__in');
      input.type = 'search';
      input.placeholder = 'Поиск по документации';
      input.autocomplete = 'off';
      input.spellcheck = false;
      input.setAttribute('aria-label', 'Поиск по документации');
      input.setAttribute('role', 'combobox');
      input.setAttribute('aria-expanded', 'true');
      input.setAttribute('aria-controls', 'sdlg-results');
      input.setAttribute('aria-autocomplete', 'list');
      bar.appendChild(input);
      var close = el('button', 'sdlg__close');
      close.type = 'button';
      close.appendChild(doc.createTextNode('Закрыть'));
      close.appendChild(el('kbd', '', 'Esc'));
      close.addEventListener('click', function () { dialog.close(); });
      bar.appendChild(close);

      results = el('div', 'sdlg__res');
      results.id = 'sdlg-results';
      results.setAttribute('role', 'listbox');
      results.setAttribute('aria-label', 'Найденное');

      var foot = el('div', 'sdlg__foot kicker');
      [['↑ ↓', 'выбрать'], ['Enter', 'открыть'], ['Esc', 'закрыть']].forEach(function (pair) {
        var item = el('span');
        item.appendChild(el('kbd', '', pair[0]));
        item.appendChild(doc.createTextNode(pair[1]));
        foot.appendChild(item);
      });
      count = el('span', 'sdlg__count');
      count.setAttribute('aria-live', 'polite');
      foot.appendChild(count);

      dialog.appendChild(bar);
      dialog.appendChild(results);
      dialog.appendChild(foot);
      doc.body.appendChild(dialog);

      input.addEventListener('input', render);
      input.addEventListener('keydown', function (event) {
        if (event.key === 'ArrowDown') {
          event.preventDefault();
          if (hits.length) setActive((activeIndex + 1) % hits.length, true);
        } else if (event.key === 'ArrowUp') {
          event.preventDefault();
          if (hits.length) setActive((activeIndex - 1 + hits.length) % hits.length, true);
        } else if (event.key === 'Enter') {
          if (hits[activeIndex]) {
            event.preventDefault();
            hits[activeIndex].click();
          }
        }
      });
      // A click on the haze around the sheet closes it.
      dialog.addEventListener('click', function (event) {
        if (event.target !== dialog) return;
        var box = dialog.getBoundingClientRect();
        var inside = event.clientX >= box.left && event.clientX <= box.right && event.clientY >= box.top && event.clientY <= box.bottom;
        if (!inside) dialog.close();
      });
    }

    function open() {
      if (!dialog) build();
      if (dialog.open) { input.select(); return; }
      if (typeof dialog.showModal === 'function') dialog.showModal(); else dialog.setAttribute('open', '');
      input.focus();
      input.select();
      render();
      loadIndex(render);
    }

    openers.forEach(function (button) { button.addEventListener('click', open); });
    doc.addEventListener('keydown', function (event) {
      var key = event.key ? event.key.toLowerCase() : '';
      // Ctrl+K on any layout: the physical key is checked as well, so it works with the Russian layout switched on.
      if ((event.ctrlKey || event.metaKey) && !event.altKey && (key === 'k' || event.code === 'KeyK')) {
        event.preventDefault();
        if (dialog && dialog.open) dialog.close(); else open();
        return;
      }
      if (key === '/' && !event.ctrlKey && !event.metaKey && !event.altKey) {
        var target = event.target;
        var typing = target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.isContentEditable);
        if (!typing) { event.preventDefault(); open(); }
      }
    });

    // For tests and for the screenshot tool: open the search with a query.
    window.R13Docs = { openSearch: function (query) { open(); if (query !== undefined) { input.value = query; render(); } } };
  })();
})();
