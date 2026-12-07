// Front matter: a deliberately small subset of YAML, enough for page headers.
//
//   ---
//   title: "Заголовок страницы"
//   nav: Короткое имя
//   order: 3
//   status: planned
//   summary: Одно-два предложения. Двоеточия внутри значения допустимы: вот так.
//   updated: 2026-12-06
//   facts:
//     - "Источник: Win32k 463"
//   ---
//
// Supported: `key: scalar`, quoted scalars, block lists of scalars, inline lists `[a, b]`, `#` comment lines.
// Anything else is reported as a problem instead of being guessed at.

const OPEN = /^\uFEFF?---[ \t]*\r?\n/;

function unquote(raw) {
  const s = raw.trim();
  if (s.length >= 2) {
    const first = s[0];
    const last = s[s.length - 1];
    if (first === '"' && last === '"') {
      return s.slice(1, -1).replace(/\\(["\\nt])/g, (_, c) => (c === 'n' ? '\n' : c === 't' ? '\t' : c));
    }
    if (first === "'" && last === "'") return s.slice(1, -1).replace(/''/g, "'");
  }
  return s;
}

function splitInlineList(inner) {
  const items = [];
  let current = '';
  let quote = null;
  for (const ch of inner) {
    if (quote) {
      current += ch;
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
    } else if (ch === ',') {
      items.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  if (current.trim() !== '') items.push(current);
  return items.map(unquote).filter((item) => item !== '');
}

/**
 * @returns {{ data: Record<string, string | string[]>, lines?: Record<string, number>, body: string, bodyLine: number, hasFrontMatter: boolean, problems: { line: number, message: string }[] }}
 * `bodyLine` is the 1-based line of the source file on which the body starts; `lines` gives the line of every key.
 */
export function parseFrontMatter(source) {
  const text = String(source).replace(/\r\n?/g, '\n');
  const problems = [];
  const problem = (line, message) => problems.push({ line, message });
  const open = OPEN.exec(text);
  if (!open) {
    return { data: {}, body: text.replace(/^\uFEFF/, ''), bodyLine: 1, hasFrontMatter: false, problems };
  }

  const rest = text.slice(open[0].length);
  const close = /^---[ \t]*$/m.exec(rest);
  if (!close) {
    problem(1, 'front matter is opened with --- but never closed');
    return { data: {}, body: rest, bodyLine: 2, hasFrontMatter: false, problems };
  }

  const header = rest.slice(0, close.index);
  const body = rest.slice(close.index + close[0].length).replace(/^\n/, '');
  const bodyLine = 1 + header.split('\n').length + 1;

  const data = {};
  const lineOfKey = {};
  let listKey = null;
  const lines = header.split('\n');
  lines.forEach((line, i) => {
    const lineNo = i + 2;
    if (line.trim() === '' || /^\s*#/.test(line)) return;

    const item = /^\s+-\s+(.*)$/.exec(line) ?? /^-\s+(.*)$/.exec(line);
    if (item) {
      if (!listKey) {
        problem(lineNo, 'list item without a key above it');
        return;
      }
      data[listKey].push(unquote(item[1]));
      return;
    }

    const pair = /^([A-Za-z_][\w-]*)[ \t]*:(?:[ \t]+(.*))?$/.exec(line);
    if (!pair) {
      problem(lineNo, `expected "key: value", got "${line.trim().slice(0, 60)}"`);
      listKey = null;
      return;
    }

    const key = pair[1];
    const raw = (pair[2] ?? '').trim();
    if (Object.hasOwn(data, key)) problem(lineNo, `key "${key}" is given twice`);
    lineOfKey[key] = lineNo;

    if (raw === '') {
      data[key] = [];
      listKey = key;
    } else if (raw.startsWith('[') && raw.endsWith(']')) {
      data[key] = splitInlineList(raw.slice(1, -1));
      listKey = null;
    } else {
      data[key] = unquote(raw);
      listKey = null;
    }
  });

  // A key written as `key:` with nothing under it is an empty scalar, not an empty list.
  for (const [key, value] of Object.entries(data)) {
    if (Array.isArray(value) && value.length === 0) data[key] = '';
  }

  return { data, lines: lineOfKey, body, bodyLine, hasFrontMatter: true, problems };
}
