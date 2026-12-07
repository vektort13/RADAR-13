// RADAR-13 · formatting: time, numbers, plural categories, paths and
// hostile-string handling. Pure: no DOM, no I/O, importable under Node.
//
// "Hostile strings" are every string that arrives from outside the product:
// file names, paths, signer subjects, module names, remote host names, reason
// codes. Rules (docs/src/properties/design-system.md, «Чужие строки»):
//   1. they are shown as text, never as markup (see dom.js);
//   2. control characters, direction overrides, zero-width and other invisible
//      characters are SHOWN as their code point, e.g. [U+202E], not executed;
//   3. long paths are cut in the middle, keeping the start of the path and
//      the whole file name;
//   4. they are set in the monospace face, and letters of another alphabet
//      inside a word are marked (look-alike substitution).

// ---------------------------------------------------------------- hostile strings

// Invisible, formatting, control, private-use, unassigned and surrogate code
// points, line/paragraph separators, variation selectors, every space that is
// not U+0020, and the letters and marks that render as nothing at all:
// U+034F COMBINING GRAPHEME JOINER, U+115F/U+1160 and U+3164/U+FFA0 HANGUL
// FILLERS, U+2800 BRAILLE PATTERN BLANK.
const HOSTILE_CHAR = /[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Cs}\p{Zl}\p{Zp}\u{FE00}-\u{FE0F}\u{E0100}-\u{E01EF}͏ᅟᅠㅤﾠ⠀]|(?! )\p{Zs}/u;

/** A combining mark: a run of them after one letter is how «Zalgo» text paints over the lines around it. */
const COMBINING = /\p{M}/u;

/** Combining marks kept after one base character; the rest of the run is shown as one counted marker. */
export const MAX_COMBINING_RUN = 2;

/** Markers: `[U+202E]` for one hostile code point, `[U+0301×198]` for a folded run of combining marks. */
const MARKER = /\[U\+[0-9A-F]{4,6}(?:×\d+)?\]/g;

/** Longest external string the interface is willing to show, in code points. */
export const MAX_DISPLAY_CODE_POINTS = 2048;

/** Whether a single code point must be shown as its code instead of being rendered. */
export function isHostileChar(ch) {
  return HOSTILE_CHAR.test(ch);
}

/** The visible stand-in of a code point: `[U+202E]`. */
export function codePointMarker(ch) {
  const hex = ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0");
  return `[U+${hex}]`;
}

/**
 * Makes an external string safe to show: every hostile code point is
 * replaced by its visible marker, and a run of more than MAX_COMBINING_RUN
 * combining marks is folded into one counted marker (`[U+0301×198]`), so a
 * name cannot paint over the lines above and below it. The result contains no
 * control, bidi or invisible characters at all.
 *
 * A string longer than `max` code points is cut in the MIDDLE: its start and
 * its end (the file extension) stay, whatever the length.
 *
 * Limit: a file name that literally contains the text "[U+202E]" looks the
 * same as one that contains the real character. That errs on the side of
 * suspicion; "copy as JSON" always gives the exact string.
 *
 * @param {unknown} value
 * @param {{ max?: number }} [options]
 * @returns {{ text: string, flagged: number, truncated: boolean }}
 */
export function sanitize(value, options = {}) {
  const max = Math.max(2, options.max ?? MAX_DISPLAY_CODE_POINTS);
  const input = typeof value === "string" ? value : value === null || value === undefined ? "" : String(value);
  let points = [...input];
  let truncated = false;
  if (points.length > max) {
    // keep the head and the tail; the extension of a file name lives in the tail
    const tail = Math.min(Math.floor((max - 1) / 2), 64);
    points = [...points.slice(0, max - 1 - tail), "…", ...points.slice(points.length - tail)];
    truncated = true;
  }
  let text = "";
  let flagged = 0;
  let run = 0;
  let runMark = null;
  let runCount = 0;
  const flushRun = () => {
    if (runCount > 0) {
      text += `[U+${runMark.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}×${runCount}]`;
      flagged += 1;
    }
    runCount = 0;
    runMark = null;
  };
  for (const ch of points) {
    if (truncated && ch === "…") {
      flushRun();
      run = 0;
      text += ch;
      continue;
    }
    if (isHostileChar(ch)) {
      flushRun();
      run = 0;
      text += codePointMarker(ch);
      flagged += 1;
    } else if (COMBINING.test(ch)) {
      run += 1;
      if (run <= MAX_COMBINING_RUN) text += ch;
      else {
        if (runMark === null) runMark = ch;
        runCount += 1;
      }
    } else {
      flushRun();
      run = 0;
      text += ch;
    }
  }
  flushRun();
  return { text, flagged, truncated };
}

/** Shorthand: the sanitised text only. */
export function safeText(value, options) {
  return sanitize(value, options).text;
}

/** Splits sanitised text into indivisible units: single code points and whole markers. */
function toUnits(text) {
  const units = [];
  let last = 0;
  for (const match of text.matchAll(MARKER)) {
    for (const ch of text.slice(last, match.index)) units.push(ch);
    units.push(match[0]);
    last = match.index + match[0].length;
  }
  for (const ch of text.slice(last)) units.push(ch);
  return units;
}

function unitsLength(units) {
  let total = 0;
  for (const unit of units) total += unit.length > 2 ? unit.length : 1;
  return total;
}

function takeUnits(units, budget, fromEnd) {
  const out = [];
  let used = 0;
  const order = fromEnd ? [...units].reverse() : units;
  for (const unit of order) {
    const size = unit.length > 2 ? unit.length : 1;
    if (used + size > budget) break;
    out.push(unit);
    used += size;
  }
  return fromEnd ? out.reverse() : out;
}

/**
 * Cuts text in the middle with an ellipsis. The end is favoured when the
 * text has a file extension, so `.exe` stays visible. Never splits a marker.
 * @param {string} text already sanitised
 * @param {number} max visible length including the ellipsis
 */
export function ellipsizeMiddle(text, max) {
  const units = toUnits(text);
  if (unitsLength(units) <= max) return text;
  const budget = Math.max(2, max - 1);
  const dot = text.lastIndexOf(".");
  const extLength = dot > 0 ? text.length - dot : 0;
  let tailBudget = Math.floor(budget / 2);
  if (extLength > 0 && extLength <= 10) tailBudget = Math.max(tailBudget, Math.min(extLength + 4, budget - 1));
  const tail = takeUnits(units, tailBudget, true);
  const head = takeUnits(units, budget - unitsLength(tail), false);
  return head.join("") + "…" + tail.join("");
}

/** Last component of a Windows or POSIX path. */
export function fileNameOf(path) {
  const text = typeof path === "string" ? path : "";
  const cut = Math.max(text.lastIndexOf("\\"), text.lastIndexOf("/"));
  return cut >= 0 ? text.slice(cut + 1) : text;
}

/**
 * Cuts a path in the middle: the root and as many leading folders as fit,
 * an ellipsis, then the whole file name. A file name longer than the budget
 * is itself cut in the middle (its extension stays).
 *   C:\Users\user\AppData\Local\Temp\updater_x64.exe  ->  C:\Users\…\updater_x64.exe
 * @param {string} path already sanitised
 * @param {number} [max] visible length including the ellipsis
 */
export function ellipsizePath(path, max = 48) {
  const text = typeof path === "string" ? path : "";
  if (unitsLength(toUnits(text)) <= max) return text;
  const sep = text.includes("\\") ? "\\" : "/";
  const parts = text.split(sep);
  if (parts.length < 2) return ellipsizeMiddle(text, max);
  const name = parts[parts.length - 1];
  const nameLength = unitsLength(toUnits(name));
  const root = parts[0];
  const rootLength = unitsLength(toUnits(root));
  // root + sep + … + sep + name
  if (rootLength + nameLength + 3 > max) {
    const nameBudget = Math.max(8, max - 2);
    return "…" + sep + ellipsizeMiddle(name, nameBudget);
  }
  const lead = [root];
  let used = rootLength + 1;
  const budget = max - nameLength - 2;
  for (let index = 1; index < parts.length - 1; index += 1) {
    const size = unitsLength(toUnits(parts[index])) + 1;
    if (used + size > budget) break;
    lead.push(parts[index]);
    used += size;
  }
  return lead.join(sep) + sep + "…" + sep + name;
}

const SCRIPTS = [
  ["latin", /\p{Script=Latin}/u],
  ["cyrillic", /\p{Script=Cyrillic}/u],
  ["greek", /\p{Script=Greek}/u],
];

function scriptOf(ch) {
  for (const [name, pattern] of SCRIPTS) if (pattern.test(ch)) return name;
  return null;
}

/**
 * Cyrillic and Greek letters that look like Latin ones (the confusable subset
 * of Unicode TR39 that matters for names): a word made only of these, in a
 * string that also has Latin letters, is a whole-word look-alike ("аррӏе.exe").
 */
const LATIN_LOOKALIKES = new Set([..."аеорсухіјѕһԁӏԛԝҺАВЕКМНОРСТХІЈЅԜοαιυνρτκχΑΒΕΖΗΙΚΜΝΟΡΤΥΧ"]);

/**
 * Finds letters of a foreign alphabet that may be a look-alike substitution:
 *   * the MINORITY letters of a word that mixes Latin, Cyrillic and Greek
 *     ("Мicrosoft" with a Cyrillic М);
 *   * every letter of a non-Latin word made only of Latin look-alikes, when
 *     the string also has Latin letters ("аррӏе.exe", all Cyrillic).
 * Returns the positions in UTF-16 units.
 * @param {string} text already sanitised
 * @returns {{ index: number, length: number, script: string }[]}
 */
export function foreignLetters(text) {
  const out = [];
  const word = /[\p{L}\p{M}\p{Nd}]+/gu;
  const words = [];
  let latinAnywhere = false;
  for (const match of text.matchAll(word)) {
    const letters = [];
    let offset = match.index;
    for (const ch of match[0]) {
      const script = scriptOf(ch);
      if (script) letters.push({ index: offset, length: ch.length, script, ch });
      if (script === "latin") latinAnywhere = true;
      offset += ch.length;
    }
    words.push(letters);
  }
  for (const letters of words) {
    const counts = new Map();
    for (const letter of letters) counts.set(letter.script, (counts.get(letter.script) ?? 0) + 1);
    if (counts.size >= 2) {
      let majority = null;
      for (const [script, count] of counts) {
        if (majority === null || count > counts.get(majority)) majority = script;
      }
      for (const letter of letters) if (letter.script !== majority) out.push(letter);
    } else if (counts.size === 1 && latinAnywhere && !counts.has("latin") && letters.length >= 2
      && letters.every((letter) => LATIN_LOOKALIKES.has(letter.ch))) {
      out.push(...letters);
    }
  }
  return out.map(({ ch, ...letter }) => letter);
}

/** Whether an external string contains look-alike letters of another alphabet (see `foreignLetters`). */
export function hasForeignLetters(text) {
  return foreignLetters(safeText(text)).length > 0;
}

/**
 * Splits an external string into segments ready to be shown:
 *   { kind: "text" }   ordinary characters,
 *   { kind: "code" }   a marker of a hostile code point,
 *   { kind: "alien" }  a letter of another alphabet inside a word.
 * The concatenation of all `value`s is the sanitised text.
 * @param {string} text already sanitised (and possibly ellipsised)
 * @returns {{ kind: "text"|"code"|"alien", value: string, script?: string }[]}
 */
export function displaySegments(text) {
  const marks = [];
  for (const match of text.matchAll(MARKER)) marks.push({ index: match.index, length: match[0].length, kind: "code" });
  for (const letter of foreignLetters(text)) {
    const insideMarker = marks.some((mark) => mark.kind === "code" && letter.index >= mark.index && letter.index < mark.index + mark.length);
    if (!insideMarker) marks.push({ index: letter.index, length: letter.length, kind: "alien", script: letter.script });
  }
  marks.sort((a, b) => a.index - b.index);
  const out = [];
  let last = 0;
  for (const mark of marks) {
    if (mark.index < last) continue;
    if (mark.index > last) out.push({ kind: "text", value: text.slice(last, mark.index) });
    const segment = { kind: mark.kind, value: text.slice(mark.index, mark.index + mark.length) };
    if (mark.script) segment.script = mark.script;
    out.push(segment);
    last = mark.index + mark.length;
  }
  if (last < text.length) out.push({ kind: "text", value: text.slice(last) });
  return out;
}

// ---------------------------------------------------------------- numbers and plurals

const pluralRules = new Map();

/**
 * CLDR plural category of a number: "one", "few", "many", "other" for
 * Russian; "one", "other" for English.
 */
export function pluralCategory(count, locale) {
  let rules = pluralRules.get(locale);
  if (!rules) {
    rules = new Intl.PluralRules(locale);
    pluralRules.set(locale, rules);
  }
  return rules.select(Math.abs(Number(count)) || 0);
}

const numberFormats = new Map();

/** Integer with the locale's digit grouping. */
export function fmtInt(value, locale) {
  let format = numberFormats.get(locale);
  if (!format) {
    format = new Intl.NumberFormat(locale, { maximumFractionDigits: 0 });
    numberFormats.set(locale, format);
  }
  return format.format(Number.isFinite(value) ? value : 0);
}

const compactFormats = new Map();

/**
 * A short number for an axis label: whole below 10 000, compact above ("4,3 млрд",
 * "4.3B"), so that a saturated counter (4 294 967 295) still fits the hanging column.
 */
export function fmtCompact(value, locale) {
  const n = Number.isFinite(value) ? value : 0;
  if (Math.abs(n) < 10_000) return fmtInt(n, locale);
  let format = compactFormats.get(locale);
  if (!format) {
    format = new Intl.NumberFormat(locale, { notation: "compact", maximumFractionDigits: 1 });
    compactFormats.set(locale, format);
  }
  return format.format(n);
}

/** Signed weight with a real minus sign: +25, −15, 0. */
export function fmtWeight(value) {
  if (!Number.isFinite(value) || value === 0) return "0";
  return value > 0 ? `+${value}` : `\u2212${Math.abs(value)}`;
}

// ---------------------------------------------------------------- time

const dateFormats = new Map();

function dateFormat(key, locale, options) {
  const id = `${key}|${locale}|${options.timeZone ?? ""}`;
  let format = dateFormats.get(id);
  if (!format) {
    format = new Intl.DateTimeFormat(locale, options);
    dateFormats.set(id, format);
  }
  return format;
}

function partsOf(format, utcMs) {
  const out = {};
  for (const part of format.formatToParts(new Date(utcMs))) out[part.type] = part.value;
  return out;
}

function validTime(utcMs) {
  return typeof utcMs === "number" && Number.isFinite(utcMs) && Math.abs(utcMs) < 8.64e15;
}

/** Whether a number is a time JavaScript can represent as a date (|t| < 8.64e15 ms). */
export const isValidTime = validTime;

/**
 * Clock time, always 24 hours: "14:13:02" or "14:13".
 * @param {number} utcMs
 * @param {{ seconds?: boolean, timeZone?: string }} [options]
 */
export function fmtClock(utcMs, options = {}) {
  if (!validTime(utcMs)) return "--:--";
  const seconds = options.seconds ?? true;
  const format = dateFormat(seconds ? "clock-s" : "clock", "en-GB", {
    hour: "2-digit", minute: "2-digit", ...(seconds ? { second: "2-digit" } : {}), hourCycle: "h23", timeZone: options.timeZone,
  });
  const parts = partsOf(format, utcMs);
  return seconds ? `${parts.hour}:${parts.minute}:${parts.second}` : `${parts.hour}:${parts.minute}`;
}

/** Interval inside one day: "14:10–14:12". */
export function fmtClockRange(fromUtcMs, toUtcMs, options = {}) {
  const config = { seconds: false, ...options };
  return `${fmtClock(fromUtcMs, config)}\u2013${fmtClock(toUtcMs, config)}`;
}

/** Short weekday and date for the masthead: "вс 06.12" / "Sun 06.12". */
export function fmtWeekdayDate(utcMs, locale, options = {}) {
  if (!validTime(utcMs)) return "";
  const format = dateFormat("wd", locale, { weekday: "short", day: "2-digit", month: "2-digit", timeZone: options.timeZone });
  const parts = partsOf(format, utcMs);
  return `${parts.weekday} ${parts.day}.${parts.month}`;
}

/** Full date and time: "06.12.2026 14:13:02". The order is the same in every locale on purpose. */
export function fmtDateTime(utcMs, options = {}) {
  if (!validTime(utcMs)) return "";
  const format = dateFormat("dt", "en-GB", { day: "2-digit", month: "2-digit", year: "numeric", timeZone: options.timeZone });
  const parts = partsOf(format, utcMs);
  return `${parts.day}.${parts.month}.${parts.year} ${fmtClock(utcMs, options)}`;
}

/** Whether two moments fall on the same calendar day in the display time zone. False when either is not a valid time. */
export function sameDay(aUtcMs, bUtcMs, options = {}) {
  if (!validTime(aUtcMs) || !validTime(bUtcMs)) return false;
  const format = dateFormat("day", "en-GB", { day: "2-digit", month: "2-digit", year: "numeric", timeZone: options.timeZone });
  return format.format(new Date(aUtcMs)) === format.format(new Date(bUtcMs));
}

/**
 * Time of a record for the hanging column: the clock time today, the date
 * and time on another day.
 */
export function fmtMoment(utcMs, nowUtcMs, options = {}) {
  if (!validTime(utcMs)) return "--:--";
  if (sameDay(utcMs, nowUtcMs, options)) return fmtClock(utcMs, options);
  const format = dateFormat("dm", "en-GB", { day: "2-digit", month: "2-digit", timeZone: options.timeZone });
  const parts = partsOf(format, utcMs);
  return `${parts.day}.${parts.month} ${fmtClock(utcMs, { ...options, seconds: false })}`;
}

/**
 * How old something is, in the largest sensible unit: "3 с", "41 с",
 * "12 мин", "1 ч 05 мин", "3 д". Negative input is treated as zero.
 * @param {number} ms
 * @param {(key: string, params?: object) => string} t translator
 */
export function fmtAge(ms, t) {
  const total = Math.max(0, Math.floor((Number.isFinite(ms) ? ms : 0) / 1000));
  if (total < 60) return t("unit.s", { n: total });
  const minutes = Math.floor(total / 60);
  if (minutes < 60) return t("unit.min", { n: minutes });
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return t("unit.h_min", { h: hours, m: String(minutes % 60).padStart(2, "0") });
  return t("unit.d", { n: Math.floor(hours / 24) });
}

/**
 * "{age} назад" through the given key, or «только что» under one second: "0 с назад" reads as a fault.
 * @param {number} ms  how long ago
 * @param {(key: string, params?: object) => string} t
 * @param {string} key  a key with an {age} parameter; `${key}.now` is said under one second when the
 *                      dictionary has it, else "age.just_now"
 */
export function fmtAgo(ms, t, key = "age.ago") {
  if (Number.isFinite(ms) && ms < 1000) return t.has?.(`${key}.now`) ? t(`${key}.now`) : t("age.just_now");
  return t(key, { age: fmtAge(ms, t) });
}

/** Length of an interval: "47 с", "2 мин 04 с", "1 ч 05 мин". */
export function fmtDuration(ms, t) {
  const total = Math.max(0, Math.round((Number.isFinite(ms) ? ms : 0) / 1000));
  if (total < 60) return t("unit.s", { n: total });
  const minutes = Math.floor(total / 60);
  if (minutes < 60) return t("unit.min_s", { m: minutes, s: String(total % 60).padStart(2, "0") });
  return t("unit.h_min", { h: Math.floor(minutes / 60), m: String(minutes % 60).padStart(2, "0") });
}

/** Countdown: "4:12", "0:07", "1:04:12". Never negative. */
export function fmtCountdown(ms) {
  const total = Math.max(0, Math.ceil((Number.isFinite(ms) ? ms : 0) / 1000));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = String(total % 60).padStart(2, "0");
  return hours > 0 ? `${hours}:${String(minutes).padStart(2, "0")}:${seconds}` : `${minutes}:${seconds}`;
}

// ---------------------------------------------------------------- identifiers

/** SHA-256 in groups of eight for reading aloud and comparing by eye. */
export function fmtHash(hex) {
  const text = safeText(hex, { max: 128 });
  return text.replace(/(.{8})(?=.)/g, "$1 ");
}

/** Short form of a hash: first and last eight characters. */
export function shortHash(hex) {
  const text = safeText(hex, { max: 128 });
  return text.length <= 20 ? text : `${text.slice(0, 8)}…${text.slice(-8)}`;
}

/** Address and port; IPv6 addresses get brackets. The address is external: it is sanitised here. */
export function fmtEndpoint(address, port) {
  const host = safeText(address, { max: 64 });
  const shown = host.includes(":") ? `[${host}]` : host;
  return Number.isInteger(port) && port > 0 ? `${shown}:${port}` : shown;
}
