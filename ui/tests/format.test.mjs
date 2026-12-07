// RADAR-13 · format.js: hostile strings, path ellipsis, plurals, time.
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  displaySegments, ellipsizeMiddle, ellipsizePath, fmtAge, fmtAgo, fmtClock, fmtClockRange, fmtCountdown, fmtDateTime,
  fmtDuration, fmtEndpoint, fmtHash, fmtInt, fmtMoment, fmtWeight, foreignLetters, hasForeignLetters, isValidTime, pluralCategory,
  safeText, sameDay, sanitize,
} from "../js/format.js";
import { createTranslator } from "../js/i18n/index.js";

const ru = createTranslator("ru");
const en = createTranslator("en");

// ---------------------------------------------------------------- hostile strings

test("direction overrides, zero-width and control characters become visible code points", () => {
  const evil = "invoice\u202Eexe.pdf";
  assert.equal(safeText(evil), "invoice[U+202E]exe.pdf");
  assert.equal(safeText("a\u200Bb\u200Dc"), "a[U+200B]b[U+200D]c");
  assert.equal(safeText("line\nbreak\ttab\u0000nul"), "line[U+000A]break[U+0009]tab[U+0000]nul");
  assert.equal(safeText("bom\uFEFF"), "bom[U+FEFF]");
  assert.equal(safeText("isolate\u2066x\u2069"), "isolate[U+2066]x[U+2069]");
  // a no-break space and other spaces that are not U+0020 are flagged; the ordinary space is not
  assert.equal(safeText("a\u00A0b c"), "a[U+00A0]b c");
  // variation selectors and tag characters
  assert.equal(safeText("x\uFE0Fy"), "x[U+FE0F]y");
  assert.equal(safeText("t\u{E0041}"), "t[U+E0041]");
});

test("the sanitised text contains no invisible or bidi character at all", () => {
  let everything = "";
  for (let cp = 0; cp < 0x3000; cp += 1) if (cp < 0xD800 || cp > 0xDFFF) everything += String.fromCodePoint(cp);
  const out = safeText(everything, { max: 100_000 });
  assert.doesNotMatch(out, /[\u0000-\u001F\u007F-\u009F\u00AD\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069]/u);
});

test("markup is just text: sanitising does not escape or interpret it", () => {
  const html = "<img src=x onerror=alert(1)>.exe";
  assert.equal(safeText(html), html);
  const result = sanitize(html);
  assert.equal(result.flagged, 0);
});

test("non-strings and very long strings", () => {
  assert.equal(safeText(null), "");
  assert.equal(safeText(undefined), "");
  assert.equal(safeText(42), "42");
  const long = "a".repeat(5000);
  const result = sanitize(long, { max: 100 });
  assert.equal(result.truncated, true);
  assert.equal([...result.text].length, 100);
  assert.ok(result.text.includes("…"));
  // cut in the middle: the end (a file extension) stays visible, the hidden part cannot carry ".exe" away
  const disguised = sanitize(`invoice${"_".repeat(4000)}.pdf.exe`, { max: 60 });
  assert.ok(disguised.text.startsWith("invoice"));
  assert.ok(disguised.text.endsWith(".pdf.exe"));
  assert.equal([...disguised.text].length, 60);
});

test("filler and stacked combining marks are made visible", () => {
  // Hangul fillers, the combining grapheme joiner and the Braille blank render as nothing
  for (const ch of ["ᅟ", "ᅠ", "ㅤ", "ﾠ", "͏", "⠀"]) {
    const result = sanitize(`a${ch}b`);
    assert.equal(result.flagged, 1, ch.codePointAt(0).toString(16));
    assert.match(result.text, /^a\[U\+[0-9A-F]{4}\]b$/);
  }
  // "Zalgo": more than two combining marks on one letter are folded into one counted marker
  const zalgo = sanitize(`e${"́".repeat(40)}x`);
  assert.equal(zalgo.text, `é́[U+0301×38]x`);
  assert.equal(sanitize("é").text, "é", "an ordinary accent is untouched");
});

test("a whole word of look-alike letters is marked when the string also has Latin", () => {
  // "РауРаl" written entirely in Cyrillic look-alikes next to a Latin word
  const word = "РауРаl";
  assert.ok(foreignLetters(`${word} Inc`).length > 0);
  // an all-Cyrillic Russian phrase is not a disguise
  assert.deepEqual(foreignLetters("Привет мир"), []);
  assert.equal(hasForeignLetters("соре Ltd"), true, "«соре» of look-alikes beside Latin");
  assert.equal(hasForeignLetters("Example Ltd"), false);
});

test("sameDay never throws on an impossible time", () => {
  assert.equal(sameDay(9e15, Date.UTC(2026, 11, 6)), false);
  assert.equal(sameDay(Number.NaN, Date.UTC(2026, 11, 6)), false);
  assert.equal(isValidTime(9e15), false);
  assert.equal(isValidTime(Date.UTC(2026, 11, 6)), true);
});

test("letters of another alphabet inside a word are marked", () => {
  // "Мicrosoft" with a Cyrillic М
  const found = foreignLetters("\u041Cicrosoft Windows");
  assert.equal(found.length, 1);
  assert.equal(found[0].script, "cyrillic");
  assert.equal(found[0].index, 0);
  // whole words in one script are not marked
  assert.deepEqual(foreignLetters("Привет world"), []);
  const segments = displaySegments(safeText("p\u0430ypal\u200B.exe"));
  assert.deepEqual(segments.map((segment) => segment.kind), ["text", "alien", "text", "code", "text"]);
  assert.equal(segments.map((segment) => segment.value).join(""), "p\u0430ypal[U+200B].exe");
});

// ---------------------------------------------------------------- ellipsis

test("a long path is cut in the middle and keeps the root and the whole file name", () => {
  const path = "C:\\Users\\user\\AppData\\Local\\Temp\\Some Very Long Folder Name\\updater_x64.exe";
  const cut = ellipsizePath(path, 40);
  assert.ok(cut.startsWith("C:\\Users\\"), cut);
  assert.ok(cut.endsWith("\\…\\updater_x64.exe"), cut);
  assert.ok([...cut].length <= 40, `${cut} is ${[...cut].length}`);
  assert.equal(ellipsizePath("C:\\a\\b.exe", 40), "C:\\a\\b.exe");
});

test("a file name longer than the budget keeps its extension", () => {
  const cut = ellipsizePath(`C:\\Temp\\${"x".repeat(80)}.exe`, 30);
  assert.ok(cut.endsWith(".exe"), cut);
  assert.ok(cut.includes("…"));
  assert.ok([...cut].length <= 31, cut);
});

test("an ellipsis never splits a code point marker", () => {
  const text = safeText(`${"a".repeat(20)}\u202E${"b".repeat(20)}.exe`);
  for (let max = 8; max < 40; max += 1) {
    const cut = ellipsizeMiddle(text, max);
    const partial = cut.replace(/\[U\+[0-9A-F]{4,6}\]/g, "");
    assert.doesNotMatch(partial, /\[U\+|U\+[0-9A-F]*\]/, `max ${max}: ${cut}`);
  }
});

// ---------------------------------------------------------------- plurals and numbers

test("Russian plural categories follow CLDR", () => {
  const cases = { 0: "many", 1: "one", 2: "few", 4: "few", 5: "many", 11: "many", 12: "many", 14: "many", 21: "one", 22: "few", 25: "many", 101: "one", 111: "many" };
  for (const [n, category] of Object.entries(cases)) assert.equal(pluralCategory(Number(n), "ru"), category, `ru ${n}`);
  assert.equal(pluralCategory(1, "en"), "one");
  assert.equal(pluralCategory(0, "en"), "other");
  assert.equal(pluralCategory(2, "en"), "other");
});

test("plural dictionary entries pick the right form", () => {
  assert.equal(ru("overview.what.chip.facts", { n: 1 }), "1 факт");
  assert.equal(ru("overview.what.chip.facts", { n: 3 }), "3 факта");
  assert.equal(ru("overview.what.chip.facts", { n: 5 }), "5 фактов");
  assert.equal(ru("overview.what.chip.facts", { n: 21 }), "21 факт");
  assert.equal(en("overview.what.chip.facts", { n: 1 }), "1 fact");
  assert.equal(en("overview.what.chip.facts", { n: 2 }), "2 facts");
});

test("numbers use the locale's grouping; weights use a real minus", () => {
  assert.equal(fmtInt(1234567, "en"), "1,234,567");
  assert.match(fmtInt(1234567, "ru"), /^1\s234\s567$/u);
  assert.equal(fmtWeight(25), "+25");
  assert.equal(fmtWeight(-15), "\u221215");
  assert.equal(fmtWeight(0), "0");
});

// ---------------------------------------------------------------- time

const T = Date.UTC(2026, 11, 6, 14, 13, 2);

test("clock time is 24-hour and zero-padded", () => {
  assert.equal(fmtClock(T, { timeZone: "UTC" }), "14:13:02");
  assert.equal(fmtClock(T, { timeZone: "UTC", seconds: false }), "14:13");
  assert.equal(fmtClock(Date.UTC(2026, 0, 1, 0, 5, 9), { timeZone: "UTC" }), "00:05:09");
  assert.equal(fmtClock(NaN), "--:--");
  assert.equal(fmtClockRange(T - 180_000, T, { timeZone: "UTC" }), "14:10\u201314:13");
  assert.equal(fmtDateTime(T, { timeZone: "UTC" }), "06.12.2026 14:13:02");
});

test("a moment on another day carries its date", () => {
  assert.equal(fmtMoment(T - 60_000, T, { timeZone: "UTC" }), "14:12:02");
  assert.equal(fmtMoment(T - 86_400_000, T, { timeZone: "UTC" }), "05.12 14:13");
});

test("ages and durations in both languages; a number never parts from its unit", () => {
  const nb = (text) => text.replace(/ /g, " ");
  assert.equal(fmtAge(3_400, ru), nb("3 с"));
  assert.equal(fmtAge(47_000, en), nb("47 s"));
  assert.equal(fmtAge(12 * 60_000, ru), nb("12 мин"));
  assert.equal(fmtAge(65 * 60_000, ru), "1 ч 05 мин");
  assert.equal(fmtAge(3 * 86_400_000, ru), nb("3 д"));
  assert.equal(fmtAge(-5_000, ru), nb("0 с"));
  assert.equal(fmtDuration(124_000, ru), "2 мин 04 с");
  assert.equal(fmtCountdown(252_000), "4:12");
  assert.equal(fmtCountdown(7_000), "0:07");
  assert.equal(fmtCountdown(-1), "0:00");
  assert.equal(fmtCountdown(3_852_000), "1:04:12");
});

test("an age under one second is «только что», never «0 с назад»", () => {
  // the number and its unit are held together by a no-break space; the word after them is not
  const nb = (text) => text.replace(/(\d) /g, "$1 ");
  assert.equal(fmtAgo(400, ru), "только что");
  assert.equal(fmtAgo(-5, en), "just now");
  assert.equal(fmtAgo(400, ru, "overview.src.event"), "событие только что", "a key's own .now wording wins");
  assert.equal(fmtAgo(400, ru, "health.src.ago"), "только что");
  assert.equal(fmtAgo(3_400, ru, "health.src.ago"), nb("3 с назад"));
  assert.equal(fmtAgo(47_000, en, "overview.src.event"), nb("event 47 s ago"));
});

test("identifiers: hashes in groups, IPv6 endpoints in brackets", () => {
  assert.equal(fmtHash("0123456789abcdef01234567"), "01234567 89abcdef 01234567");
  assert.equal(fmtEndpoint("203.0.113.24", 443), "203.0.113.24:443");
  assert.equal(fmtEndpoint("2001:db8::1", 443), "[2001:db8::1]:443");
  assert.equal(fmtEndpoint("198.51.100.7\u202E", 0), "198.51.100.7[U+202E]");
});

test("fmtCompact: whole below 10 000, compact above, so that a saturated counter fits an axis", async () => {
  const { fmtCompact } = await import("../js/format.js");
  assert.equal(fmtCompact(0, "en"), "0");
  assert.equal(fmtCompact(9_999, "en"), fmtInt(9_999, "en"));
  assert.equal(fmtCompact(4_294_967_295, "en"), "4.3B");
  assert.match(fmtCompact(4_294_967_295, "ru"), /^4,3\s?\u043C\u043B\u0440\u0434$/);
  assert.ok(fmtCompact(4_294_967_295, "ru").length <= 9);
  assert.equal(fmtCompact(Number.NaN, "en"), "0");
});
