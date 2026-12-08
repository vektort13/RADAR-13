// RADAR-13 · localisation. Russian is primary; English must be complete
// (ui/tests/i18n.test.mjs fails when the two key sets differ).
//
// One dictionary file per view and language, so that people working on
// different views never edit the same file:
//
//   ui/js/i18n/ru/<name>.js      export default { "key": "текст", ... }
//   ui/js/i18n/en/<name>.js      the same keys in English
//
// Adding a dictionary: create the two files and add <name> to the two import
// lists below. The files for the five views already exist; a view owner only
// edits `ru/<view>.js` and `en/<view>.js`. Keys are flat and start with the
// file name ("apps.title"); the shared file is common.js.
//
// Entry forms:
//   "key": "Text with {placeholders}"
//   "key": { one: "{n} запись", few: "{n} записи", many: "{n} записей", other: "{n} записи" }
// A plural entry is selected by the numeric parameter `n` with the CLDR rules
// of the locale; `{n}` is printed with the locale's digit grouping.
//
// Use:
//   import { t, tp } from "./i18n/index.js";
//   t("overview.feed.title")                    -> string
//   t("common.records", { n: 3 })               -> "3 записи"
//   tp("sentence.clipboard_read", { app: ext("powershell.exe") })
//       -> parts: plain strings and { ext: "..." } objects for strings that
//          came from outside; render them with dom.js `parts()`, which shows
//          external strings safely (see format.js).
// Pure modules take a translator as a parameter instead of importing `t`:
//   const tr = createTranslator("en");

import { fmtInt, pluralCategory, safeText } from "../format.js";

import ruCommon from "./ru/common.js";
import ruSentences from "./ru/sentences.js";
import ruRisk from "./ru/risk.js";
import ruPrompt from "./ru/prompt.js";
import ruDrawer from "./ru/drawer.js";
import ruOverview from "./ru/overview.js";
import ruApps from "./ru/apps.js";
import ruHistory from "./ru/history.js";
import ruRemote from "./ru/remote.js";
import ruHealth from "./ru/health.js";
import ruSettings from "./ru/settings.js";
import ruSecurity from "./ru/security.js";

import enCommon from "./en/common.js";
import enSentences from "./en/sentences.js";
import enRisk from "./en/risk.js";
import enPrompt from "./en/prompt.js";
import enDrawer from "./en/drawer.js";
import enOverview from "./en/overview.js";
import enApps from "./en/apps.js";
import enHistory from "./en/history.js";
import enRemote from "./en/remote.js";
import enHealth from "./en/health.js";
import enSettings from "./en/settings.js";
import enSecurity from "./en/security.js";

export const LOCALES = Object.freeze(["ru", "en"]);
export const DEFAULT_LOCALE = "ru";

/** Dictionary files per locale, in load order. Exposed for the completeness test. */
export const DICTIONARY_FILES = Object.freeze({
  ru: { common: ruCommon, sentences: ruSentences, risk: ruRisk, prompt: ruPrompt, drawer: ruDrawer,
        overview: ruOverview, apps: ruApps, history: ruHistory, remote: ruRemote, health: ruHealth, settings: ruSettings, security: ruSecurity },
  en: { common: enCommon, sentences: enSentences, risk: enRisk, prompt: enPrompt, drawer: enDrawer,
        overview: enOverview, apps: enApps, history: enHistory, remote: enRemote, health: enHealth, settings: enSettings, security: enSecurity },
});

const DICTIONARIES = {};
for (const locale of LOCALES) {
  DICTIONARIES[locale] = Object.assign(Object.create(null), ...Object.values(DICTIONARY_FILES[locale]));
}

/** Keys that were asked for and not found, per locale. The interface shows the key itself. */
export const missingKeys = new Set();

/** Wraps a string that came from outside the product, for `tp`. */
export function ext(value) {
  return { ext: typeof value === "string" ? value : value === null || value === undefined ? "" : String(value) };
}

/** Wraps a short technical token (a code, a number with a unit) to be set in the monospace face. */
export function code(value) {
  return { code: String(value) };
}

function template(dictionary, locale, key, params) {
  const entry = dictionary[key];
  if (entry === undefined) {
    missingKeys.add(`${locale}:${key}`);
    return `[[${key}]]`;
  }
  if (typeof entry === "string") return entry;
  const count = params && typeof params.n === "number" ? params.n : 0;
  return entry[pluralCategory(count, locale)] ?? entry.other ?? entry.many ?? `[[${key}]]`;
}

function printable(value, locale) {
  if (typeof value === "number") return fmtInt(value, locale);
  if (value === null || value === undefined) return "";
  return String(value);
}

/**
 * Creates a translator bound to one locale.
 * @param {string} locale "ru" or "en"; anything else falls back to Russian
 */
export function createTranslator(locale) {
  const active = LOCALES.includes(locale) ? locale : DEFAULT_LOCALE;
  const dictionary = DICTIONARIES[active];

  /** @returns {string} */
  const t = (key, params) =>
    template(dictionary, active, key, params).replace(/\{(\w+)\}/g, (whole, name) => {
      if (!params || !(name in params)) return whole;
      const value = params[name];
      if (value && typeof value === "object") return "ext" in value ? safeText(value.ext) : "code" in value ? value.code : "";
      return printable(value, active);
    });

  /**
   * Like `t`, but returns parts so that external strings keep their identity
   * and can be rendered safely.
   * @returns {(string | { ext: string } | { code: string })[]}
   */
  t.parts = (key, params) => {
    const out = [];
    const text = template(dictionary, active, key, params);
    let last = 0;
    for (const match of text.matchAll(/\{(\w+)\}/g)) {
      if (match.index > last) out.push(text.slice(last, match.index));
      const name = match[1];
      if (!params || !(name in params)) out.push(match[0]);
      else {
        const value = params[name];
        if (value && typeof value === "object" && ("ext" in value || "code" in value)) out.push(value);
        else if (Array.isArray(value)) out.push(...value);
        else out.push(printable(value, active));
      }
      last = match.index + match[0].length;
    }
    if (last < text.length) out.push(text.slice(last));
    return out;
  };

  t.has = (key) => key in dictionary;
  t.locale = active;
  return t;
}

let current = createTranslator(DEFAULT_LOCALE);
const listeners = new Set();

/** Translate with the current locale. */
export function t(key, params) {
  return current(key, params);
}

/** Translate into parts with the current locale. */
export function tp(key, params) {
  return current.parts(key, params);
}

/** Whether the current locale has this key. */
export function hasKey(key) {
  return current.has(key);
}

/** The translator of the current locale, for passing to pure modules. */
export function translator() {
  return current;
}

export function getLocale() {
  return current.locale;
}

/** Switches the locale and notifies listeners. Returns the locale now in force. */
export function setLocale(locale) {
  const next = LOCALES.includes(locale) ? locale : DEFAULT_LOCALE;
  if (next !== current.locale) {
    current = createTranslator(next);
    for (const listener of listeners) listener(next);
  }
  return current.locale;
}

/** Subscribes to locale changes. Returns the unsubscribe function. */
export function onLocaleChange(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/**
 * Joins parts into plain text. External strings are sanitised (hostile code
 * points become visible markers), so the result is safe for an accessible
 * name, a tooltip or a test assertion.
 */
export function partsToText(parts) {
  return parts.map((part) => (typeof part === "string" ? part : "ext" in part ? safeText(part.ext) : part.code)).join("");
}
