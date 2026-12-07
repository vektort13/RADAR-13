// RADAR-13 · the dictionaries: Russian is primary, English is complete.
import { test } from "node:test";
import assert from "node:assert/strict";

import { createTranslator, DICTIONARY_FILES, ext, LOCALES, missingKeys, partsToText } from "../js/i18n/index.js";

// Russian "other" is the CLDR form for fractions; counts are whole numbers and the translator
// falls back to "many" when an entry has no "other", so one, few and many are required.
const PLURAL_FORMS = { ru: ["few", "many", "one"], en: ["one", "other"] };
const placeholders = (text) => [...String(text).matchAll(/\{(\w+)\}/g)].map((match) => match[1]).sort();
const textsOf = (entry) => (typeof entry === "string" ? [entry] : Object.values(entry));

test("every dictionary file has the same keys in Russian and English", () => {
  assert.deepEqual(Object.keys(DICTIONARY_FILES.en).sort(), Object.keys(DICTIONARY_FILES.ru).sort());
  const problems = [];
  for (const file of Object.keys(DICTIONARY_FILES.ru)) {
    const ru = new Set(Object.keys(DICTIONARY_FILES.ru[file]));
    const en = new Set(Object.keys(DICTIONARY_FILES.en[file]));
    for (const key of ru) if (!en.has(key)) problems.push(`en/${file}.js lacks ${key}`);
    for (const key of en) if (!ru.has(key)) problems.push(`ru/${file}.js lacks ${key}`);
  }
  assert.deepEqual(problems, []);
});

test("no key is defined in two files (a later file would silently win)", () => {
  for (const locale of LOCALES) {
    const owner = new Map();
    const problems = [];
    for (const [file, entries] of Object.entries(DICTIONARY_FILES[locale])) {
      for (const key of Object.keys(entries)) {
        if (owner.has(key)) problems.push(`${locale}: ${key} in ${owner.get(key)} and ${file}`);
        owner.set(key, file);
      }
    }
    assert.deepEqual(problems, []);
  }
});

test("plural entries have the locale's forms; both languages use the same placeholders", () => {
  const problems = [];
  for (const file of Object.keys(DICTIONARY_FILES.ru)) {
    for (const [key, ruEntry] of Object.entries(DICTIONARY_FILES.ru[file])) {
      const enEntry = DICTIONARY_FILES.en[file][key];
      if (enEntry === undefined) continue;
      for (const [locale, entry] of [["ru", ruEntry], ["en", enEntry]]) {
        if (typeof entry === "string") continue;
        if (entry === null || typeof entry !== "object") { problems.push(`${locale} ${key}: neither text nor plural`); continue; }
        const forms = Object.keys(entry).sort();
        for (const form of PLURAL_FORMS[locale]) if (!forms.includes(form)) problems.push(`${locale} ${key}: no "${form}" form`);
        for (const form of forms) if (!["zero", "one", "two", "few", "many", "other"].includes(form)) problems.push(`${locale} ${key}: unknown form "${form}"`);
        for (const text of Object.values(entry)) if (typeof text !== "string") problems.push(`${locale} ${key}: a form is not text`);
      }
      const ruPlaces = new Set(textsOf(ruEntry).flatMap(placeholders));
      const enPlaces = new Set(textsOf(enEntry).flatMap(placeholders));
      const missingInEn = [...ruPlaces].filter((name) => !enPlaces.has(name));
      const missingInRu = [...enPlaces].filter((name) => !ruPlaces.has(name));
      if (missingInEn.length || missingInRu.length) problems.push(`${key}: ru {${[...ruPlaces]}} en {${[...enPlaces]}}`);
    }
  }
  assert.deepEqual(problems, []);
});

test("no text is empty, and no text contains an invisible or direction character", () => {
  const problems = [];
  for (const locale of LOCALES) {
    for (const [file, entries] of Object.entries(DICTIONARY_FILES[locale])) {
      for (const [key, entry] of Object.entries(entries)) {
        for (const text of textsOf(entry)) {
          if (typeof text !== "string" || text.trim() === "") problems.push(`${locale}/${file} ${key}: empty`);
          else if (/[\u0000-\u001F​-‏‪-‮⁦-⁩﻿]/u.test(text)) problems.push(`${locale}/${file} ${key}: invisible character`);
        }
      }
    }
  }
  assert.deepEqual(problems, []);
});

test("the translator: plurals, placeholders, external parts and missing keys", () => {
  const ru = createTranslator("ru");
  const en = createTranslator("en");
  missingKeys.clear();
  assert.equal(ru("no.such.key"), "[[no.such.key]]");
  assert.ok(missingKeys.has("no.such.key") || [...missingKeys].some((item) => item.includes("no.such.key")));
  assert.equal(ru.has("no.such.key"), false);
  const parts = ru.parts("s.hook_other.app", { app: ext("<b>Notes.exe</b>"), hook: "WH_MOUSE_LL (14)" });
  assert.ok(parts.some((part) => typeof part === "object" && part.ext === "<b>Notes.exe</b>"), "an external string stays a separate part");
  assert.match(partsToText(parts), /^<b>Notes\.exe<\/b> установила хук WH_MOUSE_LL \(14\)/);
  assert.equal(en("doc.title", { view: "Overview" }), "Overview · RADAR-13");
  // every Russian plural answers every whole number
  for (const entries of Object.values(DICTIONARY_FILES.ru)) {
    for (const [key, entry] of Object.entries(entries)) {
      if (typeof entry === "string") continue;
      for (const n of [0, 1, 2, 5, 11, 21, 22, 25, 101, 1000]) assert.doesNotMatch(ru(key, { n }), /\[\[/, `${key} n=${n}`);
    }
  }
});
