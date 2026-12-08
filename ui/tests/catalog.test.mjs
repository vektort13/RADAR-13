// RADAR-13 · every value of the generated catalogs has words in Russian and
// in English.
//
// lab/results/catalog/vocabulary.json and risk-codes.json are generated from
// crates/r13-model and crates/r13-analytics (one list per wire vocabulary).
// A value added there fails this test until both dictionaries can say it.
// Where the interface words a value through sentences.js rather than one
// key, the test goes through the same function the page uses.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { createTranslator, missingKeys, partsToText } from "../js/i18n/index.js";
import { describeRecord, ipcErrorText, promptBand, promptClosedText, riskAlternatives, riskReasons, sourceReasonLabel } from "../js/sentences.js";
import { VERDICT_REASONS as FRESH_WORDS } from "../js/views/health-model.js";
import {
  CAPABILITIES, CLIPBOARD_WRITE_CLASSES, ENFORCEMENTS, IPC_ERROR_CODES, NET_SCOPES, PROMPT_CLOSED_REASONS, PROMPT_TIMINGS,
  SESSION_STATES, SOURCE_STATES, SOURCES, VERDICT_REASONS,
} from "../js/model.js";
import { FRESH_REASONS } from "../js/transport/envelope.js";

const catalog = (name) => JSON.parse(readFileSync(new URL(`../../lab/results/catalog/${name}`, import.meta.url), "utf8"));
const VOCABULARY = catalog("vocabulary.json");
const RISK = catalog("risk-codes.json");
const LOCALES = ["ru", "en"];
const T = { ru: createTranslator("ru"), en: createTranslator("en") };
const NOW = Date.UTC(2026, 11, 6, 14, 13, 2);
const CTX = { nowUtcMs: NOW, timeZone: "UTC" };

test("every generated OS security finding has a translated reason", () => {
  assert.ok(Array.isArray(RISK.security_findings) && RISK.security_findings.length >= 14);
  for (const item of RISK.security_findings) for (const locale of LOCALES) {
    assert.ok(T[locale].has(`risk.${item.code}`), `${locale}: ${item.code}`);
    assert.equal(typeof item.explanation, "string");
  }
});

/** Keys `${prefix}.${value}` missing in either language. */
function missing(prefix, values) {
  assert.ok(Array.isArray(values) && values.length > 0, `${prefix}: the catalog list is empty`);
  const out = [];
  for (const locale of LOCALES) for (const value of values) if (!T[locale].has(`${prefix}.${value}`)) out.push(`${locale} ${prefix}.${value}`);
  return out;
}

function observationRecord(kind) {
  return {
    schema: 2, seq: 1, boot: "b", generation: 1, at: { utc_ms: NOW - 60_000, mono_ns: "1" }, policy_version: 1,
    body: { type: "observation", observation: { at: { utc_ms: NOW - 60_000, mono_ns: "1" }, source: "wts", evidence: "observed", kind }, app: null, session: null, verdict: null, risk: null },
    prev: "0".repeat(64), hash: "1".repeat(64),
  };
}

test("the catalogs are the ones this page was written against", () => {
  assert.equal(VOCABULARY.version, 2);
  // the page's own lists equal the generated ones, in the same order
  assert.deepEqual([...SOURCES], VOCABULARY.source_ids);
  assert.deepEqual([...SOURCE_STATES], VOCABULARY.source_states);
  assert.deepEqual([...IPC_ERROR_CODES], VOCABULARY.ipc_error_codes);
  assert.deepEqual([...VERDICT_REASONS], VOCABULARY.verdict_reasons);
  assert.deepEqual([...PROMPT_CLOSED_REASONS], VOCABULARY.prompt_closed_reasons);
  assert.deepEqual([...PROMPT_TIMINGS], VOCABULARY.prompt_timings);
  assert.deepEqual([...ENFORCEMENTS], VOCABULARY.enforcements);
  assert.deepEqual([...CLIPBOARD_WRITE_CLASSES], VOCABULARY.clipboard_write_classes);
  assert.deepEqual([...SESSION_STATES], VOCABULARY.session_states);
  assert.deepEqual([...NET_SCOPES], VOCABULARY.net_scopes);
  assert.deepEqual([...CAPABILITIES].sort(), [...VOCABULARY.capabilities].sort());
  assert.deepEqual([...FRESH_REASONS], VOCABULARY.link_freshness);
});

test("every reason code of the vocabulary has words in ru and en", () => {
  const out = [];
  for (const locale of LOCALES) {
    for (const code of VOCABULARY.reason_codes) {
      const label = sourceReasonLabel(code, T[locale]);
      if (!label || label.includes("[[")) out.push(`${locale} ${code}`);
    }
  }
  assert.deepEqual(out, []);
});

test("every link freshness word, IpcErrorCode, verdict reason, closing reason and timing has words in ru and en", () => {
  assert.deepEqual(missing("health.verdict.reason", VOCABULARY.link_freshness), []);
  for (const word of VOCABULARY.link_freshness) assert.ok(FRESH_WORDS.includes(word), `health view knows ${word}`);
  assert.deepEqual(missing("ipc", VOCABULARY.ipc_error_codes), []);
  assert.deepEqual(missing("verdict.reason", VOCABULARY.verdict_reasons), []);
  assert.deepEqual(missing("prompt.closed", VOCABULARY.prompt_closed_reasons), []);
  assert.deepEqual(missing("prompt.band", VOCABULARY.prompt_timings), []);
  const prompt = { timing: "before", capability: "net" };
  for (const locale of LOCALES) {
    for (const code of VOCABULARY.ipc_error_codes) assert.doesNotMatch(ipcErrorText(code, T[locale]), /\[\[|\{\w+\}/, `${locale} ipc ${code}`);
    for (const reason of VOCABULARY.prompt_closed_reasons) assert.doesNotMatch(promptClosedText(reason, prompt, T[locale]), /\[\[/);
    for (const timing of VOCABULARY.prompt_timings) assert.ok(T[locale].has(promptBand(timing).key), `${locale} band ${timing}`);
  }
});

test("every source, source state, capability, enforcement and network scope has words in ru and en", () => {
  assert.deepEqual(missing("source", VOCABULARY.source_ids), []);
  assert.deepEqual(missing("srcstate", VOCABULARY.source_states), []);
  assert.deepEqual(missing("cap", VOCABULARY.capabilities), []);
  assert.deepEqual(missing("enf", VOCABULARY.enforcements), []);
  assert.deepEqual(missing("netscope", VOCABULARY.net_scopes), []);
});

test("every clipboard write class and every session state is worded through sentences.js", () => {
  missingKeys.clear();
  for (const locale of LOCALES) {
    for (const cls of VOCABULARY.clipboard_write_classes) {
      const kind = { type: "clipboard_write", writer: { pid: 5, created: "134090399000000000" }, class: cls, calls: 1,
        rewrite: cls === "suspected_rewrite" ? { judged_by: { pid: 6, created: "134090399000000000" }, sequence_before: 1, sequence_after: 2 } : null };
      const described = describeRecord(observationRecord(kind), T[locale], CTX);
      assert.notEqual(described.variant, "clipboard_write.unknown_class", `${locale} ${cls}`);
      assert.doesNotMatch(partsToText(described.sentence), /\[\[|\{\w+\}/);
    }
    for (const state of VOCABULARY.session_states) {
      for (const remote of [true, false]) {
        const described = describeRecord(observationRecord({ type: "session_changed", session: 2, state, remote, client_address: null }), T[locale], CTX);
        assert.equal(described.variant, `session_changed.${remote ? "remote" : "local"}.${state}`, `${locale} ${state}`);
        assert.doesNotMatch(partsToText(described.sentence), /\[\[|\{\w+\}/);
      }
    }
  }
  assert.deepEqual([...missingKeys], []);
});

test("every risk code of risk-codes.json has words in ru and en", () => {
  assert.deepEqual(missing("level", RISK.levels.map((level) => level.level)), []);
  assert.deepEqual(missing("risk", RISK.reasons.map((reason) => reason.code)), []);
  assert.ok(RISK.reasons.some((reason) => reason.code === "net.scan_lan"), "model v4 reasons are in the catalog");
  assert.deepEqual(missing("risk", RISK.patterns.map((pattern) => pattern.code)), []);
  assert.deepEqual(missing("pattern", RISK.patterns.map((pattern) => pattern.code)), []);
  assert.deepEqual(missing("basis", RISK.clipper_bases.map((basis) => basis.code)), []);
  assert.deepEqual(missing("alt", RISK.alternatives.map((alternative) => alternative.code)), []);
  for (const locale of LOCALES) {
    const reasons = riskReasons({ reasons: RISK.reasons.map((reason) => ({ code: reason.code, weight: reason.weight })) }, T[locale]);
    assert.ok(reasons.every((reason) => reason.label !== null), `${locale}: every reason has a label`);
    const alternatives = riskAlternatives({ alternatives: RISK.alternatives.map((alternative) => alternative.code) }, T[locale]);
    assert.ok(alternatives.every((alternative) => alternative.label !== null), `${locale}: every alternative has a label`);
  }
});
