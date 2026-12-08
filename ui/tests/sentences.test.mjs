// RADAR-13 · sentences.js: the wording rules of model v2, v3, v4 and v5.
//
// Every ObservationKind, every clipboard write class and every prompt timing
// is worded in both languages, and the honesty rules hold:
//   * render and synthesized_by_read are never worded as a write;
//   * suspected_rewrite is a suspicion and carries its alternatives;
//   * a hook that does not see keystrokes is never keyboard interception;
//   * a network record without a process names the file and says the instance is unknown;
//   * signature "unknown" is never "не подписана" / "unsigned";
//   * a prompt after the fact never offers to "forbid".
import { test } from "node:test";
import assert from "node:assert/strict";

import { createTranslator, missingKeys, partsToText } from "../js/i18n/index.js";
import { CAPABILITIES, CLIPBOARD_WRITE_CLASSES, OBSERVATION_TYPES, PROMPT_CLOSED_REASONS, PROMPT_TIMINGS } from "../js/model.js";
import {
  describeRecord, ipcErrorText, offerLabel, offerNotes, promptBand, promptClosedText, promptStatement, REWRITE_ALTERNATIVES,
  reasonWords, riskAlternatives, signatureWording, sourceReasonLabel, stateWordKey, timeoutPhrase,
} from "../js/sentences.js";
import { ANOTHER_USER, capabilityOf, familyOf, hookSeesKeystrokes, IPC_ERROR_CODES, isStartupGap, rawInputClass, SOURCE_STARTUP_MS } from "../js/model.js";
import { attentionSummary, buildFeed } from "../js/feed.js";
import { errorKeepsPrompt } from "../js/sentences.js";
import { REQUEST_TIMEOUT_MS } from "../js/transport/timeout.js";

const LOCALES = ["ru", "en"];
const T = { ru: createTranslator("ru"), en: createTranslator("en") };
const NOW = Date.UTC(2026, 11, 6, 14, 13, 2);
const CTX = { nowUtcMs: NOW, timeZone: "UTC" };
const KEY = { pid: 4242, created: "134090399820000000" };
const OTHER = { pid: 77, created: "134090399000000000" };

const APP = {
  key: "app-notes", path: "C:\\Users\\user\\AppData\\Local\\Notes\\Notes.exe", path_class: "user_profile",
  sha256: null, signature: "unknown", signer: null, package_family: null, service: null, file_version: null,
};

function record(kind, options = {}) {
  const at = { utc_ms: NOW - 60_000, mono_ns: "1000" };
  return {
    schema: 1, seq: options.seq ?? 100, boot: "boot-1", generation: 1, at, policy_version: 3,
    body: {
      type: "observation",
      observation: { at, source: options.source ?? "win32k_clipboard", evidence: options.evidence ?? "observed", kind },
      app: options.app === undefined ? APP : options.app, verdict: null, risk: options.risk ?? null,
    },
    prev: "0".repeat(64), hash: "1".repeat(64),
  };
}

/** One sample of every ObservationKind. */
const SAMPLES = {
  security: { type: "security", event: { family: "protection", kind: "protection_changed", process: null,
    object: "Defender real-time protection", origin: "event_log", flags: ["disabled"], count: 1 } },
  clipboard_read: { type: "clipboard_read", caller: KEY, owner: OTHER, sequence: 5, calls: 2 },
  clipboard_write: { type: "clipboard_write", writer: KEY, class: "write", calls: 1, rewrite: null },
  windows_hook: { type: "windows_hook", process: KEY, hook_type: 13, module: null, succeeded: true },
  raw_input_registration: { type: "raw_input_registration", process: KEY, usage_page: 1, usage: 6, flags: 0x100, windows: 1, visible_windows: 0, succeeded: true },
  key_state_polling: { type: "key_state_polling", process: KEY, background_calls: 900, ms_since_last_key: 15 },
  network_attempt: {
    type: "network_attempt", process: KEY, image: "\\Device\\HarddiskVolume3\\Users\\user\\AppData\\Local\\Notes\\Notes.exe",
    direction: "outbound", protocol: 6, remote_address: "203.0.113.24", remote_port: 443, local_port: 50871, blocked: true, existing_connection: false,
  },
  process_started: { type: "process_started", process: KEY, parent: OTHER, creator: OTHER, image: "C:\\Windows\\System32\\cmd.exe", session: 1 },
  process_seen: { type: "process_seen", process: KEY, parent: null, image: "C:\\Windows\\explorer.exe", session: 1 },
  process_exited: { type: "process_exited", process: KEY, exit_code: 0 },
  session_changed: { type: "session_changed", session: 2, state: "active", remote: true, client_address: "198.51.100.7" },
  source_state_changed: { type: "source_state_changed", source: "wfp", from: "working", to: "unavailable", reason: "wfp.access_denied" },
  coverage_gap: { type: "coverage_gap", source: "win32k_clipboard", from_utc_ms: NOW - 240_000, to_utc_ms: NOW - 116_000, lost_events: null, reason: "etw.session_stopped" },
  self_test: { type: "self_test", source: "win32k_keyboard", passed: false },
  port_scan: {
    type: "port_scan", remote_address: "192.168.1.23", scope: "lan", protocols: [6], local_ports: [22, 80, 135, 139, 443, 445],
    port_sweep: { ports: 18, window_ms: 41_000 }, scanner: null,
  },
  inbound_summary: {
    type: "inbound_summary", from_utc_ms: NOW - 120_000, to_utc_ms: NOW - 60_000, drops: 40, remotes: 2, lan_drops: 0,
    internet_drops: 40, scan_prevention_drops: 31, firewall_drops: 9, suppressed_alerts: 1,
  },
};

function words(described) {
  return {
    sentence: partsToText(described.sentence),
    meta: described.meta.map((fragment) => partsToText(fragment)).join(" · "),
  };
}

function assertWorded(described, label) {
  const { sentence, meta } = words(described);
  assert.ok(sentence.length > 8, `${label}: empty sentence`);
  for (const text of [sentence, meta]) {
    assert.doesNotMatch(text, /\[\[|\{\w+\}/, `${label}: unresolved key or placeholder in "${text}"`);
  }
}

test("every ObservationKind is worded in both languages without a missing key", () => {
  assert.deepEqual(Object.keys(SAMPLES).sort(), [...OBSERVATION_TYPES].sort(), "a sample for every kind");
  missingKeys.clear();
  for (const locale of LOCALES) {
    for (const [type, kind] of Object.entries(SAMPLES)) {
      for (const app of [APP, null]) {
        const described = describeRecord(record(kind, { app }), T[locale], CTX);
        assertWorded(described, `${locale} ${type} ${app ? "app" : "no app"}`);
        assert.notEqual(described.variant, "unknown_observation", `${type} is known`);
      }
    }
  }
  assert.deepEqual([...missingKeys], []);
});

test("every clipboard write class is worded, in both forms (program and process number)", () => {
  missingKeys.clear();
  for (const locale of LOCALES) {
    for (const klass of CLIPBOARD_WRITE_CLASSES) {
      for (const app of [APP, null]) {
        const described = describeRecord(record({ ...SAMPLES.clipboard_write, class: klass }, { app }), T[locale], CTX);
        assertWorded(described, `${locale} ${klass} ${app ? "app" : "no app"}`);
        assert.equal(described.variant, `clipboard_write.${klass}`);
      }
    }
  }
  assert.deepEqual([...missingKeys], []);
});

const WRITE_WORDS = {
  ru: /измени(л|ла|ло)|записал|запись\b|заменил|положил/i,
  en: /\bwr(ote|ites?|itten)\b|\bchanged\b|\breplaced\b|\bput\b/i,
};

test("render and synthesized_by_read are never worded as a write", () => {
  for (const locale of LOCALES) {
    for (const klass of ["render", "synthesized_by_read"]) {
      for (const app of [APP, null]) {
        const described = describeRecord(record({ ...SAMPLES.clipboard_write, class: klass }, { app }), T[locale], CTX);
        const { sentence } = words(described);
        assert.doesNotMatch(sentence, WRITE_WORDS[locale], `${locale} ${klass}: "${sentence}"`);
        assert.notEqual(described.state, "attention");
        assert.equal(described.significant, false, `${klass} is not significant by itself`);
      }
    }
    // A conversion Windows made for a reader is filed under READING, and is not a use of clip.write.
    const synthesized = describeRecord(record({ ...SAMPLES.clipboard_write, class: "synthesized_by_read" }), T[locale], CTX);
    assert.equal(synthesized.capability, null);
    assert.equal(synthesized.family, "clip.read");
    assert.match(words(synthesized).meta, locale === "ru" ? /выведено|не менял/ : /derived|did not change/);
    const render = describeRecord(record({ ...SAMPLES.clipboard_write, class: "render" }), T[locale], CTX);
    assert.match(words(render).meta, locale === "ru" ? /не новая запись/ : /not a new write/);
  }
});

test("suspected_rewrite is a suspicion with its alternatives", () => {
  for (const locale of LOCALES) {
    const t = T[locale];
    const described = describeRecord(record({ ...SAMPLES.clipboard_write, class: "suspected_rewrite" }, { evidence: "hypothesis" }), t, CTX);
    assert.equal(described.state, "attention");
    assert.equal(described.needsAttention, true);
    assert.equal(described.significant, true);
    assert.match(words(described).sentence, locale === "ru" ? /^Подозрение: .*возможно/ : /^Suspicion: .*may have/);
    assert.deepEqual(described.alternatives, [...REWRITE_ALTERNATIVES]);
    const alternatives = riskAlternatives({ alternatives: ["clipboard_manager", "a_code_from_a_newer_service"] }, t, described.alternatives);
    assert.deepEqual(alternatives.map((item) => item.code),
      ["clipboard_manager", "a_code_from_a_newer_service", "clipboard_cleared_by_another_program", "remote_desktop_client"]);
    for (const item of alternatives.filter((entry) => entry.code !== "a_code_from_a_newer_service")) assert.ok(item.label, `${locale} alt.${item.code}`);
    assert.equal(alternatives.find((entry) => entry.code === "a_code_from_a_newer_service").label, null, "an unknown code stays a code");
  }
});

test("denied is information, not a prevention by RADAR-13", () => {
  for (const locale of LOCALES) {
    const described = describeRecord(record({ ...SAMPLES.clipboard_write, class: "denied" }), T[locale], CTX);
    assert.equal(described.state, "fact");
    assert.match(words(described).meta, locale === "ru" ? /не RADAR-13/ : /not by RADAR-13/);
  }
});

test("only hook types 2, 13, 3 and 0 are keyboard interception; others are information", () => {
  for (const locale of LOCALES) {
    const t = T[locale];
    for (const hookType of [2, 13, 3, 0]) {
      const described = describeRecord(record({ ...SAMPLES.windows_hook, hook_type: hookType }), t, CTX);
      assert.equal(described.capability, "kbd.hook", `type ${hookType}`);
      assert.match(words(described).sentence, locale === "ru" ? /видит нажатия клавиш/ : /sees keystrokes/);
    }
    for (const hookType of [-1, 1, 4, 5, 6, 7, 9, 10, 11, 12, 14, 42]) {
      for (const succeeded of [true, false]) {
        const described = describeRecord(record({ ...SAMPLES.windows_hook, hook_type: hookType, succeeded }), t, CTX);
        const { sentence, meta } = words(described);
        assert.equal(described.capability, null, `type ${hookType} is not kbd.hook`);
        assert.equal(described.family, null, `type ${hookType} is not in the keyboard family`);
        assert.doesNotMatch(sentence, locale === "ru" ? /который видит нажатия/ : /which sees keystrokes/, `${locale} ${hookType}: ${sentence}`);
        // "interception" may appear only negated ("это не перехват клавиатуры" / "not keyboard interception")
        assert.doesNotMatch(`${sentence} ${meta}`, locale === "ru" ? /(?<!не )перехват/ : /(?<!not (keyboard )?)intercept/i, `${locale} ${hookType}`);
        assert.equal(described.significant, false);
      }
    }
    // the hook type is shown by its symbolic name
    const named = describeRecord(record({ ...SAMPLES.windows_hook, hook_type: 14 }), t, CTX);
    assert.match(words(named).sentence, /WH_MOUSE_LL/);
    const unnamed = describeRecord(record({ ...SAMPLES.windows_hook, hook_type: 42 }), t, CTX);
    assert.match(words(unnamed).sentence, locale === "ru" ? /тип 42/ : /type 42/);
  }
});

test("a network record without a process names the file and says the instance is unknown", () => {
  for (const locale of LOCALES) {
    const described = describeRecord(record({ ...SAMPLES.network_attempt, process: null }, { app: null, source: "wfp" }), T[locale], CTX);
    const { sentence, meta } = words(described);
    assert.match(sentence, /Notes\.exe/, sentence);
    assert.match(meta, locale === "ru" ? /какой экземпляр, неизвестно/ : /which instance is not known/);
    assert.equal(described.state, "prevented");
    assert.equal(described.capability, "net");
    // with neither a process nor a file name nothing is invented
    const nameless = describeRecord(record({ ...SAMPLES.network_attempt, process: null, image: null }, { app: null, source: "wfp" }), T[locale], CTX);
    assert.match(words(nameless).sentence, /203\.0\.113\.24:443/);
    assert.doesNotMatch(words(nameless).sentence, /Notes/);
  }
});

test("a cut existing connection is a fact that says lifting the restriction does not restore it", () => {
  for (const locale of LOCALES) {
    const described = describeRecord(record({ ...SAMPLES.network_attempt, existing_connection: true }, { source: "wfp" }), T[locale], CTX);
    assert.equal(described.state, "fact");
    assert.equal(described.significant, true);
    assert.match(words(described).meta, locale === "ru" ? /не вернёт/ : /will not bring the connection back/);
  }
});

test("a creator other than the parent is stated", () => {
  const described = describeRecord(record({ ...SAMPLES.process_started, creator: { pid: 999, created: "134090399000000001" } }), T.ru, CTX);
  assert.equal(described.variant, "process_started.other_creator");
  assert.match(words(described).meta, /999/);
  const same = describeRecord(record(SAMPLES.process_started), T.ru, CTX);
  assert.equal(same.variant, "process_started");
});

test("signature unknown is never worded as unsigned", () => {
  for (const app of [APP, { ...APP, signature: undefined }, { ...APP, signature: "from_the_future" }, null]) {
    const wording = signatureWording(app);
    assert.equal(wording.state, "unknown");
    assert.equal(T.ru(wording.key), "подпись не проверена");
    for (const locale of LOCALES) {
      for (const key of [wording.key, wording.titleKey, `drawer.signer.${wording.state}`]) {
        const text = T[locale](key);
        assert.doesNotMatch(text, locale === "ru" ? /^не подписан|файл не подписан|нет подписи/i : /^unsigned|\bis unsigned\b|not signed/i, `${locale} ${key}: ${text}`);
      }
    }
  }
  assert.equal(signatureWording({ ...APP, signature: "unsigned" }).key, "signer.unsigned");
  assert.equal(signatureWording({ ...APP, signature: "trusted", signer: { subject: "Example Publisher", trusted: true } }).subject, "Example Publisher");
});

// ---------------------------------------------------------------- prompts

const FORBID = { ru: /запрет|запрещ|блок/i, en: /\bdeny\b|forbid|\bblock/i };
const TERMS = [{ type: "forever" }, { type: "until", utc_ms: NOW + 600_000 }, { type: "until_reboot", boot: "boot-1" }];

test("every prompt timing has a band, a statement and a timeout phrase", () => {
  missingKeys.clear();
  for (const locale of LOCALES) {
    const t = T[locale];
    for (const timing of PROMPT_TIMINGS) {
      const band = promptBand(timing);
      assert.notEqual(band.state, "unknown");
      assert.ok(t(band.key).length > 3);
      for (const capability of CAPABILITIES) {
        const prompt = { timing, capability, on_timeout: timing === "before" ? "deny" : "ask", offers: [] };
        assert.ok(partsToText(promptStatement(prompt, capability, t)).length > 10);
        assert.ok(timeoutPhrase(prompt, t).length > 10);
      }
    }
  }
  assert.deepEqual([...missingKeys], []);
});

test("a prompt after the fact never offers to forbid; before the action a denial keeps the block", () => {
  for (const locale of LOCALES) {
    const t = T[locale];
    for (const timing of ["after", "suspicion", "protection_problem"]) {
      for (const primary of CAPABILITIES) {
        for (const capability of CAPABILITIES) {
          for (const term of TERMS) {
            const label = offerLabel({ capability, decision: "deny", term }, { timing, primary, nowUtcMs: NOW, timeZone: "UTC" }, t);
            assert.doesNotMatch(label, FORBID[locale], `${locale} ${timing} ${primary}/${capability}: "${label}"`);
            assert.doesNotMatch(label, /\[\[/);
          }
        }
      }
    }
    for (const term of TERMS) {
      const label = offerLabel({ capability: "net", decision: "deny", term }, { timing: "before", primary: "net", nowUtcMs: NOW, timeZone: "UTC" }, t);
      assert.match(label, FORBID[locale], `${locale} before: "${label}"`);
    }
    // before the action, but the offer concerns another capability: a restriction from now on
    const other = offerLabel({ capability: "net", decision: "deny", term: TERMS[0] }, { timing: "before", primary: "clip.read", nowUtcMs: NOW, timeZone: "UTC" }, t);
    assert.doesNotMatch(other, FORBID[locale]);
  }
});

test("allow labels follow the timing and carry the term", () => {
  const t = T.ru;
  assert.equal(offerLabel({ capability: "net", decision: "allow", term: { type: "forever" } }, { timing: "before", primary: "net", nowUtcMs: NOW, timeZone: "UTC" }, t), "Разрешать всегда");
  assert.equal(offerLabel({ capability: "net", decision: "allow", term: TERMS[1] }, { timing: "before", primary: "net", nowUtcMs: NOW, timeZone: "UTC" }, t), "Разрешить до 14:23");
  assert.equal(offerLabel({ capability: "clip.read", decision: "allow", term: { type: "forever" } }, { timing: "after", primary: "clip.read", nowUtcMs: NOW, timeZone: "UTC" }, t), "Больше не спрашивать");
});

test("network offers carry the cut and reconnect notes", () => {
  assert.deepEqual(offerNotes({ offers: [{ capability: "net", decision: "deny", term: TERMS[0] }, { capability: "net", decision: "allow", term: TERMS[0] }] }),
    ["prompt.net.cut", "prompt.net.reconnect"]);
  assert.deepEqual(offerNotes({ offers: [{ capability: "clip.read", decision: "allow", term: TERMS[0] }] }), []);
});

test("the deny offer is filled only where tightening is the point: before, a suspicion, or a risk of at least attention", async () => {
  const { primaryOfferIndex } = await import("../js/sentences.js");
  const offers = [{ capability: "kbd.raw", decision: "allow", term: TERMS[0] }, { capability: "net", decision: "deny", term: TERMS[0] }];
  assert.equal(primaryOfferIndex({ offers, timing: "before", risk: null }), 1);
  assert.equal(primaryOfferIndex({ offers, timing: "suspicion", risk: { level: "info" } }), 1);
  assert.equal(primaryOfferIndex({ offers, timing: "after", risk: { level: "attention" } }), 1);
  assert.equal(primaryOfferIndex({ offers, timing: "after", risk: { level: "suspicious" } }), 1);
  // a quiet after-question: a filled «cut the network» would recommend breaking a normal program
  assert.equal(primaryOfferIndex({ offers, timing: "after", risk: { level: "info" } }), -1);
  assert.equal(primaryOfferIndex({ offers, timing: "after", risk: null }), -1);
  assert.equal(primaryOfferIndex({ offers: [offers[0]], timing: "before" }), -1, "no deny offer, no primary");
  assert.equal(primaryOfferIndex(null), -1);
});

test("every prompt_closed reason and every IpcErrorCode has words in both languages", () => {
  missingKeys.clear();
  for (const locale of LOCALES) {
    const t = T[locale];
    const texts = new Set();
    for (const reason of PROMPT_CLOSED_REASONS) {
      const text = promptClosedText(reason, { timing: "after", on_timeout: "ask" }, t);
      assert.ok(text.length > 10);
      texts.add(text);
    }
    assert.equal(texts.size, PROMPT_CLOSED_REASONS.length, "each reason says something different");
    assert.match(promptClosedText("from_the_future", { timing: "after", on_timeout: "ask" }, t), /from_the_future/);
    for (const errorCode of [...IPC_ERROR_CODES, "no_reply", "not_connected", "bad_request"]) {
      assert.ok(t.has(`ipc.${errorCode}`), `${locale} ipc.${errorCode}`);
    }
    assert.match(ipcErrorText("policy_refused", t), locale === "ru" ? /не допускают/ : /do not permit/);
    assert.match(ipcErrorText("store_full", t), locale === "ru" ? /заполнено/ : /is full/);
    assert.match(ipcErrorText("something_new", t), /something_new/);
  }
  assert.deepEqual([...missingKeys], []);
});

// ---------------------------------------------------------------- review 2: what the wire may say

test("a network record with no direction, protocol or address says so and guesses nothing", () => {
  missingKeys.clear();
  for (const locale of LOCALES) {
    for (const blocked of [true, false]) {
      const kind = { ...SAMPLES.network_attempt, direction: null, protocol: null, remote_address: null, remote_port: null, blocked };
      for (const app of [APP, null]) {
        const described = describeRecord(record(kind, { app, source: "wfp" }), T[locale], CTX);
        assertWorded(described, `${locale} null network ${blocked}`);
        const { sentence, meta } = words(described);
        assert.equal(described.variant, blocked ? "network_attempt.blocked" : "network_attempt.passed");
        assert.doesNotMatch(sentence, locale === "ru" ? /исходящ|входящ/i : /outbound|inbound/i, "no direction is invented");
        assert.doesNotMatch(`${sentence} ${meta}`, /протокол 0|protocol 0|:0\b|undefined|null/);
        assert.match(meta, locale === "ru" ? /направление Windows не сообщила/ : /did not report the direction/);
        assert.match(meta, locale === "ru" ? /протокол Windows не сообщила/ : /did not report the protocol/);
        assert.match(sentence, locale === "ru" ? /адрес не сообщён/ : /address not reported/);
      }
    }
  }
  assert.deepEqual([...missingKeys], []);
});

test("a passed network attempt is an attempt, not a made connection", () => {
  const kind = { ...SAMPLES.network_attempt, blocked: false };
  assert.match(words(describeRecord(record(kind, { source: "wfp" }), T.ru, CTX)).sentence, /попыталась подключиться/);
  assert.match(words(describeRecord(record(kind, { source: "wfp" }), T.en, CTX)).sentence, /attempted to connect/);
});

test("an ended session is worded", () => {
  missingKeys.clear();
  for (const locale of LOCALES) {
    for (const remote of [true, false]) {
      const described = describeRecord(record({ ...SAMPLES.session_changed, state: "ended", remote }, { source: "wts" }), T[locale], CTX);
      assert.equal(described.variant, `session_changed.${remote ? "remote" : "local"}.ended`);
      assert.match(words(described).sentence, locale === "ru" ? /завершён/ : /ended/);
    }
  }
  assert.deepEqual([...missingKeys], []);
});

test("a suspicion about an observed action is not called «не факт»", () => {
  const risk = { score: 70, level: "suspicious", reasons: [], alternatives: [] };
  const observed = describeRecord(record(SAMPLES.clipboard_read, { risk }), T.ru, CTX);
  assert.equal(observed.state, "attention");
  assert.equal(stateWordKey(observed), "state.attention.observed.long");
  assert.equal(T.ru(stateWordKey(observed)), "Подозрение");
  const hypothesis = describeRecord(record(SAMPLES.clipboard_read, { evidence: "hypothesis" }), T.ru, CTX);
  assert.equal(stateWordKey(hypothesis), "state.attention.long");
});

test("a denial for an observed-only capability is worded as a warning, and a hold before the action needs prevent_before", () => {
  for (const locale of LOCALES) {
    const t = T[locale];
    const enforcement = (capability) => (capability === "net" ? "prevent_before" : "warn");
    const warn = offerLabel({ capability: "clip.read", decision: "deny", term: TERMS[0] }, { timing: "after", primary: "clip.read", nowUtcMs: NOW, timeZone: "UTC", enforcement }, t);
    assert.match(warn, locale === "ru" ? /Всегда предупреждать/ : /Always warn/);
    assert.doesNotMatch(warn, FORBID[locale]);
    const net = offerLabel({ capability: "net", decision: "deny", term: TERMS[0] }, { timing: "before", primary: "net", nowUtcMs: NOW, timeZone: "UTC", enforcement }, t);
    assert.match(net, FORBID[locale], "an enforced denial keeps its words");
    // a "before" prompt about a capability that is only warned about cannot claim a block
    assert.deepEqual(promptBand("before", "warn"), { state: "unknown", key: "prompt.band.before_unconfirmed" });
    assert.equal(promptBand("before", "prevent_before").state, "prevented");
    assert.equal(promptBand("before").state, "prevented", "unknown enforcement keeps the service's word");
    const statement = partsToText(promptStatement({ timing: "before" }, "clip.read", t, "warn"));
    assert.doesNotMatch(statement, locale === "ru" ? /остановил/ : /stopped this/);
  }
});

test("suffixed reason codes are worded, and an unknown one is said to be unknown", () => {
  for (const locale of LOCALES) {
    const t = T[locale];
    assert.ok(sourceReasonLabel("pipe.connect_failed (os error 5)", t));
    assert.ok(sourceReasonLabel("link.refused.unauthorized", t));
    const parts = reasonWords("pipe.read_failed (os error 109)", t);
    assert.match(partsToText(parts), /os error 109/);
    const unknown = partsToText(reasonWords("etw.from_the_future", t));
    assert.match(unknown, /etw\.from_the_future/);
    assert.match(unknown, locale === "ru" ? /неизвестн/ : /no words/);
  }
});

test("the what-happened count keeps protection problems apart and does not drop records stamped ahead of the page clock", () => {
  const attention = { score: 40, level: "attention", reasons: [], alternatives: [] };
  const at = (offsetMs, record) => ({ ...record, at: { utc_ms: NOW + offsetMs, mono_ns: "1" } });
  const records = [
    at(-60_000, record(SAMPLES.clipboard_read, { risk: attention, seq: 1 })),
    at(-50_000, record(SAMPLES.coverage_gap, { risk: attention, seq: 2, app: null })),
    // the service's clock is 30 s ahead of this computer's: the record is newer than "now"
    at(30_000, record(SAMPLES.clipboard_read, { risk: { ...attention, level: "suspicious" }, seq: 3 })),
  ];
  const summary = attentionSummary(records, T.ru, CTX);
  assert.equal(summary.total, 3);
  assert.equal(summary.problems, 1, "a gap is a protection problem, not a fact");
  assert.equal(summary.facts, 1);
  assert.equal(summary.suspicions, 1);
  assert.equal(summary.ahead, 1);
  assert.equal(summary.facts + summary.suspicions + summary.prevented + summary.problems, summary.total);
});

test("the what-happened figure counts what the chart can show; records without a lane are counted apart", () => {
  // A hook on window messages (WH_CALLWNDPROC, type 4) cannot see keystrokes: it has no lane on the chart.
  const attention = { score: 40, level: "attention", reasons: [], alternatives: [] };
  const at = (offsetMs, record) => ({ ...record, at: { utc_ms: NOW + offsetMs, mono_ns: "1" } });
  const records = [
    at(-60_000, record(SAMPLES.clipboard_read, { risk: attention, seq: 1 })),
    at(-55_000, record({ ...SAMPLES.windows_hook, hook_type: 4 }, { risk: attention, seq: 2 })),
    at(-54_000, record({ ...SAMPLES.windows_hook, hook_type: 4 }, { risk: attention, seq: 3 })),
    at(-53_000, record(SAMPLES.process_started, { risk: attention, seq: 4 })),
    at(-52_000, record({ ...SAMPLES.windows_hook, hook_type: 13 }, { risk: attention, seq: 5 })),
    at(-50_000, record(SAMPLES.coverage_gap, { risk: attention, seq: 6, app: null })),
  ];
  for (const locale of LOCALES) {
    const summary = attentionSummary(records, T[locale], CTX);
    assert.equal(summary.total, 3, "the clipboard read, the keyboard hook and the gap");
    assert.equal(summary.other, 3, "two window-message hooks and a process start");
    assert.equal(summary.problems, 1);
    assert.equal(summary.facts + summary.suspicions + summary.prevented + summary.problems, summary.total);
  }
});

// ---------------------------------------------------------------- model v3 and v4 wording

const SCAN_LAN_RISK = { score: 60, level: "suspicious", reasons: [{ code: "net.scan_lan", weight: 60 }], alternatives: ["device_discovery"] };
const SCAN_NET_RISK = { score: 0, level: "info", reasons: [{ code: "net.scan_internet", weight: 0 }], alternatives: ["internet_background_scanning"] };
const scanRecord = (kind, risk) => record(kind, { app: null, risk, source: "wfp_inbound", evidence: "derived" });

test("a port scan names an address, not a device, and Windows — not RADAR-13 — refused the attempts", () => {
  missingKeys.clear();
  const lan = describeRecord(scanRecord(SAMPLES.port_scan, SCAN_LAN_RISK), T.ru, CTX);
  const { sentence, meta } = words(lan);
  assert.equal(sentence, "С адреса 192.168.1.23 (локальная сеть) за 41 с обращались к 18 разным портам этого компьютера; Windows отклонила эти обращения.");
  assert.match(meta, /фильтры Windows/);
  assert.equal(lan.state, "attention", "a scan from the local network is a suspicion");
  assert.equal(lan.significant, true);
  assert.equal(stateWordKey(lan), "state.attention.observed.long", "the refusals were observed, the intent is the suspicion");
  assert.doesNotMatch(sentence, /атак|злоумышл|хакер/i);

  const internet = describeRecord(scanRecord({ ...SAMPLES.port_scan, remote_address: "203.0.113.77", scope: "internet" }, SCAN_NET_RISK), T.ru, CTX);
  assert.equal(internet.state, "fact", "an internet scan is information");
  assert.equal(internet.significant, false, "kept in the history only");
  assert.match(words(internet).sentence, /\(интернет\)/);

  const slow = describeRecord(scanRecord({ ...SAMPLES.port_scan, port_sweep: null, scanner: { failed: 9, succeeded: 0, span_ms: 12_030_000 } }, SCAN_LAN_RISK), T.en, CTX);
  assert.match(words(slow).sentence, /slowly over 3\sh 20\smin: Windows refused 9 first contacts to new ports/);
  assert.deepEqual([...missingKeys], []);
});

test("a port scan claims only what WFP reports: no «every attempt», no «in a row», accepted connections unknown", () => {
  missingKeys.clear();
  const sweep = SAMPLES.port_scan;
  const slowOnly = { ...sweep, port_sweep: null, scanner: { failed: 9, succeeded: 0, span_ms: 12_030_000 } };
  const both = { ...sweep, scanner: { failed: 9, succeeded: 0, span_ms: 12_030_000 } };
  for (const locale of LOCALES) {
    for (const kind of [sweep, slowOnly, both]) {
      const { sentence, meta } = words(describeRecord(scanRecord(kind, SCAN_LAN_RISK), T[locale], CTX));
      // the drop events say nothing about the attempts Windows let through
      assert.doesNotMatch(sentence, locale === "ru" ? /все попытки|подряд|перебрали \d/ : /every attempt|all attempts|in a row/);
      assert.match(meta, locale === "ru" ? /принятые соединения не учитываются/ : /accepted connections not counted/);
    }
  }
  // a scanner source that does report successes says them, and then claims no unseen part
  const succeeded = words(describeRecord(scanRecord({ ...slowOnly, scanner: { failed: 9, succeeded: 2, span_ms: 600_000 } }, SCAN_LAN_RISK), T.ru, CTX));
  assert.match(succeeded.meta, /ещё 2 обращения к новым портам прошли/);
  assert.doesNotMatch(succeeded.meta, /о принятых подключениях/);
  const one = words(describeRecord(scanRecord({ ...sweep, port_sweep: { ports: 1, window_ms: 2_000 } }, SCAN_LAN_RISK), T.ru, CTX));
  assert.match(one.sentence, /обращались к 1 порту /);
  assert.deepEqual([...missingKeys], []);
});

test("an inbound summary: the minute as a span, the scan-prevention count only while Windows reported it, saturated counters as lower bounds", async () => {
  const { U32_MAX, inboundSaturated, scanEventsWereOff } = await import("../js/sentences.js");
  missingKeys.clear();
  const en = words(describeRecord(scanRecord(SAMPLES.inbound_summary, null), T.en, CTX));
  assert.match(en.sentence, /^Between \d\d:\d\d and \d\d:\d\d, Windows' filters dropped 40 inbound packets/);
  const ru = words(describeRecord(scanRecord(SAMPLES.inbound_summary, null), T.ru, CTX));
  assert.match(ru.sentence, /^С \d\d:\d\d до \d\d:\d\d фильтры Windows отбросили/);

  // the setting was off during the minute and nothing came from scan prevention: never «защита 0»
  const quiet = { ...SAMPLES.inbound_summary, drops: 9, internet_drops: 9, scan_prevention_drops: 0, firewall_drops: 9, suppressed_alerts: 0 };
  const off = { ...CTX, scanEventsOff: () => true };
  assert.equal(scanEventsWereOff(quiet, off), true);
  assert.equal(scanEventsWereOff(quiet, CTX), false, "without knowledge of the setting nothing is claimed");
  assert.equal(scanEventsWereOff({ ...quiet, scan_prevention_drops: 3 }, off), false, "a reported count is a report");
  const offRu = words(describeRecord(scanRecord(quiet, null), T.ru, off));
  assert.match(offRu.meta, /настройка была выключена/);
  assert.doesNotMatch(offRu.meta, /защита от сканирования портов 0/);
  const onRu = words(describeRecord(scanRecord(quiet, null), T.ru, CTX));
  assert.match(onRu.meta, /защита от сканирования портов 0, правила брандмауэра 9/);

  // u32 counters saturate at 4 294 967 295 (observation.rs): the number is a lower bound
  const full = { ...SAMPLES.inbound_summary, drops: U32_MAX, internet_drops: U32_MAX, firewall_drops: U32_MAX };
  assert.equal(inboundSaturated(full), true);
  assert.equal(inboundSaturated(SAMPLES.inbound_summary), false);
  for (const locale of LOCALES) {
    const { sentence, meta } = words(describeRecord(scanRecord(full, null), T[locale], CTX));
    assert.match(`${sentence} ${meta}`, /≥\s?4[\s\u00a0\u202f,]?294[\s\u00a0\u202f,]?967[\s\u00a0\u202f,]?295/);
    assert.match(meta, locale === "ru" ? /упёрся в свой предел/ : /reached its limit/);
  }
  assert.deepEqual([...missingKeys], []);
});

test("a prompt with nothing on offer is a message, never an invitation to decide", async () => {
  const { isInfoPrompt } = await import("../js/sentences.js");
  const base = { seq: 5, nonce: "n", timing: "after", capability: "clip.read", offers: [], withheld: [], app: APP };
  assert.equal(isInfoPrompt(base), true);
  assert.equal(isInfoPrompt({ ...base, offers: [{ capability: "clip.read", decision: "allow", term: { type: "forever" } }] }), false);
  assert.equal(isInfoPrompt({ ...base, offers: undefined }), false, "a malformed prompt is not called a message");
  for (const locale of LOCALES) {
    const text = partsToText(promptStatement(base, "clip.read", T[locale], "none"));
    assert.doesNotMatch(text, locale === "ru" ? /решит|выберите|разрешить или/i : /decide|choose|allow or/i, text);
  }
});

test("an inbound summary counts drops by scope and by filter and says accepted connections are not counted", () => {
  for (const locale of LOCALES) {
    const described = describeRecord(scanRecord(SAMPLES.inbound_summary, null), T[locale], CTX);
    assert.equal(described.significant, false, "a minute summary is not a feed event");
    assert.equal(described.capability, "net");
    assert.deepEqual(described.span, { from: NOW - 120_000, to: NOW - 60_000 });
    const { sentence, meta } = words(described);
    assert.match(sentence, /40/);
    assert.match(meta, locale === "ru" ? /из интернета 40/ : /from the internet 40/);
    assert.match(meta, locale === "ru" ? /защита от сканирования портов 31, правила брандмауэра 9/ : /port-scanning prevention 31, firewall rules 9/);
    assert.match(meta, locale === "ru" ? /принятые подключения/ : /accepted connections/);
    assert.doesNotMatch(meta, locale === "ru" ? /запоздалые ответы/ : /late replies/, "absent reply_shaped_drops is 0: nothing said");
  }
});

test("model v4b: reply-shaped drops remain a subset left out of the scan search", () => {
  missingKeys.clear();
  const kind = { ...SAMPLES.inbound_summary, reply_shaped_drops: 7 };
  for (const locale of LOCALES) {
    const { sentence, meta } = words(describeRecord(scanRecord(kind, null), T[locale], CTX));
    assert.match(sentence, /40/, "the drops stay the whole count");
    assert.match(meta, locale === "ru"
      ? /из них похожи на запоздалые ответы серверов: 7 — в поиске сканирования не учитываются/
      : /of them looked like late replies from servers: 7 — not counted in the scan search/);
  }
  assert.deepEqual([...missingKeys], []);
});

test("a source narrowed by a setting is said as narrowed, never as a problem; any other partial stays a problem", () => {
  const narrowed = { type: "source_state_changed", source: "wfp_inbound", from: "unavailable", to: "partial", reason: "wfp.scan_events_off" };
  const lost = { ...narrowed, reason: "etw.events_lost" };
  missingKeys.clear();
  for (const locale of LOCALES) {
    const quiet = describeRecord(record(narrowed, { app: null, source: "wfp_inbound" }), T[locale], CTX);
    assert.equal(quiet.variant, "source_state_changed.narrowed");
    assert.equal(quiet.state, "narrowed");
    assertWorded(quiet, `${locale} narrowed`);
    const problem = describeRecord(record(lost, { app: null, source: "wfp_inbound" }), T[locale], CTX);
    assert.notEqual(problem.variant, "source_state_changed.narrowed");
    assert.notEqual(problem.state, "narrowed");
  }
  assert.deepEqual([...missingKeys], []);
});

test("a system-wide setting change is said as RADAR-13's own act, with both values and who asked", () => {
  const changed = {
    schema: 2, seq: 9, boot: "boot-1", generation: 1, at: { utc_ms: NOW - 60_000, mono_ns: "1" }, policy_version: 3,
    body: { type: "system_setting_changed", setting: "wfp.net_event_keywords", before: "0x00000000", after: "0x00000020", by: { sid: "S-1-5-21-1-2-3-1001", session: 1, elevated: true } },
    prev: "0".repeat(64), hash: "1".repeat(64),
  };
  const ru = words(describeRecord(changed, T.ru, CTX));
  assert.equal(ru.sentence, "RADAR-13 изменил общесистемную настройку Windows «события сканирования портов»: было 0x00000000, стало 0x00000020 — по команде администратора, сеанс 1.");
  assert.match(ru.meta, /для всего компьютера/);
  assert.match(ru.meta, /теперь Windows сообщает/);
  const en = words(describeRecord(changed, T.en, CTX));
  assert.match(en.sentence, /system-wide Windows setting “port-scan events”: it was 0x00000000, now 0x00000020/);
  const off = words(describeRecord({ ...changed, body: { ...changed.body, before: "0x00000020", after: "0x00000000" } }, T.ru, CTX));
  assert.match(off.meta, /больше не сообщает/);
  const unknown = words(describeRecord({ ...changed, body: { ...changed.body, setting: "wfp.something_new" } }, T.ru, CTX));
  assert.match(unknown.sentence, /wfp\.something_new/, "a setting this build does not name is shown as its code");
});

test("a suspected rewrite explains its basis, names who judged it and stays a suspicion with alternatives", () => {
  const BROWSER = { pid: 26140, created: "134090399000000000" };
  const kind = { type: "clipboard_write", writer: KEY, class: "suspected_rewrite", calls: 1, rewrite: { judged_by: BROWSER, sequence_before: 7190, sequence_after: 7191 } };
  const ctx = { ...CTX, processName: (key) => (key.pid === BROWSER.pid ? "meridian.exe" : null) };
  for (const locale of LOCALES) {
    const described = describeRecord(record(kind, { evidence: "hypothesis" }), T[locale], ctx);
    const { meta } = words(described);
    assert.equal(described.state, "attention");
    assert.deepEqual(described.alternatives, [...REWRITE_ALTERNATIVES]);
    assert.match(meta, /meridian\.exe/);
    assert.match(meta, /26140/);
    assert.match(meta, /7190/);
    assert.match(meta, /7191/);
  }
  const self = words(describeRecord(record({ ...kind, rewrite: { ...kind.rewrite, judged_by: KEY } }, { evidence: "hypothesis" }), T.ru, CTX));
  assert.match(self.meta, /следующем чтении/);
  const unnamed = words(describeRecord(record(kind, { evidence: "hypothesis" }), T.ru, CTX));
  assert.match(unnamed.meta, /PID 26140/);
});

test("stop reasons: a contained fault is said plainly; the time before the journal is unknown, never «служба не работала»", () => {
  const stop = (reason) => ({
    schema: 2, seq: 4, boot: "b", generation: 1, at: { utc_ms: NOW, mono_ns: "1" }, policy_version: 1,
    body: { type: "service_stop", reason }, prev: "0".repeat(64), hash: "1".repeat(64),
  });
  const fatal = words(describeRecord(stop("service.stop_fatal"), T.ru, CTX));
  assert.match(fatal.sentence, /оборвалась из-за внутреннего сбоя/);
  assert.match(fatal.sentence, /перехватила/);
  for (const reason of ["service.stop_requested", "service.stop_console", "service.stop_scm", "service.stop_system_shutdown"]) {
    for (const locale of LOCALES) {
      const { meta } = words(describeRecord(stop(reason), T[locale], CTX));
      assert.equal(meta.includes(reason), false, `${locale} ${reason} is worded, not shown as a code`);
      // The record carries no WFP mode: installed filters persist, developer filters do not.
      assert.doesNotMatch(meta, locale === "ru" ? /сетевые ограничения сняты/ : /network restrictions lifted/);
    }
  }
  // A stop made on purpose is drawn quiet, never as a protection problem; only the contained fault is one.
  for (const reason of ["service.stop_requested", "service.stop_console", "service.stop_scm", "service.stop_system_shutdown", undefined]) {
    const described = describeRecord(stop(reason), T.ru, CTX);
    assert.equal(described.state, "narrowed", `${reason}`);
    assert.equal(stateWordKey(described), "state.stopped.long");
  }
  assert.match(T.ru("state.stopped.long"), /^Служба остановлена/);
  assert.match(T.en("state.stopped.long"), /^Service stopped/);
  const fault = describeRecord(stop("service.stop_fatal"), T.ru, CTX);
  assert.deepEqual([fault.state, stateWordKey(fault)], ["problem", "state.problem.long"]);
  assert.match(T.ru("reason.coverage.history_unknown"), /^до начала журнала — неизвестно/);
  assert.doesNotMatch(T.ru("reason.coverage.history_unknown"), /не работала/);
  assert.doesNotMatch(T.en("reason.coverage.history_unknown"), /not running/);
});

test("the seconds a source takes to connect after a start are quiet and stay out of the feed; a longer or other gap is a problem", () => {
  const gap = (length, reason) => ({ type: "coverage_gap", source: "wts", from_utc_ms: NOW - 120_000, to_utc_ms: NOW - 120_000 + length, lost_events: null, reason });
  const recordOf = (kind, seq) => record(kind, { app: null, source: "wts", seq });
  for (const locale of LOCALES) {
    // measured live: every source is `not_subscribed` for 4 to 8 s after ServiceStart
    const startup = describeRecord(recordOf(gap(8_000, "not_subscribed"), 3), T[locale], CTX);
    assert.deepEqual([startup.variant, startup.state, startup.significant], ["coverage_gap.startup", "narrowed", false]);
    assert.equal(stateWordKey(startup), "state.startup.long");
    assert.equal(T[locale].has("state.startup.long"), true);
    assert.match(words(startup).sentence, locale === "ru" ? /было недоступно/ : /was unavailable/, "the time without observation is still said");
    for (const kind of [gap(SOURCE_STARTUP_MS + 1, "not_subscribed"), gap(8_000, "etw.session_stopped"), gap(8_000, "events_lost"), gap(-5, "not_subscribed")]) {
      const described = describeRecord(recordOf(kind, 4), T[locale], CTX);
      assert.deepEqual([described.variant, described.state, described.significant], ["coverage_gap", "problem", true], `${kind.reason} ${kind.to_utc_ms - kind.from_utc_ms}`);
      assert.equal(stateWordKey(described), "state.problem.long");
    }
  }
  assert.equal(isStartupGap(gap(SOURCE_STARTUP_MS, "not_subscribed")), true, "the bound is inclusive");
  assert.equal(isStartupGap({ ...gap(8_000, "not_subscribed"), type: "source_state_changed" }), false);
  assert.equal(isStartupGap(null), false);
  // the feed lists the problem gaps of a restart, not the start-up seconds of every source
  const feed = buildFeed([recordOf(gap(9_000, "not_subscribed"), 12), recordOf(gap(SOURCE_STARTUP_MS + 1, "not_subscribed"), 11)], T.ru, CTX);
  assert.deepEqual(feed.map((row) => row.seq), [11]);
});

// ---------------------------------------------------------------- model v5

const journalRecord = (body, seq = 9) => ({
  schema: 2, seq, boot: "boot-1", generation: 1, at: { utc_ms: NOW - 60_000, mono_ns: "1" }, policy_version: 3,
  body, prev: "0".repeat(64), hash: "1".repeat(64),
});

test("a network block that changed with the file is a fact with its rule, the hash and the account; never a prevention", () => {
  const body = {
    type: "net_block_changed", app: "c:\\users\\user\\appdata\\local\\meridian\\meridian.exe", sha256: "ab".repeat(32),
    blocked: true, reason: "content_changed", rule: 4, session: 1,
  };
  missingKeys.clear();
  const ru = describeRecord(journalRecord(body), T.ru, CTX);
  assert.equal(ru.state, "fact");
  assert.equal(ru.variant, "net_block_changed.blocked.content_changed");
  assert.equal(ru.capability, "net");
  assert.equal(ru.significant, true);
  const ruWords = words(ru);
  assert.equal(ruWords.sentence, "Сеть программы meridian.exe снова заблокирована: файл изменился.");
  assert.match(ruWords.meta, /разрешение № 4 привязано к содержимому файла/);
  assert.match(ruWords.meta, /abababababababab…/);
  assert.doesNotMatch(ruWords.meta, /(ab){9}/, "the hash is cut to its first 16 characters");
  assert.match(ruWords.meta, /учётной записи, от имени которой работает программа/);
  assert.equal(words(describeRecord(journalRecord(body), T.en, CTX)).sentence, "Network of meridian.exe blocked again: the file changed.");
  const cases = [
    [{ reason: "content_unknown", sha256: null }, "net_block_changed.blocked.content_unknown", /содержимое файла не удалось проверить/],
    [{ blocked: false, reason: "rule" }, "net_block_changed.open.rule", /снова открыта: файл снова тот, для которого дано разрешение № 4/],
    [{ reason: "rule" }, "net_block_changed.blocked.other", /^Сеть программы meridian\.exe снова заблокирована\.$/],
    [{ blocked: false, reason: "content_changed" }, "net_block_changed.open.other", /^Сеть программы meridian\.exe снова открыта\.$/],
  ];
  for (const [change, variant, sentence] of cases) {
    const described = describeRecord(journalRecord({ ...body, ...change }), T.ru, CTX);
    assert.equal(described.variant, variant);
    assert.match(words(described).sentence, sentence);
    for (const locale of LOCALES) assertWorded(describeRecord(journalRecord({ ...body, ...change }), T[locale], CTX), `${locale} ${variant}`);
  }
  assert.match(words(describeRecord(journalRecord({ ...body, sha256: null }), T.ru, CTX)).meta, /хеш файла при запуске установить не удалось/);
  for (const locale of LOCALES) {
    for (const blocked of [true, false]) {
      const { sentence, meta } = words(describeRecord(journalRecord({ ...body, blocked }), T[locale], CTX));
      assert.doesNotMatch(`${sentence} ${meta}`, /предотвращ|prevent/i, "the record is a policy change, not an action RADAR-13 stopped");
    }
  }
  assert.deepEqual([...missingKeys], []);
});

test("journal retention is said with the removed range and where the checked chain resumes", () => {
  const body = { type: "journal_pruned", from_seq: 1, to_seq: 18_204, segments: 3, bytes: 50_331_648, first_kept_seq: 18_205, first_kept_hash: "c".repeat(64) };
  missingKeys.clear();
  const ru = describeRecord(journalRecord(body, 20_000), T.ru, CTX);
  assert.equal(ru.variant, "journal_pruned");
  assert.equal(ru.state, "fact");
  assert.equal(ru.significant, false);
  const { sentence, meta } = words(ru);
  assert.match(sentence, /1–18\s?204/);
  assert.match(meta, /с записи № 18\s?205/);
  assert.match(words(describeRecord(journalRecord({ ...body, first_kept_seq: null, first_kept_hash: null }), T.ru, CTX)).meta, /не было читаемой записи/);
  for (const locale of LOCALES) assertWorded(describeRecord(journalRecord(body), T[locale], CTX), `${locale} journal_pruned`);
  assert.deepEqual([...missingKeys], []);
});

test("a policy change by another account names «another user», never a SID; a rule names whose processes it binds", () => {
  const rule = {
    id: 15, subject: { app: "c:\\program files\\meridian\\meridian.exe", sha256: null, signer: null, service: null },
    capability: "net", decision: "allow", term: { type: "forever" }, origin_seq: null,
    created_by: { sid: ANOTHER_USER, session: 3, elevated: false }, created_utc_ms: NOW - 3_600_000,
  };
  const policy = (change) => journalRecord({ type: "policy", change });
  missingKeys.clear();
  const machine = words(describeRecord(policy({ type: "rule_added", rule }), T.ru, CTX));
  assert.match(machine.meta, /действует для всех пользователей компьютера/);
  assert.match(machine.meta, /действие другого пользователя, сеанс 3/);
  const mine = words(describeRecord(policy({ type: "rule_added", rule: { ...rule, scope: "user", created_by: { sid: "S-1-5-21-1-2-3-1001", session: 1, elevated: false } } }), T.ru, CTX));
  assert.match(mine.meta, /действует для вашей учётной записи/);
  assert.match(mine.meta, /действие пользователя, сеанс 1/);
  const theirs = words(describeRecord(policy({ type: "rule_added", rule: { ...rule, scope: "user" } }), T.en, CTX));
  assert.match(theirs.meta, /applies for another user's account/);
  assert.match(theirs.meta, /action of another user, session 3/);
  const revoked = words(describeRecord(policy({ type: "rule_revoked", id: 15, by: { sid: ANOTHER_USER, session: 3, elevated: true } }), T.ru, CTX));
  assert.match(revoked.meta, /действие другого пользователя \(администратора\), сеанс 3/);
  const setting = journalRecord({ type: "system_setting_changed", setting: "wfp.net_event_keywords", before: "0x00000000", after: "0x00000020", by: { sid: ANOTHER_USER, session: 2, elevated: true } });
  assert.match(words(describeRecord(setting, T.ru, CTX)).sentence, /по команде другого пользователя \(администратора\), сеанс 2/);
  for (const locale of LOCALES) {
    for (const described of [describeRecord(policy({ type: "rule_added", rule }), T[locale], CTX), describeRecord(setting, T[locale], CTX)]) {
      const { sentence, meta } = words(described);
      assert.doesNotMatch(`${sentence} ${meta}`, /another_user|S-1-5/, "neither the marker nor a SID is shown");
    }
  }
  assert.deepEqual([...missingKeys], []);
});

test("a prompt names whose processes its answer binds; the result names the scope of the rule; a refusal for an account names its causes", async () => {
  const { acceptedText, noticeText } = await import("../js/components/prompt.js");
  missingKeys.clear();
  for (const locale of LOCALES) {
    const t = T[locale];
    assert.equal(acceptedText({ rule: 31, ruleScope: "user" }, t),
      locale === "ru" ? "Принято. Создано правило № 31 — для вашей учётной записи." : "Accepted. Rule No. 31 created — for your account.");
    assert.equal(acceptedText({ rule: 31, ruleScope: "machine" }, t),
      locale === "ru" ? "Принято. Создано правило № 31 — для всех пользователей компьютера." : "Accepted. Rule No. 31 created — for every user of this computer.");
    // an older service sends no scope: the rule is named without one, nothing is guessed
    assert.equal(acceptedText({ rule: 31, ruleScope: null }, t), t("prompt.accepted.rule", { n: "31" }));
    assert.equal(acceptedText({ rule: null, ruleScope: null }, t), t("prompt.accepted"));
    // elevation_required to a client answering for its own account names the three causes; otherwise the plain text
    const user = noticeText({ notice: "elevation_required", prompt: { scope: "user" } }, t);
    assert.equal(user, t("ipc.elevation_required.user"));
    assert.match(user, locale === "ru" ? /другой учётной записи.*для всех пользователей компьютера.*строгом режиме/ : /another account.*every user of this computer.*strict mode/);
    assert.equal(noticeText({ notice: "elevation_required", prompt: {} }, t), ipcErrorText("elevation_required", t));
    assert.equal(noticeText({ notice: "stale_policy", prompt: { scope: "user" } }, t), ipcErrorText("stale_policy", t));
    for (const scope of ["user", "machine"]) assert.ok(t.has(`prompt.account.${scope}`) && t.has(`scope.${scope}`), `${locale} ${scope}`);
  }
  assert.deepEqual([...missingKeys], []);
});

test("the verdict reason signer_unknown is «could not be checked», never «unsigned»", () => {
  assert.match(T.ru("verdict.reason.signer_unknown"), /не удалось проверить/);
  assert.doesNotMatch(T.ru("verdict.reason.signer_unknown"), /не подписан/);
  assert.match(T.en("verdict.reason.signer_unknown"), /could not be checked/);
  assert.doesNotMatch(T.en("verdict.reason.signer_unknown"), /unsigned/);
});

test("unavailable keeps the prompt and claims neither success nor failure; no_reply names the one timeout", () => {
  assert.equal(errorKeepsPrompt("unavailable"), true);
  // invalid_request is refused before the prompt is looked at (prompts.rs): the question stays open at the service
  assert.equal(errorKeepsPrompt("invalid_request"), true);
  for (const locale of LOCALES) {
    const text = ipcErrorText("unavailable", T[locale]);
    assert.match(text, locale === "ru" ? /[Рр]езультат неизвестен/ : /unknown/);
    assert.doesNotMatch(text, locale === "ru" ? /не применено|применено\./ : /was not applied|was applied\./);
    assert.match(ipcErrorText("no_reply", T[locale]), new RegExp(`${REQUEST_TIMEOUT_MS / 1000} s|${REQUEST_TIMEOUT_MS / 1000} с`));
  }
});

// ---- model v5 fields

test("only a Raw Input registration that adds a keyboard device is a use of kbd.raw (mirrors covers_keyboard)", () => {
  const raw = (usage_page, usage, flags) => ({ ...SAMPLES.raw_input_registration, usage_page, usage, flags });
  const cases = [
    [raw(1, 6, 0), "kbd.raw"], // keyboard
    [raw(1, 7, 0x100), "kbd.raw"], // keypad, in the background
    [raw(1, 0, 0x20), "kbd.raw"], // the whole generic page, keyboards included
    [raw(1, 6, 0x1), null], // removal
    [raw(1, 6, 0x10), null], // excluded
    [raw(1, 2, 0x100), null], // mouse
    [raw(1, 5, 0), null], // gamepad
    [raw(12, 1, 0x20), null], // another page
    [raw(1, 6, 0x60), "kbd.raw"], // mode bits other than PAGEONLY/EXCLUDE alone: decided by the usage, as in Rust
    [raw(1, 2, 0x60), null],
  ];
  for (const [kind, expected] of cases) {
    const label = `page ${kind.usage_page} usage ${kind.usage} flags ${kind.flags}`;
    assert.equal(capabilityOf(kind), expected, label);
    assert.equal(familyOf(kind), expected, label);
    assert.equal(rawInputClass(kind) === "keyboard" || rawInputClass(kind) === "keyboard_background", expected !== null, label);
  }
});

test("a polling record without the time of the last keystroke says nothing about it", () => {
  for (const locale of LOCALES) {
    const { ms_since_last_key: _omitted, ...without } = SAMPLES.key_state_polling;
    const { meta } = words(describeRecord(record(without, { source: "win32k_keyboard" }), T[locale], CTX));
    assert.doesNotMatch(meta, /undefined|NaN|\{ms\}/, `${locale}: "${meta}"`);
    assert.doesNotMatch(meta, locale === "ru" ? /перед нажатием/ : /before the key event/);
    const { meta: withMs } = words(describeRecord(record(SAMPLES.key_state_polling, { source: "win32k_keyboard" }), T[locale], CTX));
    assert.match(withMs, /15/);
    // The field is the window before the key event that reported the polling, not the time since the last key.
    assert.match(withMs, locale === "ru" ? /перед нажатием клавиши, с которым пришло/ : /before the key event that reported it/);
    assert.doesNotMatch(withMs, locale === "ru" ? /назад/ : /\bago\b/);
  }
});

test("a summary of repeated hooks that cannot see keystrokes is information with the count of calls", () => {
  missingKeys.clear();
  for (const locale of LOCALES) {
    const kind = {
      type: "windows_hook", process: KEY, hook_type: 4, module: "C:\\Windows\\System32\\UIAutomationCore.dll", succeeded: true,
      repeats: { calls: 286, first_utc_ms: NOW - 120_000, last_utc_ms: NOW - 60_000 },
    };
    const described = describeRecord(record(kind, { source: "win32k_keyboard" }), T[locale], CTX);
    assertWorded(described, `${locale} hook summary`);
    assert.equal(described.variant, "windows_hook.other");
    assert.equal(described.capability, null);
    assert.notEqual(described.state, "attention");
    assert.match(words(described).meta, /286/);
  }
  assert.deepEqual([...missingKeys], []);
});

test("a message-filtering hook is keyboard capability only from a module outside Windows (mirrors call_sees_keystrokes)", () => {
  missingKeys.clear();
  const hook = (hook_type, module) => ({ type: "windows_hook", process: KEY, hook_type, module, succeeded: true, repeats: null });
  const foreign = "C:\\Users\\Public\\filter.dll";
  const cases = [
    [hook(5, foreign), "kbd.hook"], // WH_CBT
    [hook(-1, foreign), "kbd.hook"], // WH_MSGFILTER
    [hook(6, "\\\\?\\D:/Tools/filter.dll"), "kbd.hook"], // WH_SYSMSGFILTER
    [hook(9, "C:\\Windows\\System32\\sub\\x.dll"), "kbd.hook"], // a subdirectory is not Windows
    [hook(5, "C:\\Windows\\System32\\user32.dll"), null],
    [hook(-1, "c:/windows/syswow64/USER32.DLL"), null],
    [hook(6, null), null],
    [hook(4, foreign), null], // WH_CALLWNDPROC never sees keystrokes
    [hook(13, null), "kbd.hook"],
  ];
  for (const [kind, expected] of cases) {
    const label = `type ${kind.hook_type} module ${kind.module}`;
    assert.equal(hookSeesKeystrokes(kind.hook_type, kind.module), expected !== null, label);
    assert.equal(capabilityOf(kind), expected, label);
    for (const locale of LOCALES) {
      const described = describeRecord(record(kind, { source: "win32k_keyboard" }), T[locale], CTX);
      assertWorded(described, `${locale} ${label}`);
      assert.equal(described.variant, expected ? "windows_hook.keyboard" : "windows_hook.other", label);
      const { sentence, meta } = words(described);
      if (expected && kind.hook_type !== 13) assert.match(meta, locale === "ru" ? /фильтра сообщений/ : /message-filtering/);
      if (!expected && kind.hook_type !== 4) assert.match(sentence, locale === "ru" ? /Без своего модуля/ : /Without a module/);
    }
  }
  assert.deepEqual([...missingKeys], []);
});

test("a session seen at start says its beginning is unknown; name changes are said without names", () => {
  missingKeys.clear();
  for (const locale of LOCALES) {
    const kind = {
      ...SAMPLES.session_changed, remote: false, client_address: null, state: "connected",
      seen_at_start: true, user_changed: true, client_name_changed: true,
    };
    const described = describeRecord(record(kind, { source: "wts" }), T[locale], CTX);
    assertWorded(described, `${locale} session seen at start`);
    const { meta } = words(described);
    // A session of the first snapshot may have begun while the service was not running: never "not a new sign-in".
    assert.match(meta, locale === "ru" ? /когда он начался, неизвестно/ : /when it began is unknown/);
    assert.doesNotMatch(meta, locale === "ru" ? /не новый вход/ : /not a new sign-in/);
    assert.match(meta, locale === "ru" ? /сменился пользователь/ : /user of the session changed/);
    assert.match(meta, locale === "ru" ? /имя клиента/ : /client name changed/);
    const ended = describeRecord(record({ ...SAMPLES.session_changed, state: "ended" }, { source: "wts", evidence: "derived" }), T[locale], CTX);
    assert.match(words(ended).meta, locale === "ru" ? /выведено/ : /derived/);
  }
  assert.deepEqual([...missingKeys], []);
});

test("every reason a prompt was not asked is worded in both languages", () => {
  for (const locale of LOCALES) {
    for (const code of ["prompt.attribution_inexact", "prompt.own_component", "prompt.own_data"]) {
      assert.ok(T[locale].has(`reason.${code}`), `${locale} reason.${code}`);
    }
    assert.ok(T[locale].has("drawer.verdict.not_asked"));
    // The service checks only that the reader was the clipboard's owner, not who wrote every format.
    const ownData = partsToText(T[locale].parts("reason.prompt.own_data"));
    assert.match(ownData, locale === "ru" ? /владельцем которого была она сама/ : /while it was the clipboard's owner/);
    assert.doesNotMatch(ownData, locale === "ru" ? /положила/ : /had put there/);
  }
});
