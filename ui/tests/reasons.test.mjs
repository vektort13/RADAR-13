// RADAR-13 · every machine-readable code the service can send has words in
// Russian and in English.
//
// The lists are read from the Rust sources, not copied: a code added to
// crates/r13-model/src/reason.rs or to the analytics tables fails this test
// until both dictionaries have a text for it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { createTranslator, DICTIONARY_FILES } from "../js/i18n/index.js";
import { riskAlternatives, riskReasons, sourceReasonLabel } from "../js/sentences.js";

const crate = (path) => readFileSync(new URL(`../../crates/${path}`, import.meta.url), "utf8");
const T = { ru: createTranslator("ru"), en: createTranslator("en") };
const snake = (name) => name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();

/** The constants of reason.rs and the codes listed in its `ALL`. */
function reasonCodes() {
  const source = crate("r13-model/src/reason.rs");
  const constants = new Map();
  for (const match of source.matchAll(/pub const ([A-Z0-9_]+): &str = "([^"]+)";/g)) constants.set(match[1], match[2]);
  const all = source.match(/pub const ALL: &\[&str\] = &\[([\s\S]*?)\];/);
  assert.ok(all, "reason.rs has ALL");
  const names = all[1].split(",").map((name) => name.trim()).filter(Boolean);
  for (const name of names) assert.ok(constants.has(name), `${name} is a constant`);
  assert.equal(names.length, constants.size, "ALL lists every constant");
  return names.map((name) => constants.get(name));
}

/** Rows of the weight table: code and group. */
function weightRows() {
  const source = crate("r13-analytics/src/risk.rs");
  const block = source.slice(source.indexOf("weight_table! {"));
  // model v4 codes carry a dot ("net.scan_lan")
  const rows = [...block.matchAll(/^\s+([A-Z][A-Za-z0-9]*) = "([a-z0-9_.]+)", [-0-9 /]+, ([A-Za-z]+),/gm)]
    .map((match) => ({ code: match[2], group: match[3] }));
  const cap = source.match(/pub const MITIGATION_CAP_CODE: &str = "([a-z_]+)";/);
  assert.ok(cap, "risk.rs has MITIGATION_CAP_CODE");
  return { rows, cap: cap[1] };
}

function alternativeCodes() {
  const source = crate("r13-analytics/src/risk.rs");
  const texts = source.slice(source.indexOf("pub const ALTERNATIVE_TEXTS"), source.indexOf("pub fn explain_alternative"));
  const fromTexts = [...texts.matchAll(/code: "([a-z0-9_]+)"/g)].map((match) => match[1]);
  const table = source.slice(source.indexOf("pub const ALTERNATIVES"), source.indexOf("pub fn alternatives_for"));
  const fromTable = new Set();
  for (const match of table.matchAll(/codes: &\[([^\]]*)\]/g)) for (const code of match[1].matchAll(/"([a-z0-9_]+)"/g)) fromTable.add(code[1]);
  return { fromTexts, fromTable: [...fromTable] };
}

/** Variant names of a Rust enum, in snake case. */
function enumVariants(path, name) {
  const source = crate(path);
  const start = source.indexOf(`pub enum ${name} {`);
  assert.ok(start >= 0, `${path} has enum ${name}`);
  let depth = 0;
  let end = start;
  for (let index = source.indexOf("{", start); index < source.length; index += 1) {
    if (source[index] === "{") depth += 1;
    if (source[index] === "}") depth -= 1;
    if (depth === 0) { end = index; break; }
  }
  const body = source.slice(source.indexOf("{", start) + 1, end);
  // only top-level identifiers: drop comments and nested braces
  let flat = "";
  depth = 0;
  for (const line of body.split("\n")) {
    const text = line.replace(/\/\/.*$/, "");
    if (depth === 0) flat += `${text}\n`;
    for (const ch of text) depth += ch === "{" ? 1 : ch === "}" ? -1 : 0;
  }
  return [...flat.matchAll(/^\s*(?:#\[serde\(rename = "([a-z0-9_]+)"\)\]\s*)?([A-Z][A-Za-z0-9]*)\s*[,{(]?/gm)]
    .map((match) => match[1] ?? snake(match[2]));
}

function assertKeys(prefix, codes) {
  assert.ok(codes.length > 0, `${prefix}: no codes read`);
  const missing = [];
  for (const locale of Object.keys(T)) for (const code of codes) if (!T[locale].has(`${prefix}.${code}`)) missing.push(`${locale} ${prefix}.${code}`);
  assert.deepEqual(missing, []);
}

test("every reason.rs code has words in ru and en", () => {
  const codes = reasonCodes();
  assert.ok(codes.length >= 55, `${codes.length} codes: the parser read the list`);
  assertKeys("reason", codes);
  for (const locale of Object.keys(T)) {
    for (const code of codes) {
      const label = sourceReasonLabel(code, T[locale]);
      assert.ok(label && label.length > 2 && !label.includes("[["), `${locale} ${code}`);
    }
  }
  // a code this build does not know is shown as the code, never hidden
  assert.equal(sourceReasonLabel("etw.something_new", T.ru), null);
});

test("every reason of the attention estimate has words in ru and en", () => {
  const { rows, cap } = weightRows();
  assert.ok(rows.length >= 45, `${rows.length} weight rows`);
  assertKeys("risk", [...rows.map((row) => row.code), cap]);
  const patterns = rows.filter((row) => row.group === "Pattern").map((row) => row.code);
  assert.deepEqual(patterns.sort(), ["clipboard_to_shell", "clipper_suspect", "first_network_after_collection", "repeated_background_read"]);
  assertKeys("pattern", patterns);
  const reasons = riskReasons({ reasons: [{ code: "unsigned", weight: 20 }, { code: "from_a_newer_service", weight: 5 }, { code: "temp_path", weight: 25 }] }, T.ru);
  assert.deepEqual(reasons.map((reason) => reason.code), ["temp_path", "unsigned", "from_a_newer_service"], "heaviest first");
  assert.equal(reasons[2].label, null, "an unknown reason is shown as its code");
});

test("signature unknown in the estimate is not worded as unsigned", () => {
  assert.match(T.ru("risk.signature_unknown"), /не проверена/);
  assert.doesNotMatch(T.ru("risk.signature_unknown"), /^файл не подписан/);
  assert.match(T.en("risk.signature_unknown"), /not (been )?checked|not verified|could not be established/i);
});

test("every other explanation has words in ru and en", () => {
  const { fromTexts, fromTable } = alternativeCodes();
  // 20 since model v4 added the network-scan explanations (device_discovery and three more)
  assert.equal(fromTexts.length, 20);
  for (const code of fromTable) assert.ok(fromTexts.includes(code), `${code} has an English sentence in risk.rs`);
  assertKeys("alt", fromTexts);
  for (const locale of Object.keys(T)) {
    assert.ok(riskAlternatives({ alternatives: fromTexts }, T[locale]).every((item) => item.label !== null));
  }
});

test("the analytics vocabularies have words in ru and en", () => {
  assertKeys("basis", enumVariants("r13-analytics/src/dossier.rs", "ClipperBasis"));
  assertKeys("skip", enumVariants("r13-analytics/src/dossier.rs", "SkipReason"));
  assertKeys("placement", enumVariants("r13-analytics/src/grouping.rs", "Placement"));
  assert.deepEqual(enumVariants("r13-analytics/src/dossier.rs", "Pattern").sort(),
    ["clipboard_to_shell", "clipper_suspect", "first_network_after_collection", "repeated_background_read"]);
  const scan = crate("r13-analytics/src/scan.rs");
  const alert = scan.slice(scan.indexOf("pub struct ScanAlert"), scan.indexOf("pub struct RemoteStatus"));
  const kinds = [...alert.matchAll(/pub ([a-z_]+): Option</g)].map((match) => match[1]);
  assert.deepEqual(kinds, ["port_sweep", "scanner"]);
  assertKeys("scan", kinds);
});

test("the risk dictionary has no text for a code the service does not have", () => {
  const { rows, cap } = weightRows();
  const known = {
    risk: new Set([...rows.map((row) => row.code), cap]),
    alt: new Set(alternativeCodes().fromTexts),
    pattern: new Set(rows.filter((row) => row.group === "Pattern").map((row) => row.code)),
  };
  for (const key of Object.keys(DICTIONARY_FILES.ru.risk)) {
    const [prefix, ...rest] = key.split(".");
    if (prefix in known) assert.ok(known[prefix].has(rest.join(".")), `${key} names no code of the service`);
  }
});
