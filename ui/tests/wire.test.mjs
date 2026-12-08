// RADAR-13 · the demo scenes speak the wire format of crates/r13-model.
//
// Every file under ui/demo/ is a JSON array of ServerMessage objects. This
// test checks them three ways:
//   1. the page's own validator (transport/envelope.js) accepts each message;
//   2. every object key is a field name declared in crates/r13-model/src, and
//      every value of an enumerated field is a variant of a model enum (with
//      serde's snake_case or an explicit rename), a reason.rs code or an
//      analytics code;
//   3. the model v2 shapes: decimal strings for `created` and `mono_ns`,
//      `calls` on clipboard records, `capability` on prompts, the nullable
//      network fields.
// The Rust side deserialises the same files in its own contract test,
// crates/r13-model/tests/ui_demo_contract.rs (decode, encode again, compare:
// a field the service would not write or one it always writes fails), and
// the messages the page sends from ui/tests/page-sends.json, which the last
// test here ties to the shapes the page builds.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";

import { checkPageClientMessage, checkServerMessage } from "../js/transport/envelope.js";
import { ANOTHER_USER, CLIPBOARD_WRITE_CLASSES, MAX_DOWNTIMES, OBSERVATION_TYPES, SERVICE_COUNTERS } from "../js/model.js";

const MODEL = new URL("../../crates/r13-model/src/", import.meta.url);
const DEMO = new URL("../demo/", import.meta.url);

const snake = (name) => name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();

/** The non-test part of every model source file. */
function modelSources() {
  return readdirSync(MODEL).filter((name) => name.endsWith(".rs")).map((name) => {
    const text = readFileSync(new URL(name, MODEL), "utf8");
    // Production declarations can follow a test module (as in security.rs).
    // Remove only the module; cutting the remainder loses valid wire types.
    return { name, text: text.replace(/^#\[cfg\(test\)\]\r?\nmod [A-Za-z0-9_]+ \{[\s\S]*?^\}\s*$/gm, "") };
  });
}

/** Field names, variant names and string constants declared by the model. */
function vocabulary() {
  const fields = new Set(["type"]); // the serde tag of every tagged enum
  const variants = new Set();
  const constants = new Set();
  for (const { text } of modelSources()) {
    const lines = text.split("\n").map((line) => line.replace(/\/\/.*$/, ""));
    let pendingRename = null;
    let enumDepth = null; // brace depth of the enum body we are in, or null
    let depth = 0;
    for (const line of lines) {
      const rename = line.match(/#\[serde\([^)]*\brename = "([^"]+)"/);
      if (rename) pendingRename = rename[1];
      const field = line.match(/^\s*(?:pub(?:\([a-z]+\))? )?([a-z_][a-z0-9_]*)\s*:\s*[A-Za-z&(\[<]/);
      if (field && !/^\s*(let|fn|const|static|impl|where|use|return)\b/.test(line)) {
        fields.add(pendingRename ?? field[1]);
        pendingRename = null;
      }
      // the fields of a one-line struct variant: `RuleRevoked { id: RuleId, by: Actor },`
      const inline = enumDepth !== null && depth === enumDepth ? line.match(/^\s*[A-Z][A-Za-z0-9]*\s*\{(.*)\}\s*,?\s*$/) : null;
      if (inline) for (const inner of inline[1].matchAll(/\b([a-z_][a-z0-9_]*)\s*:\s*[A-Za-z&(\[<]/g)) fields.add(inner[1]);
      if (enumDepth !== null && depth === enumDepth) {
        const variant = line.match(/^\s*([A-Z][A-Za-z0-9]*)\s*(?:[,{(]|$)/);
        if (variant) {
          variants.add(pendingRename ?? snake(variant[1]));
          pendingRename = null;
        }
      }
      const starts = /\bpub enum [A-Z][A-Za-z0-9]*/.test(line);
      for (const ch of line) {
        if (ch === "{") depth += 1;
        if (ch === "}") {
          depth -= 1;
          if (enumDepth !== null && depth < enumDepth) enumDepth = null;
        }
      }
      if (starts && line.includes("{")) enumDepth = depth;
      for (const literal of line.matchAll(/pub const [A-Z0-9_]+: &str = "([^"]+)"/g)) constants.add(literal[1]);
    }
  }
  return { fields, variants, constants };
}

/** Codes of the analytics crate that travel inside a RiskSummary. */
function analyticsCodes() {
  const risk = readFileSync(new URL("../../crates/r13-analytics/src/risk.rs", import.meta.url), "utf8");
  // model v4 codes carry a dot ("net.scan_lan")
  const reasons = new Set([...risk.matchAll(/^\s+[A-Z][A-Za-z0-9]* = "([a-z0-9_.]+)", /gm)].map((match) => match[1]));
  reasons.add(risk.match(/MITIGATION_CAP_CODE: &str = "([a-z_]+)"/)[1]);
  const security = readFileSync(new URL("../../crates/r13-analytics/src/security.rs", import.meta.url), "utf8");
  for (const match of security.matchAll(/"(security\.[a-z_]+)"/g)) reasons.add(match[1]);
  const texts = risk.slice(risk.indexOf("pub const ALTERNATIVE_TEXTS"), risk.indexOf("pub fn explain_alternative"));
  const alternatives = new Set([...texts.matchAll(/code: "([a-z0-9_]+)"/g)].map((match) => match[1]));
  return { reasons, alternatives };
}

function scenes() {
  return readdirSync(DEMO).filter((name) => name.endsWith(".json")).map((name) => ({
    name, messages: JSON.parse(readFileSync(new URL(name, DEMO), "utf8")),
  }));
}

/** Calls `visit(key, value, path)` for every key of every object below `value`. */
function walk(value, visit, path = "") {
  if (Array.isArray(value)) value.forEach((item, index) => walk(item, visit, `${path}[${index}]`));
  else if (value && typeof value === "object") {
    for (const [key, inner] of Object.entries(value)) {
      visit(key, inner, `${path}.${key}`, value);
      walk(inner, visit, `${path}.${key}`);
    }
  }
}

const ENUM_FIELDS = new Set([
  "type", "source", "state", "evidence", "path_class", "signature", "direction", "mode", "enforcement",
  "capability", "decision", "timing", "on_timeout", "level", "class", "from", "to", "verdict_reason",
]);

test("the model vocabulary was read", () => {
  const { fields, variants, constants } = vocabulary();
  for (const name of ["created", "mono_ns", "calls", "existing_connection", "local_port", "creator", "signature", "capability", "coverage", "updated_utc_ms", "checks", "value"]) {
    assert.ok(fields.has(name), `field ${name}`);
  }
  for (const name of [...OBSERVATION_TYPES, ...CLIPBOARD_WRITE_CLASSES, "clip.read", "kbd.hook", "prevent_before", "prompt_closed", "until_reboot", "not_applicable"]) {
    assert.ok(variants.has(name), `variant ${name}`);
  }
  assert.ok(constants.has("etw.events_lost"));
});

test("every demo message passes the page's validator", () => {
  const all = scenes();
  assert.ok(all.length >= 4);
  let count = 0;
  for (const { name, messages } of all) {
    assert.ok(Array.isArray(messages), `${name} is an array`);
    for (const [index, message] of messages.entries()) {
      const checked = checkServerMessage(message);
      assert.equal(checked.ok, true, `${name}[${index}] ${message?.type}: ${checked.why ?? ""}`);
      count += 1;
    }
  }
  assert.ok(count >= 15, `${count} messages`);
});

// Codes are free strings on the wire. The hostile scene deliberately carries a few codes a newer
// service could send, to show that the interface prints an unknown code as the code itself.
const deliberate = (name, value) => name === "hostile.json" && /_from_a_newer_service$/.test(value);

/** Every key or value of `messages` that the model does not declare. */
function problemsIn(list) {
  const { fields, variants, constants } = vocabulary();
  const { reasons, alternatives } = analyticsCodes();
  const problems = [];
  let deliberateSeen = 0;
  for (const { name, messages } of list) {
    walk(messages, (key, value, path, owner) => {
      if (typeof value === "string" && deliberate(name, value)) {
        deliberateSeen += 1;
        return;
      }
      if (!/^\d+$/.test(key) && !fields.has(key)) problems.push(`${name}${path}: field "${key}" is not in the model`);
      if (typeof value !== "string") return;
      if (ENUM_FIELDS.has(key) && !variants.has(value)) {
        // source_state_changed.from/to and coverage spans hold source states; anything else is wrong
        problems.push(`${name}${path}: "${value}" is not a variant of a model enum`);
      }
      if (key === "reason" && !constants.has(value) && !variants.has(value)) {
        problems.push(`${name}${path}: reason "${value}" is neither a reason.rs code nor a model variant`);
      }
      if (key === "code" && owner && "weight" in owner && !reasons.has(value)) {
        problems.push(`${name}${path}: risk reason "${value}" is not in r13-analytics WEIGHTS`);
      }
    });
    walk(messages, (key, value, path) => {
      if (key === "alternatives" && Array.isArray(value)) {
        for (const code of value) {
          if (deliberate(name, code)) deliberateSeen += 1;
          else if (!alternatives.has(code)) problems.push(`${name}${path}: alternative "${code}" is unknown`);
        }
      }
    });
  }
  return { problems, deliberateSeen };
}

test("every key and every enumerated value of the demo comes from crates/r13-model", () => {
  const { problems, deliberateSeen } = problemsIn(scenes());
  assert.deepEqual(problems, []);
  assert.ok(deliberateSeen >= 3, "the hostile scene still exercises unknown codes");
});

test("the shape check itself catches a foreign field, a foreign variant and an unknown code", () => {
  const busy = scenes().find((scene) => scene.name === "busy.json").messages;
  const welcome = structuredClone(busy.find((message) => message.type === "welcome"));
  welcome.heartbeat.uptime_ms = 5;                       // a field the model does not have
  welcome.heartbeat.sources[0].state = "running";        // not a SourceState
  welcome.heartbeat.sources[1].reason = "etw.made_up";   // not a reason.rs code
  welcome.heartbeat.capabilities[0].capability = "clipboard"; // not a capability wire name
  const { problems } = problemsIn([{ name: "mutated.json", messages: [welcome] }]);
  assert.equal(problems.length, 4, problems.join("\n"));
  assert.ok(problems.some((line) => line.includes('"uptime_ms"')));
  assert.ok(problems.some((line) => line.includes('"running"')));
  assert.ok(problems.some((line) => line.includes('"etw.made_up"')));
  assert.ok(problems.some((line) => line.includes('"clipboard"')));
});

test("model v2 shapes: decimal strings, calls, capability, nullable network fields", () => {
  const seen = { clipboardWrite: new Set(), nullProcess: false, existing: false, hookOther: false, processSeen: false, creator: false };
  for (const { name, messages } of scenes()) {
    walk(messages, (key, value, path) => {
      if (key === "created" || key === "mono_ns") assert.match(value, /^\d{1,20}$/, `${name}${path} is a decimal string`);
      if (key !== "kind" || typeof value !== "object" || value === null) return;
      const kind = value;
      if (kind.type === "clipboard_read" || kind.type === "clipboard_write") assert.ok(Number.isSafeInteger(kind.calls) && kind.calls >= 1, `${name}${path}.calls`);
      if (kind.type === "clipboard_write") seen.clipboardWrite.add(kind.class);
      if (kind.type === "network_attempt") {
        for (const field of ["process", "image", "local_port", "existing_connection"]) assert.ok(field in kind, `${name}${path} has ${field}`);
        if (kind.process === null) seen.nullProcess = true;
        if (kind.existing_connection === true) seen.existing = true;
      }
      if (kind.type === "windows_hook" && ![2, 13, 3, 0].includes(kind.hook_type)) seen.hookOther = true;
      if (kind.type === "process_seen") seen.processSeen = true;
      if (kind.type === "process_started") {
        assert.ok("creator" in kind, `${name}${path} has creator`);
        seen.creator = true;
      }
    });
    for (const message of messages) {
      if (message.type === "prompt") assert.ok(typeof message.prompt.capability === "string", `${name}: prompt.capability`);
      if (message.type === "activity") assert.ok(Array.isArray(message.coverage), `${name}: activity.coverage`);
    }
  }
  // the demo exercises the v2 cases the interface words specially
  assert.deepEqual([...seen.clipboardWrite].sort(), [...CLIPBOARD_WRITE_CLASSES].sort(), "every clipboard write class appears in a scene");
  assert.ok(seen.nullProcess, "a network record without a process");
  assert.ok(seen.existing, "a cut existing connection");
  assert.ok(seen.hookOther, "a hook that does not see keystrokes");
  assert.ok(seen.processSeen && seen.creator);
});

// ---------------------------------------------------------------- required fields, read from the Rust types
//
// The checks above look at names; this one follows the TYPES of crates/r13-model: every struct and
// every variant of a serde-tagged enum is parsed with its fields, and a demo message is walked from
// ServerMessage down. serde's rules as the model uses them: a field is required unless its type is
// Option<…> (there is no #[serde(default)] in the model); `deny_unknown_fields` refuses extra keys;
// `with = "…u64_decimal"` is a decimal string; `transparent` and `from = "X"` read as their inner type.

/** Splits `text` at top-level commas (outside <>, (), [], {}). */
function splitTop(text) {
  const out = [];
  let depth = 0;
  let start = 0;
  for (let index = 0; index < text.length; index += 1) {
    const ch = text[index];
    if ("<([{".includes(ch)) depth += 1;
    else if (">)]}".includes(ch)) depth -= 1;
    else if (ch === "," && depth === 0) {
      out.push(text.slice(start, index));
      start = index + 1;
    }
  }
  out.push(text.slice(start));
  return out.map((item) => item.trim()).filter(Boolean);
}

/** The text between the bracket at `open` and its partner. */
function bracketBody(text, open) {
  const pairs = { "{": "}", "(": ")" };
  const close = pairs[text[open]];
  let depth = 0;
  for (let index = open; index < text.length; index += 1) {
    if (text[index] === text[open]) depth += 1;
    else if (text[index] === close) {
      depth -= 1;
      if (depth === 0) return { body: text.slice(open + 1, index), end: index };
    }
  }
  throw new Error("unbalanced brackets in the model source");
}

const serdeArgs = (attrs) => attrs.filter((attr) => attr.startsWith("#[serde(")).join(" ");
const attrValue = (attrs, name) => serdeArgs(attrs).match(new RegExp(`\\b${name} = "([^"]+)"`))?.[1] ?? null;
const attrFlag = (attrs, name) => new RegExp(`\\b${name}\\b`).test(serdeArgs(attrs));

/** Leading attributes of one field or variant, and the rest of its text. */
function takeAttrs(text) {
  const attrs = [];
  let rest = text.trim();
  while (rest.startsWith("#[")) {
    let depth = 0;
    let index = 0;
    for (; index < rest.length; index += 1) {
      if (rest[index] === "[") depth += 1;
      if (rest[index] === "]") { depth -= 1; if (depth === 0) break; }
    }
    attrs.push(rest.slice(0, index + 1));
    rest = rest.slice(index + 1).trim();
  }
  return { attrs, rest };
}

function parseFields(body) {
  return splitTop(body).map((item) => {
    const { attrs, rest } = takeAttrs(item);
    const match = rest.match(/^(?:pub(?:\([a-z]+\))?\s+)?([a-z_][a-z0-9_]*)\s*:\s*([\s\S]+)$/);
    if (!match) throw new Error(`cannot read the field "${rest}"`);
    return { name: attrValue(attrs, "rename") ?? match[1], type: match[2].trim(), with: attrValue(attrs, "with"), defaulted: attrFlag(attrs, "default") };
  });
}

/** Every struct and enum of crates/r13-model/src, with serde's view of it. */
function rustTypes() {
  const types = new Map();
  for (const { text: raw } of modelSources()) {
    const text = raw.split("\n").map((line) => line.replace(/\/\/.*$/, "")).join("\n");
    // An attribute may span lines (`#[expect(\n clippy::…,\n reason = "…"\n)]`): brackets, not line ends, bound it.
    const ATTR = /#\[(?:[^[\]]|\[[^[\]]*\])*\]/;
    const ITEM = new RegExp(`((?:${ATTR.source}\\s*)*)(?:pub(?:\\([a-z]+\\))?\\s+)?(struct|enum)\\s+([A-Z][A-Za-z0-9]*)\\s*(?:<[^>]*>)?\\s*([{(;])`, "g");
    for (const match of text.matchAll(ITEM)) {
      const attrs = [...match[1].matchAll(new RegExp(ATTR.source, "g"))].map((attr) => attr[0]);
      const [, , what, name, bracket] = match;
      const open = match.index + match[0].length - 1;
      const item = { name, what, attrs, deny: attrFlag(attrs, "deny_unknown_fields"), tag: attrValue(attrs, "tag"),
        renameAll: attrValue(attrs, "rename_all"), from: attrValue(attrs, "from"), transparent: attrFlag(attrs, "transparent") };
      if (bracket === ";") item.unit = true;
      else if (what === "struct" && bracket === "(") {
        const fields = splitTop(bracketBody(text, open).body).map((field) => takeAttrs(field));
        item.tuple = fields.map(({ attrs: fieldAttrs, rest }) => ({ type: rest.replace(/^pub(?:\([a-z]+\))?\s+/, ""), with: attrValue(fieldAttrs, "with") }));
      } else if (what === "struct") item.fields = parseFields(bracketBody(text, open).body);
      else {
        item.variants = splitTop(bracketBody(text, open).body).map((variant) => {
          const { attrs: variantAttrs, rest } = takeAttrs(variant);
          const head = rest.match(/^([A-Z][A-Za-z0-9]*)\s*([{(]?)/);
          const wire = attrValue(variantAttrs, "rename") ?? (item.renameAll === "snake_case" ? snake(head[1]) : head[1]);
          if (head[2] === "{") return { wire, fields: parseFields(bracketBody(rest, rest.indexOf("{")).body) };
          if (head[2] === "(") return { wire, newtype: bracketBody(rest, rest.indexOf("(")).body.trim() };
          return { wire, unit: true };
        });
      }
      types.set(name, item);
    }
  }
  return types;
}

const INT_RANGE = {
  u8: [0, 255], u16: [0, 65_535], u32: [0, 4_294_967_295], u64: [0, Number.MAX_SAFE_INTEGER], usize: [0, Number.MAX_SAFE_INTEGER],
  i8: [-128, 127], i16: [-32_768, 32_767], i32: [-2_147_483_648, 2_147_483_647], i64: [-Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER],
};
const DECIMAL = /^(0|[1-9][0-9]{0,19})$/;

/** Checks `value` against the Rust type `type`; problems are pushed with their path. */
function checkType(types, value, type, path, problems, seen) {
  const generic = type.match(/^([A-Za-z_:]+)\s*<([\s\S]+)>$/);
  if (generic) {
    const [, outer, inner] = generic;
    const base = outer.split("::").pop();
    if (base === "Option") return value === null ? undefined : checkType(types, value, inner, path, problems, seen);
    if (base === "Vec") {
      if (!Array.isArray(value)) return problems.push(`${path}: expected an array`);
      return value.forEach((item, index) => checkType(types, item, inner, `${path}[${index}]`, problems, seen));
    }
    if (base === "Box") return checkType(types, value, inner, path, problems, seen);
    return undefined; // maps and other generics are not used on this wire
  }
  const name = type.replace(/^&'?[a-z]*\s*/, "").split("::").pop();
  if (name in INT_RANGE) {
    const [min, max] = INT_RANGE[name];
    if (!Number.isInteger(value) || value < min || value > max) problems.push(`${path}: expected ${name}, got ${JSON.stringify(value)}`);
    return undefined;
  }
  if (name === "bool") return typeof value === "boolean" ? undefined : problems.push(`${path}: expected bool`);
  if (name === "String" || name === "str") return typeof value === "string" ? undefined : problems.push(`${path}: expected a string`);
  const item = types.get(name);
  if (!item) {
    seen.unknown.add(name);
    return undefined;
  }
  seen.used.add(name);
  if (item.from) return checkType(types, value, item.from, path, problems, seen);
  if (item.tuple) {
    const inner = item.tuple[0];
    if (inner.with && /decimal/.test(inner.with)) return typeof value === "string" && DECIMAL.test(value) ? undefined : problems.push(`${path}: expected a decimal string`);
    return checkType(types, value, inner.type, path, problems, seen);
  }
  if (item.fields) return checkFields(types, value, item.fields, item.deny, [], path, problems, seen);
  if (item.variants) {
    if (item.tag) {
      if (!value || typeof value !== "object" || Array.isArray(value)) return problems.push(`${path}: expected a tagged object`);
      const variant = item.variants.find((candidate) => candidate.wire === value[item.tag]);
      if (!variant) return problems.push(`${path}: "${value[item.tag]}" is not a variant of ${name}`);
      if (variant.fields) return checkFields(types, value, variant.fields, item.deny, [item.tag], `${path}<${variant.wire}>`, problems, seen);
      if (variant.newtype) {
        const inner = types.get(variant.newtype);
        if (inner?.fields) return checkFields(types, value, inner.fields, item.deny || inner.deny, [item.tag], `${path}<${variant.wire}>`, problems, seen);
        return undefined;
      }
      if (item.deny && Object.keys(value).some((key) => key !== item.tag)) problems.push(`${path}: unit variant ${variant.wire} has extra fields`);
      return undefined;
    }
    if (item.variants.every((variant) => variant.unit)) {
      return item.variants.some((variant) => variant.wire === value) ? undefined : problems.push(`${path}: "${value}" is not a variant of ${name}`);
    }
  }
  return undefined;
}

function checkFields(types, value, fields, deny, extraAllowed, path, problems, seen) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return problems.push(`${path}: expected an object`);
  for (const field of fields) {
    const optional = /^(?:[A-Za-z_]+::)*Option\s*</.test(field.type) || field.defaulted;
    if (!(field.name in value)) {
      if (!optional) problems.push(`${path}: required field "${field.name}" is missing`);
      continue;
    }
    if (field.with && /decimal/.test(field.with)) {
      if (typeof value[field.name] !== "string" || !DECIMAL.test(value[field.name])) problems.push(`${path}.${field.name}: expected a decimal string`);
      continue;
    }
    checkType(types, value[field.name], field.type, `${path}.${field.name}`, problems, seen);
  }
  if (deny) {
    const known = new Set([...fields.map((field) => field.name), ...extraAllowed]);
    for (const key of Object.keys(value)) if (!known.has(key)) problems.push(`${path}: field "${key}" is refused (deny_unknown_fields)`);
  }
  return undefined;
}

test("the Rust types were read: ServerMessage, ClientMessage, Prompt with withheld, paged rules", () => {
  const types = rustTypes();
  const server = types.get("ServerMessage");
  const client = types.get("ClientMessage");
  assert.ok(server?.tag === "type" && client?.deny, "the two message enums and their serde attributes");
  assert.deepEqual(client.variants.find((variant) => variant.wire === "get_rules").fields.map((field) => field.name), ["request", "after", "limit"]);
  assert.ok(server.variants.find((variant) => variant.wire === "rules").fields.some((field) => field.name === "more"));
  assert.ok(server.variants.find((variant) => variant.wire === "apps").fields.some((field) => field.name === "total"));
  assert.ok(types.get("Prompt").fields.some((field) => field.name === "withheld" && /^Vec</.test(field.type)));
  assert.equal(types.get("Term").from, "TermWire");
});

test("every demo message carries every field the Rust type requires, with the right type", () => {
  const types = rustTypes();
  const seen = { used: new Set(), unknown: new Set() };
  const problems = [];
  for (const { name, messages } of scenes()) {
    messages.forEach((message, index) => checkType(types, message, "ServerMessage", `${name}[${index}]`, problems, seen));
  }
  assert.deepEqual(problems, []);
  for (const used of ["Heartbeat", "JournalRecord", "Observation", "ObservationKind", "Prompt", "WithheldOffer", "Rule", "Term", "ProcessKey", "Timestamp"]) {
    assert.ok(seen.used.has(used), `the walk reached ${used}`);
  }
});

test("the walk catches a missing required field, a wrong type and a refused field", () => {
  const types = rustTypes();
  const busy = scenes().find((scene) => scene.name === "busy.json").messages;
  const prompt = structuredClone(busy.find((message) => message.type === "prompt"));
  delete prompt.prompt.withheld;
  prompt.prompt.expires_utc_ms = "soon";
  prompt.prompt.offers[0].term.extra = 1;
  const problems = [];
  checkType(types, prompt, "ServerMessage", "mutated", problems, { used: new Set(), unknown: new Set() });
  assert.ok(problems.some((line) => line.includes('"withheld" is missing')), problems.join("\n"));
  assert.ok(problems.some((line) => line.includes("expires_utc_ms: expected i64")), problems.join("\n"));
  assert.ok(problems.some((line) => line.includes('"extra" is refused')), problems.join("\n"));
  // an Option field may be absent (serde reads a missing Option as None)
  const noRisk = structuredClone(busy.find((message) => message.type === "prompt"));
  delete noRisk.prompt.risk;
  const optional = [];
  checkType(types, noRisk, "ServerMessage", "optional", optional, { used: new Set(), unknown: new Set() });
  assert.deepEqual(optional, []);
});

test("what the page sends is a complete ClientMessage: every field present, nothing extra", async () => {
  const types = rustTypes();
  const { activityWindow } = await import("../js/activity.js");
  const { T0 } = await import("../js/transport/demo.js");
  const busy = scenes().find((scene) => scene.name === "busy.json").messages;
  const prompt = busy.find((message) => message.type === "prompt").prompt;
  // captured from the running page by tools/ui/capture-sends.mjs (not written by hand)
  const sent = JSON.parse(readFileSync(new URL("./page-sends.json", import.meta.url), "utf8"));
  for (const message of sent) {
    const problems = [];
    checkType(types, message, "ClientMessage", message.type, problems, { used: new Set(), unknown: new Set() });
    assert.deepEqual(problems, [], message.type);
    assert.equal(checkPageClientMessage(message).ok, true, `the page's own check accepts ${message.type}`);
  }
  // they are the page's own: the chart window of T0, the decision on the busy scene's front prompt
  const activity = sent.find((message) => message.type === "get_activity" && !message.category);
  assert.deepEqual({ ...activity, request: 0 }, { type: "get_activity", request: 0, ...activityWindow(T0) });
  const categorized = sent.find((message) => message.type === "get_activity" && message.category);
  assert.deepEqual({ ...categorized, request: 0 }, { type: "get_activity", request: 0, ...activityWindow(T0), category: "service" });
  const decide = sent.find((message) => message.type === "decide");
  assert.equal(decide.command.seq, prompt.seq);
  assert.equal(decide.command.nonce, prompt.nonce);
  assert.deepEqual(decide.command.subject, prompt.subject);
  assert.ok(prompt.offers.some((offer) => offer.capability === decide.command.capability && offer.decision === decide.command.decision
    && JSON.stringify(offer.term) === JSON.stringify(decide.command.term)), "the decision is one the prompt offered");
  // ids are 1..n, each once
  assert.deepEqual(sent.map((message) => message.request), sent.map((_, index) => index + 1));
  // the old unpaged get_rules is incomplete for the service, and the page refuses to send it
  const old = [];
  checkType(types, { type: "get_rules", request: 9 }, "ClientMessage", "old", old, { used: new Set(), unknown: new Set() });
  // (a missing `after` alone would read as None; the missing `limit` makes it incomplete)
  assert.ok(old.some((line) => line.includes('"limit" is missing')), old.join("\n"));
  assert.equal(checkPageClientMessage({ type: "get_rules", request: 9 }).ok, false);
});

test("decimal strings: the page accepts exactly u64 in decimal, like crate::wire::u64_decimal", () => {
  const busy = scenes().find((scene) => scene.name === "busy.json").messages;
  const record = structuredClone(busy.find((message) => message.type === "events").records[0]);
  const event = (monoNs) => ({ type: "event", record: { ...record, at: { ...record.at, mono_ns: monoNs } } });
  for (const good of ["0", "1", "18446744073709551615"]) assert.equal(checkServerMessage(event(good)).ok, true, good);
  for (const bad of ["", "01", "-1", "1.0", "1e3", "18446744073709551616", "99999999999999999999", " 1", 1]) {
    assert.equal(checkServerMessage(event(bad)).ok, false, String(bad));
  }
});

test("model v5 fields: the page's validator takes them well formed or absent and refuses them malformed", () => {
  const scene = (name) => scenes().find((item) => item.name === name).messages;
  const first = (name, type) => structuredClone(scene(name).find((message) => message.type === type));
  const accepts = (message) => checkServerMessage(message).ok;

  // Prompt.scope: absent from an older service, or one of the two scopes
  const prompt = first("busy.json", "prompt");
  assert.equal(prompt.prompt.scope, "user");
  for (const scope of ["user", "machine"]) assert.equal(accepts({ ...prompt, prompt: { ...prompt.prompt, scope } }), true, scope);
  const olderPrompt = structuredClone(prompt);
  delete olderPrompt.prompt.scope;
  assert.equal(accepts(olderPrompt), true);
  for (const scope of ["", "everyone", 1]) assert.equal(accepts({ ...prompt, prompt: { ...prompt.prompt, scope } }), false, String(scope));

  // Status: digest_pending (u32) and the five counters, both absent from an older service
  const status = first("busy.json", "status");
  assert.ok(status.digest_pending > 0 && status.counters, "the busy scene reports a digest and refusals");
  assert.equal(accepts(status), true);
  const olderStatus = structuredClone(status);
  delete olderStatus.digest_pending;
  delete olderStatus.counters;
  assert.equal(accepts(olderStatus), true);
  for (const bad of [-1, 1.5, "3", 4_294_967_296]) assert.equal(accepts({ ...status, digest_pending: bad }), false, String(bad));
  for (const name of SERVICE_COUNTERS) {
    const missing = { ...status.counters };
    delete missing[name];
    assert.equal(accepts({ ...status, counters: missing }), false, `counters without ${name}`);
    assert.equal(accepts({ ...status, counters: { ...status.counters, [name]: -1 } }), false, `${name} below zero`);
  }

  // Rule.scope in a rules reply
  const rules = first("apps-busy.json", "rules");
  assert.ok(rules.rules.some((rule) => rule.scope === "user") && rules.rules.some((rule) => rule.scope === undefined));
  assert.equal(accepts(rules), true);
  rules.rules[0].scope = "group";
  assert.equal(accepts(rules), false);

  // Sessions.more: absent = false
  const sessions = first("remote-hostile.json", "sessions");
  assert.equal(sessions.more, true);
  assert.equal(accepts(sessions), true);
  delete sessions.more;
  assert.equal(accepts(sessions), true);
  assert.equal(accepts({ ...sessions, more: "yes" }), false);

  // DecisionResult.scope: with a rule, never with an error
  const result = { type: "decision_result", request: 4, policy_version: 9, rule: 31, error: null };
  for (const scope of [undefined, "user", "machine"]) assert.equal(accepts({ ...result, scope }), true, String(scope));
  assert.equal(accepts({ ...result, scope: "all" }), false);
  const refused = { ...result, rule: null, error: { code: "elevation_required", message: "the rule applies to every user" } };
  assert.equal(accepts(refused), true);
  assert.equal(accepts({ ...refused, scope: "user" }), false, "a scope never comes with an error");

  // Activity.journal_start and Activity.downtime
  const activity = first("busy.json", "activity");
  assert.ok(activity.journal_start && activity.downtime.length >= 1);
  assert.equal(accepts(activity), true);
  const olderActivity = structuredClone(activity);
  delete olderActivity.journal_start;
  delete olderActivity.downtime;
  assert.equal(accepts(olderActivity), true);
  const down = activity.downtime[0];
  const withDown = (changes) => ({ ...activity, downtime: [{ ...down, ...changes }] });
  assert.equal(accepts(withDown({ reason: null })), true, "a downtime without a recorded reason");
  assert.equal(accepts(withDown({ to_utc_ms: down.from_utc_ms - 1 })), false, "a downtime that ends before it starts");
  assert.equal(accepts(withDown({ clean: "yes" })), false);
  assert.equal(accepts(withDown({ reason: "x".repeat(129) })), false);
  assert.equal(accepts({ ...activity, downtime: Array.from({ length: MAX_DOWNTIMES }, () => down) }), true);
  assert.equal(accepts({ ...activity, downtime: Array.from({ length: MAX_DOWNTIMES + 1 }, () => down) }), false, "more than the cap");
  assert.equal(accepts({ ...activity, journal_start: { seq: -1, utc_ms: 0 } }), false);
  assert.equal(accepts({ ...activity, journal_start: { seq: 1 } }), false);
});

test("the demo exercises every model v5 case the window words specially", () => {
  const seen = { promptScopes: new Set(), ruleUser: false, anotherUser: false, digest: false, counters: false, sessionsMore: false,
    journalStart: false, clean: false, unclean: false, netBlock: false, uncleanStart: false };
  for (const { messages } of scenes()) {
    for (const message of messages) {
      if (message.type === "prompt" && message.prompt.scope) seen.promptScopes.add(message.prompt.scope);
      if (message.type === "rules" && message.rules.some((rule) => rule.scope === "user")) seen.ruleUser = true;
      if (message.type === "status" && message.digest_pending > 0) seen.digest = true;
      if (message.type === "status" && Object.values(message.counters ?? {}).some((count) => count > 0)) seen.counters = true;
      if (message.type === "sessions" && message.more === true) seen.sessionsMore = true;
      if (message.type === "activity") {
        if (message.journal_start) seen.journalStart = true;
        for (const down of message.downtime ?? []) seen[down.clean ? "clean" : "unclean"] = true;
      }
    }
    walk(messages, (key, value, _path, owner) => {
      if (key === "sid" && value === ANOTHER_USER) seen.anotherUser = true;
      if (key === "type" && value === "net_block_changed") seen.netBlock = true;
      if (key === "reason" && owner?.type === "service_start" && value === "service.unclean_stop") seen.uncleanStart = true;
    });
  }
  assert.deepEqual([...seen.promptScopes].sort(), ["machine", "user"]);
  for (const [name, value] of Object.entries(seen)) if (name !== "promptScopes") assert.equal(value, true, name);
});

test("page-sends.json, read by the Rust contract test, holds complete page messages of every type the page sends", () => {
  const types = rustTypes();
  const sends = JSON.parse(readFileSync(new URL("./page-sends.json", import.meta.url), "utf8"));
  for (const message of sends) {
    const problems = [];
    checkType(types, message, "ClientMessage", message.type, problems, { used: new Set(), unknown: new Set() });
    assert.deepEqual(problems, [], message.type);
    assert.equal(checkPageClientMessage(message).ok, true, message.type);
  }
  // every request type main.js, popup.js, apps.js, history.js, remote.js and prompt.js build
  assert.deepEqual([...new Set(sends.map((message) => message.type))].sort(),
    ["decide", "get_activity", "get_apps", "get_events", "get_rules", "get_sessions", "revoke_rule"]);
});
