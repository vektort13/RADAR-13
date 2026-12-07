// RADAR-13 · contrast check of the design tokens (WCAG 2.1 AA).
//
//   node tools/ui/contrast.mjs          prints the table, exits 1 on a failure
//
// Reads the custom properties of ui/styles/tokens.css and the tokens the
// shell adds (ui/styles/shell.css :root) and checks the colour pairs the
// interface actually uses:
//
//   text      4.5:1   every text colour on every surface it is set on
//   large     3:1     the giant numerals and the spine word (≥ 24 px, or ≥ 18.66 px bold)
//   graphic   3:1     strokes and rules that carry meaning: state marks, rules, focus rings
//   info      —       fills that always come with a shape, a word or a table view
//                     (chart lanes, state fills); printed, never failing
//
// It also checks the owner's rule "НЕ ЧЕРНЫМ": no surface token is darker than
// cobalt, and no stylesheet paints a background with a text colour (ink,
// the greys for text, the -text state colours).
//
// Rules behind the pairs: docs/src/properties/design-system.md («Доступность»).

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const STYLES = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "ui", "styles");

// ---------------------------------------------------------------- tokens

/** Custom properties declared in the top-level :root blocks (not inside @media). */
function rootTokens(css) {
  const out = new Map();
  const text = css.replace(/\/\*[\s\S]*?\*\//g, "");
  let depth = 0;
  let index = 0;
  while (index < text.length) {
    const at = text.indexOf(":root", index);
    if (at < 0) break;
    // depth of the :root selector: count braces before it
    depth = 0;
    for (let scan = 0; scan < at; scan += 1) depth += text[scan] === "{" ? 1 : text[scan] === "}" ? -1 : 0;
    const open = text.indexOf("{", at);
    const close = text.indexOf("}", open);
    if (depth === 0) {
      for (const match of text.slice(open + 1, close).matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) out.set(match[1], match[2].trim());
    }
    index = close + 1;
  }
  return out;
}

const tokens = new Map([
  ...rootTokens(readFileSync(join(STYLES, "tokens.css"), "utf8")),
  ...rootTokens(readFileSync(join(STYLES, "shell.css"), "utf8")),
]);

/** Resolves a token name, a hex literal or "white" to [r, g, b] in 0..255. */
function rgb(name, seen = new Set()) {
  if (name === "white") return [255, 255, 255];
  let value = name.startsWith("--") ? tokens.get(name) : name;
  if (value === undefined) throw new Error(`unknown token ${name}`);
  const ref = /^var\((--[a-z0-9-]+)\)$/i.exec(value);
  if (ref) {
    if (seen.has(ref[1])) throw new Error(`token cycle at ${ref[1]}`);
    seen.add(ref[1]);
    return rgb(ref[1], seen);
  }
  value = value.toLowerCase();
  if (value === "#fff" || value === "#ffffff") return [255, 255, 255];
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/.exec(value);
  if (!hex) throw new Error(`${name} is not a solid colour: ${value}`);
  const full = hex[1].length === 3 ? [...hex[1]].map((ch) => ch + ch).join("") : hex[1];
  return [0, 2, 4].map((at) => parseInt(full.slice(at, at + 2), 16));
}

function luminance([r, g, b]) {
  const lin = (c) => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function ratio(a, b) {
  const [hi, lo] = [luminance(rgb(a)), luminance(rgb(b))].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

// ---------------------------------------------------------------- pairs

// "narrowed": a source a setting narrows (a quiet partial, ui/js/partial.js): ink word, cobalt mark and hatch
const STATES = ["fact", "prevented", "attention", "problem", "unknown", "live", "narrowed"];
const PAPERS = ["--paper", "--n-0", "--n-50", "--mist"];

/** [kind, foreground, background, where] */
const PAIRS = [];
const add = (kind, fg, bgs, where) => { for (const bg of [].concat(bgs)) PAIRS.push([kind, fg, bg, where]); };

// text on the paper surfaces
add("text", "--ink", [...PAPERS, "--n-100", "--n-200", "--citron-soft", "--cobalt-soft", "--cobalt-haze", "--peony-soft"], "sentences, titles, numbers");
add("text", "--n-700", [...PAPERS, "--n-100", "--n-200", "--citron-soft", "--unknown-tint", "--attention-tint", "--problem-tint"], "secondary text, meta lines, disabled primary button");
add("text", "--n-600", [...PAPERS, "--citron-soft", "--problem-tint"], "tertiary text, axis ticks, kickers");
add("text", "--cobalt-text", [...PAPERS, "--cobalt-soft"], "links, «Вся история», live state");
add("text", "--peony-text", [...PAPERS], "section numerals, popup wordmark");
add("text", "--ink", "--citron", "the «what happened» field: kicker, sentence, chips");
add("text", "white", ["--cobalt"], "the «how we observe» field, primary buttons");
add("text", "--ink", ["--peony"], "the spine: wordmark and the 11 px meta line");
for (const state of STATES) {
  add("text", `--${state}-text`, ["--paper", "--n-0", `--${state}-tint`], `state word and band of «${state}»`);
}
add("text", "--attention-text", ["--citron-soft"], "a marked code point in a lit feed row");
add("text", "--problem-text", ["--n-0"], "source number on a hatched segment (white backing)");
add("text", "--unknown-text", ["--n-0"], "source number on a dotted segment (white backing)");
add("text", "--cobalt-text", ["--n-0"], "source number on a narrowed segment (white backing)");
for (const [token] of [["--code-key"], ["--code-str"], ["--code-num"], ["--code-kw"], ["--code-comment"]]) add("text", token, ["--code-bg"], "code in the documentation");

// large text: the giant numerals and the spine word
add("large", "--ink", ["--citron"], "giant numeral of the citron field");
add("large", "white", ["--cobalt"], "giant numeral of the cobalt field");
add("large", "white", ["--peony"], "«13» of the spine wordmark");
add("large", "--unknown-text", ["--unknown-tint"], "giant numeral when the status is not fresh");

// graphics that carry meaning
add("graphic", "--cobalt", ["--paper", "--n-0"], "thick rules, chart bars, button borders");
add("graphic", "--peony", ["--paper", "--n-0", "--mist"], "focus ring");
add("graphic", "--citron", ["--cobalt"], "focus ring on cobalt");
add("graphic", "--ink", ["--citron"], "the «now» point outline");
for (const state of STATES) add("graphic", `--${state}-text`, ["--paper", `--${state}-tint`], `mark shape of «${state}»`);
add("graphic", "--cobalt-text", ["--paper", "--n-0", "--narrowed-tint"], "the narrowed mark (cobalt, components.css)");
add("graphic", "--n-600", ["--paper", "--n-0"], "the journal-start marker of the charts (model v5), with its n-700 label");
add("graphic", "--cobalt-text", ["--cobalt-soft"], "a mark on the quiet stopped band of the history (model v5)");

// fills that never stand alone
add("info", "--cobalt-haze", ["--paper"], "chart lane cell, step 1 (table view exists)");
add("info", "--cobalt-mid", ["--paper"], "chart lane cell, step 2");
add("info", "--n-500", ["--paper"], "chart baseline");
for (const state of STATES) add("info", `--${state}-mid`, ["--paper"], `state line and mark fill of «${state}»`);
add("info", "--cobalt", ["--cobalt-soft"], "the narrowed hatch (always with its mark and the word «неполно»)");
// the inbound-drops scale (model v4): the lighter steps never stand alone — each carries a fact-mid edge
add("info", "--fact-soft", ["--paper", "--n-100", "--fact-mid"], "inbound drops: internet bar (view 04), lane cell step 2 — with a fact-mid edge");
add("info", "--fact-tint", ["--n-100"], "inbound drops: lane cell step 1 — with a fact-mid edge");
add("graphic", "--fact-mid", ["--paper", "--n-100", "--fact-tint"], "inbound drops: the edge of the lighter cells and bars, local-network bar");

const NEED = { text: 4.5, large: 3, graphic: 3, info: 0 };

// ---------------------------------------------------------------- surfaces

// Every token used as an area. None may be darker than cobalt.
const SURFACES = [
  "--paper", "--mist", "--citron", "--citron-soft", "--cobalt", "--cobalt-soft", "--cobalt-haze", "--cobalt-mid", "--peony", "--peony-soft",
  "--n-0", "--n-50", "--n-100", "--n-200", "--n-300", "--n-400", "--n-500", "--code-bg", "--fact-soft",
  ...STATES.flatMap((state) => [`--${state}-mid`, `--${state}-tint`]),
];
/** Text colours: they must never be painted as a background. */
const TEXT_ONLY = ["--ink", "--n-900", "--n-700", "--n-600", "--cobalt-text", "--peony-text", ...STATES.map((state) => `--${state}-text`)];

function backgroundsWithTextColours() {
  const problems = [];
  for (const file of readdirSync(STYLES).filter((name) => name.endsWith(".css"))) {
    const css = readFileSync(join(STYLES, file), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
    for (const match of css.matchAll(/([^{}]*)\{([^{}]*)\}/g)) {
      for (const decl of match[2].matchAll(/background(?:-color)?\s*:\s*([^;]+)/g)) {
        for (const token of TEXT_ONLY) {
          if (decl[1].includes(`var(${token})`) && !/scale__tick/.test(match[1])) {
            problems.push(`${file}: ${match[1].trim().split("\n").pop()} { background: ${decl[1].trim()} }`);
          }
        }
      }
    }
  }
  return problems;
}

// ---------------------------------------------------------------- report

let failures = 0;
const rows = [];
for (const [kind, fg, bg, where] of PAIRS) {
  const value = ratio(fg, bg);
  const need = NEED[kind];
  const pass = value >= need;
  if (!pass && kind !== "info") failures += 1;
  rows.push({ kind, pair: `${fg} on ${bg}`, ratio: value.toFixed(2), need: need ? `${need}:1` : "—", result: kind === "info" ? "info" : pass ? "pass" : "FAIL", where });
}

const pad = (text, width) => String(text).padEnd(width);
const widths = { kind: 8, pair: 40, ratio: 7, need: 6, result: 6 };
console.log(`${pad("kind", widths.kind)}${pad("pair", widths.pair)}${pad("ratio", widths.ratio)}${pad("need", widths.need)}${pad("", widths.result)}where`);
for (const row of rows) {
  console.log(`${pad(row.kind, widths.kind)}${pad(row.pair, widths.pair)}${pad(row.ratio, widths.ratio)}${pad(row.need, widths.need)}${pad(row.result, widths.result)}${row.where}`);
}

const floor = luminance(rgb("--cobalt"));
const dark = SURFACES.filter((token) => luminance(rgb(token)) < floor - 1e-9);
console.log("");
console.log(`surfaces: ${SURFACES.length} tokens; the darkest allowed is --cobalt (relative luminance ${floor.toFixed(3)})`);
for (const token of dark) console.log(`FAIL surface ${token} is darker than cobalt (${luminance(rgb(token)).toFixed(3)})`);
const painted = backgroundsWithTextColours();
for (const line of painted) console.log(`FAIL a text colour is painted as a surface: ${line}`);
failures += dark.length + painted.length;

const counted = rows.filter((row) => row.kind !== "info");
console.log("");
console.log(`${counted.length - (failures - dark.length - painted.length)}/${counted.length} pairs pass; ${rows.length - counted.length} informational; ${dark.length + painted.length} surface problem(s).`);
if (failures > 0) {
  console.log(`${failures} failure(s).`);
  process.exitCode = 1;
} else {
  console.log("All contrast checks passed.");
}
