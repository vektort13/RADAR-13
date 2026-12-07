// RADAR-13 · state marks and icons: one inline SVG sprite, built with DOM
// calls (no markup strings) and installed once per document.
//
// STATE MARKS — the shape is the meaning; colour only repeats it
// (docs/src/properties/design-system.md, «Состояния»):
//   fact       solid disc                 it happened and we observed it
//   prevented  ring with a bar            stopped before it happened
//   attention  dashed diamond             a suspicion: reasons, not proof
//   problem    hatched square             the protection itself is impaired
//   partial    half-hatched dashed square a source observes with known loss (a problem, smaller)
//   unknown    dotted ring                no data, or data too old to state
//   live       ring with a dot            a source works and was checked recently
//   narrowed   half-dotted ring, a dot    a source works, but a setting narrows what it sees
//                                         (a quiet partial, partial.js): calm, never a problem
//
//   mark("fact")                      -> <svg class="mark mark--fact">, colour from the nearest .s-* class
//   mark("live", { size: 20, label }) -> with an accessible name; without `label` it is decorative
//   icon("clipboard")                 -> a 16 px stroke icon (.ico of base.css)
//
// Icons are drawn on a 20 x 20 grid with one stroke width; they carry no state.

import { s } from "../dom.js";
import { ORBIT_ICONS } from "./orbit-icons.js";

/** @type {Record<string, (g: SVGElement) => void>} */
const MARKS = {
  fact: (g) => g.append(s("circle", { cx: 10, cy: 10, r: 6.4, fill: "currentColor", stroke: "none" })),
  prevented: (g) => g.append(
    s("circle", { cx: 10, cy: 10, r: 7, fill: "none", "stroke-width": 2 }),
    s("path", { d: "M6.4 10h7.2", fill: "none", "stroke-width": 2.6 }),
  ),
  attention: (g) => g.append(
    s("path", { d: "M10 2.2 17.8 10 10 17.8 2.2 10Z", fill: "none", "stroke-width": 2, "stroke-dasharray": "2.9 2.3", "stroke-linejoin": "round" }),
    s("circle", { cx: 10, cy: 10, r: 1.5, fill: "currentColor", stroke: "none" }),
  ),
  problem: (g) => g.append(
    s("rect", { x: 3, y: 3, width: 14, height: 14, fill: "none", "stroke-width": 2 }),
    s("path", { d: "M4 9.5 9.5 4M4 15 15 4M5 16 16 5M10.5 16 16 10.5", fill: "none", "stroke-width": 1.5, "stroke-linecap": "butt" }),
  ),
  // the edge is broken where events were lost: dashed, so it never reads as the solid problem square
  partial: (g) => g.append(
    s("rect", { x: 3, y: 3, width: 14, height: 14, fill: "none", "stroke-width": 2, "stroke-dasharray": "4.5 2.5", "stroke-dashoffset": "-1" }),
    s("path", { d: "M5 16 16 5M9 16 16 9M13 16 16 13", fill: "none", "stroke-width": 1.5, "stroke-linecap": "butt" }),
  ),
  unknown: (g) => g.append(
    s("circle", { cx: 10, cy: 10, r: 7, fill: "none", "stroke-width": 2.4, "stroke-dasharray": "0.01 3.665", "stroke-linecap": "round" }),
  ),
  live: (g) => g.append(
    s("circle", { cx: 10, cy: 10, r: 7, fill: "none", "stroke-width": 2 }),
    s("circle", { cx: 10, cy: 10, r: 2.8, fill: "currentColor", stroke: "none" }),
  ),
  // the live ring whose right half is dotted like «unknown»: it works, part of it is not seen by choice
  narrowed: (g) => g.append(
    s("path", { d: "M10 3a7 7 0 0 0 0 14", fill: "none", "stroke-width": 2 }),
    s("path", { d: "M10 3a7 7 0 0 1 0 14", fill: "none", "stroke-width": 2.4, "stroke-dasharray": "0.01 3.665", "stroke-linecap": "round" }),
    s("circle", { cx: 10, cy: 10, r: 2.8, fill: "currentColor", stroke: "none" }),
  ),
};

/** Stroke icons: path data on a 20 x 20 grid. */
const ICONS = ORBIT_ICONS;

// The signature icons with a broken stroke are built separately: "unsigned"
// (dashed circle, a bar) and "sigunknown" (dotted circle, a question mark:
// the signature was not checked).
const DASHED_ICONS = {
  unsigned: (g) => g.append(
    s("circle", { cx: 10, cy: 10, r: 7, "stroke-dasharray": "2.6 2.4" }),
    s("path", { d: "M7 10h6" }),
  ),
  sigunknown: (g) => g.append(
    s("circle", { cx: 10, cy: 10, r: 7, "stroke-dasharray": "0.1 2.6" }),
    s("path", { d: "M8.100 8.200a2 2 0 1 1 2.700 1.900c-.5.200-.8.600-.8 1.100v.6M10 13.900v.010" }),
  ),
};

export const MARK_NAMES = Object.freeze(Object.keys(MARKS));
export const ICON_NAMES = Object.freeze([...Object.keys(ICONS), ...Object.keys(DASHED_ICONS)]);

/** Capability to icon name. */
export const CAPABILITY_ICON = Object.freeze({
  "net": "net", "clip.read": "clipboard", "clip.write": "clipboard", "screen": "screen", "kbd.hook": "keyboard",
  "kbd.poll": "keyboard", "kbd.raw": "keyboard", "remote": "remote", "cam": "cam", "mic": "mic", "autorun": "autorun",
});

/** Installs the sprite into the document once. Safe to call repeatedly. */
export function installSprite(doc = document) {
  if (doc.getElementById("r13-sprite")) return;
  const defs = s("defs", null);
  for (const [name, build] of Object.entries(MARKS)) {
    const symbol = s("symbol", { id: `m-${name}`, viewBox: "0 0 20 20" });
    build(symbol);
    defs.append(symbol);
  }
  for (const [name, paths] of Object.entries(ICONS)) {
    const symbol = s("symbol", { id: `i-${name}`, viewBox: "0 0 20 20" });
    for (const d of paths) symbol.append(s("path", { d }));
    defs.append(symbol);
  }
  for (const [name, build] of Object.entries(DASHED_ICONS)) {
    const symbol = s("symbol", { id: `i-${name}`, viewBox: "0 0 20 20" });
    build(symbol);
    defs.append(symbol);
  }
  // The hatch: «here we were not observing». The only pattern of the system.
  defs.append(
    s("pattern", { id: "r13-hatch", width: 7, height: 7, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" },
      s("rect", { class: "hatch-bg", width: 7, height: 7 }),
      s("line", { class: "hatch-ln", x1: 1, y1: 0, x2: 1, y2: 7 })),
    s("pattern", { id: "r13-hatch-quiet", width: 6, height: 6, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" },
      s("rect", { class: "hatch-bg hatch-bg--quiet", width: 6, height: 6 }),
      s("line", { class: "hatch-ln hatch-ln--quiet", x1: 1, y1: 0, x2: 1, y2: 6 })),
    // The same two hatches without their ground: laid OVER the cells and bars of a gap, so that a
    // count drawn in a stretch that was not fully observed still shows the hatch (same phase as above).
    s("pattern", { id: "r13-hatch-lines", width: 7, height: 7, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" },
      s("line", { class: "hatch-ln", x1: 1, y1: 0, x2: 1, y2: 7 })),
    s("pattern", { id: "r13-hatch-quiet-lines", width: 6, height: 6, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" },
      s("line", { class: "hatch-ln hatch-ln--quiet", x1: 1, y1: 0, x2: 1, y2: 6 })),
    // Observed in part for a problem (events lost, a failure, a reason not known): the problem hatch, lighter
    // than «not observed» (thinner, sparser lines), never the grey of «not confirmed».
    s("pattern", { id: "r13-hatch-partial", width: 9, height: 9, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" },
      s("rect", { class: "hatch-bg hatch-bg--partial", width: 9, height: 9 }),
      s("line", { class: "hatch-ln hatch-ln--partial", x1: 1, y1: 0, x2: 1, y2: 9 })),
    s("pattern", { id: "r13-hatch-partial-lines", width: 9, height: 9, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" },
      s("line", { class: "hatch-ln hatch-ln--partial", x1: 1, y1: 0, x2: 1, y2: 9 })),
    // Not observed in part because a setting narrows the source (a quiet partial): the same hatch in cobalt,
    // so «not everything is seen» stays visible without reading as a problem.
    s("pattern", { id: "r13-hatch-narrowed", width: 7, height: 7, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" },
      s("rect", { class: "hatch-bg hatch-bg--narrowed", width: 7, height: 7 }),
      s("line", { class: "hatch-ln hatch-ln--narrowed", x1: 1, y1: 0, x2: 1, y2: 7 })),
    s("pattern", { id: "r13-hatch-narrowed-lines", width: 7, height: 7, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" },
      s("line", { class: "hatch-ln hatch-ln--narrowed", x1: 1, y1: 0, x2: 1, y2: 7 })),
  );
  const sprite = s("svg", { id: "r13-sprite", class: "sprite", width: 0, height: 0, "aria-hidden": "true", focusable: "false" }, defs);
  doc.body.insertBefore(sprite, doc.body.firstChild);
}

/**
 * The class of a source's segment at the foot of a cobalt field. A source that
 * does not observe is cut out of the field and hatched; a source whose
 * integrity is not verified still observes, so it is cut out on the plain
 * problem tint with its mark and a solid problem line, never the hatch (the
 * hatch means only «here we were not observing»). A source narrowed by a
 * setting keeps half its segment cobalt and the rest under the cobalt hatch:
 * not everything is observed, and it is not a problem.
 * @param {string} markName  the segment's mark (live, narrowed, partial, unknown, problem)
 * @param {string|null} state the source state, when known
 */
export function segClass(markName, state) {
  if (markName === "live") return null;
  if (markName === "narrowed") return "is-narrowed";
  if (markName === "partial") return "is-partial";
  if (markName === "unknown") return "is-unknown";
  return state === "integrity_unverified" ? "is-integrity" : "is-problem";
}

/**
 * A state mark.
 * @param {"fact"|"prevented"|"attention"|"problem"|"partial"|"unknown"|"live"|"narrowed"} name
 * @param {{ size?: 12|14|16|18|20|24|32, label?: string, class?: string }} [options]
 */
export function mark(name, options = {}) {
  const known = Object.hasOwn(MARKS, name) ? name : "unknown";
  const size = options.size ?? 16;
  const attrs = {
    class: ["mark", `mark--${known}`, `mark--${size}`, options.class],
    viewBox: "0 0 20 20", width: size, height: size, focusable: "false",
  };
  if (options.label) {
    attrs.role = "img";
    attrs["aria-label"] = options.label;
  } else attrs["aria-hidden"] = "true";
  return s("svg", attrs, s("use", { href: `#m-${known}` }));
}

/**
 * A stroke icon.
 * @param {string} name one of ICON_NAMES
 * @param {{ size?: 14|16|18|20, label?: string, class?: string }} [options]
 */
export function icon(name, options = {}) {
  const known = ICON_NAMES.includes(name) ? name : "info";
  const size = options.size ?? 16;
  const attrs = {
    class: ["ico", size !== 16 ? `ico--${size}` : null, options.class],
    viewBox: "0 0 20 20", width: size, height: size, focusable: "false",
  };
  if (options.label) {
    attrs.role = "img";
    attrs["aria-label"] = options.label;
  } else attrs["aria-hidden"] = "true";
  return s("svg", attrs, s("use", { href: `#i-${known}` }));
}
