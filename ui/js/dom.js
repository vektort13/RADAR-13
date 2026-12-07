// RADAR-13 · the safe element builder.
//
// The page has no innerHTML, insertAdjacentHTML, outerHTML or document.write
// anywhere: data reaches the document only as text nodes and as attribute
// values set through this module. A file name such as
// "<img src=x onerror=alert(1)>.exe" is therefore just text.
//
//   h("p", { class: "ev__meta" }, "text ", h("b", null, "bold"))
//   s("circle", { cx: 10, cy: 10, r: 4 })                       SVG namespace
//   extText("C:\\Users\\user\\...\\app.exe", { path: 48 })      an external string, shown safely
//   parts(tp("s.clip_read.app", { app: ext(name) }))            a localised sentence with external parts
//
// Attributes: a plain object. Special keys:
//   class      string or array (falsy items are skipped)
//   dataset    object, set as data-* attributes
//   on         object of event listeners, e.g. { click: fn }
//   text       text content (same as a single string child)
// `style`, `srcdoc` and every on* attribute are refused: the Content-Security-
// Policy forbids them and nothing in the interface needs them. Dynamic
// geometry goes through SVG attributes or `setVar` / `el.style.setProperty`.

import { displaySegments, ellipsizePath, ellipsizeMiddle, safeText } from "./format.js";

const SVG_NS = "http://www.w3.org/2000/svg";
const XLINK_NS = "http://www.w3.org/1999/xlink";

function refuse(name) {
  const lower = name.toLowerCase();
  return lower === "style" || lower === "srcdoc" || lower === "innerhtml" || lower === "formaction" || lower.startsWith("on");
}

/** Only in-document fragments, relative paths below the page and safe schemes. */
function safeHref(value) {
  const text = String(value);
  if (text.startsWith("#")) return text;
  if (/^[a-z0-9_./-]+(\?[a-z0-9_=&.-]*)?(#[a-z0-9_/.-]*)?$/i.test(text) && !text.includes("..") && !text.startsWith("/")) return text;
  return "#";
}

function applyAttrs(el, attrs) {
  if (!attrs) return;
  for (const [name, value] of Object.entries(attrs)) {
    if (value === null || value === undefined || value === false) continue;
    if (name === "class") {
      const list = Array.isArray(value) ? value.filter(Boolean).join(" ") : String(value);
      if (list) el.setAttribute("class", list);
    } else if (name === "dataset") {
      for (const [key, item] of Object.entries(value)) if (item !== null && item !== undefined) el.dataset[key] = String(item);
    } else if (name === "on") {
      for (const [type, listener] of Object.entries(value)) if (typeof listener === "function") el.addEventListener(type, listener);
    } else if (name === "text") {
      el.textContent = String(value);
    } else if (refuse(name)) {
      throw new Error(`attribute "${name}" is not allowed`);
    } else if (name === "href") {
      el.setAttribute("href", safeHref(value));
    } else if (value === true) {
      el.setAttribute(name, "");
    } else {
      el.setAttribute(name, String(value));
    }
  }
}

/** The product name: one word for line breaking, never split at its hyphen («RADAR-» / «13»). */
const BRAND = "RADAR-13";
/** Elements whose content is text only: the name stays a plain text node there. */
const TEXT_ONLY = new Set(["OPTION", "TEXTAREA", "TITLE", "SCRIPT", "STYLE"]);

/**
 * Appends text, keeping the product name on one line: inside HTML it becomes
 * `<span class="nobr">RADAR-13</span>` (base.css). SVG text and text-only
 * elements get plain text nodes.
 */
function appendText(el, text) {
  const html = el.namespaceURI !== SVG_NS && !TEXT_ONLY.has(el.nodeName);
  if (!html || !text.includes(BRAND)) {
    el.appendChild(document.createTextNode(text));
    return;
  }
  text.split(BRAND).forEach((piece, index) => {
    if (index > 0) {
      const word = document.createElement("span");
      word.className = "nobr";
      word.textContent = BRAND;
      el.appendChild(word);
    }
    if (piece !== "") el.appendChild(document.createTextNode(piece));
  });
}

function append(el, children) {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (Array.isArray(child)) append(el, child);
    else if (child instanceof Node) el.appendChild(child);
    else appendText(el, String(child));
  }
}

/**
 * A giant figure set in Unbounded. Its zero is as round as the letter O and
 * the font has no slashed or dotted zero, so every "0" is wrapped and the
 * stylesheet puts a dot inside it (.fig__zero, base.css). One element, so a
 * flex parent sees one item.
 *
 * Its width in digits goes into `--fig-ch` (a group separator counts as a
 * third of a digit): the stylesheet sets a long figure smaller, so that it
 * stays inside its field at every width (overview.css «.ans__num .fig»).
 */
export function figure(text) {
  const value = String(text);
  const el = h("span", { class: "fig" });
  for (const piece of value.split(/(0)/)) {
    if (piece === "") continue;
    el.appendChild(piece === "0" ? h("span", { class: "fig__zero" }, "0") : document.createTextNode(piece));
  }
  el.style.setProperty("--fig-ch", String(figureWidth(value)));
  return el;
}

/** Width of a figure in digits: a digit or sign counts 1, a space or separator a third. */
export function figureWidth(text) {
  let width = 0;
  for (const ch of String(text)) width += /[\s.,'   ]/u.test(ch) ? 1 / 3 : 1;
  return Math.round(width * 100) / 100;
}

/** Creates an HTML element. Strings among the children become text nodes. */
export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  applyAttrs(el, attrs);
  append(el, children);
  return el;
}

/** Creates an SVG element. */
export function s(tag, attrs, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  if (attrs) {
    for (const [name, value] of Object.entries(attrs)) {
      if (value === null || value === undefined || value === false) continue;
      if (name === "class") {
        const list = Array.isArray(value) ? value.filter(Boolean).join(" ") : String(value);
        if (list) el.setAttribute("class", list);
      } else if (name === "on") {
        for (const [type, listener] of Object.entries(value)) if (typeof listener === "function") el.addEventListener(type, listener);
      } else if (name === "dataset") {
        for (const [key, item] of Object.entries(value)) if (item !== null && item !== undefined) el.dataset[key] = String(item);
      } else if (refuse(name)) {
        throw new Error(`attribute "${name}" is not allowed`);
      } else if (name === "href") {
        // Only references to symbols of this document.
        const ref = String(value);
        el.setAttribute("href", ref.startsWith("#") ? ref : "#");
        el.setAttributeNS(XLINK_NS, "xlink:href", ref.startsWith("#") ? ref : "#");
      } else {
        el.setAttribute(name, String(value));
      }
    }
  }
  append(el, children);
  return el;
}

/** Removes every child of a node. */
export function clear(node) {
  node.replaceChildren();
  return node;
}

/** Replaces the children of a node. */
export function mount(node, ...children) {
  const fragment = document.createDocumentFragment();
  append(fragment, children);
  node.replaceChildren(fragment);
  return node;
}

/** Sets a CSS custom property through the CSSOM (allowed by the Content-Security-Policy). */
export function setVar(el, name, value) {
  el.style.setProperty(name, String(value));
  return el;
}

/**
 * An external string, shown safely: sanitised, in the monospace face, with
 * hostile code points as visible markers and foreign letters marked.
 *
 * @param {string} value the raw external string
 * @param {object} [options]
 * @param {number} [options.path]   cut as a path in the middle to this many characters
 * @param {number} [options.max]    cut in the middle to this many characters
 * @param {string} [options.class]  extra class
 * @param {boolean} [options.title] put the full sanitised text into the title attribute (default: when cut)
 * @param {(key: string, params?: object) => string} [options.t] translator for the marker tooltips
 */
export function extText(value, options = {}) {
  const full = safeText(value);
  let shown = full;
  if (options.path) shown = ellipsizePath(full, options.path);
  else if (options.max) shown = ellipsizeMiddle(full, options.max);
  const el = h("span", { class: ["ext", options.class] });
  for (const segment of displaySegments(shown)) {
    if (segment.kind === "code") {
      el.appendChild(h("span", {
        class: "ext__code",
        title: options.t ? options.t("hostile.code", { code: segment.value.slice(1, -1) }) : null,
      }, segment.value));
    } else if (segment.kind === "alien") {
      el.appendChild(h("span", {
        class: "ext__alien",
        title: options.t ? options.t("hostile.alien", { script: options.t(`script.${segment.script}`) }) : null,
      }, segment.value));
    } else el.appendChild(document.createTextNode(segment.value));
  }
  if (options.title ?? shown !== full) el.setAttribute("title", full);
  return el;
}

/**
 * Renders the parts of a localised sentence (i18n `tp`): plain strings as
 * text, external strings through `extText`, technical tokens in monospace.
 * @param {(string | { ext: string } | { code: string })[]} list
 * @param {{ t?: Function }} [options]
 * @returns {DocumentFragment}
 */
export function parts(list, options = {}) {
  const fragment = document.createDocumentFragment();
  for (const part of list) {
    if (typeof part === "string") appendText(fragment, part);
    else if (part && typeof part === "object" && "ext" in part) fragment.appendChild(extText(part.ext, { t: options.t }));
    else if (part && typeof part === "object" && "code" in part) fragment.appendChild(h("span", { class: "tok" }, safeText(part.code)));
  }
  return fragment;
}

/**
 * Re-renders a container only when `signature` changed since the last call,
 * and puts keyboard focus back on the element with the same `data-focus-key`.
 * @returns {boolean} whether the container was rebuilt
 */
export function renderIfChanged(container, signature, build) {
  if (container.__signature === signature) return false;
  container.__signature = signature;
  const active = document.activeElement;
  const focusKey = active && container.contains(active) ? active.closest("[data-focus-key]")?.dataset.focusKey ?? null : null;
  mount(container, build());
  if (focusKey !== null) {
    for (const candidate of container.querySelectorAll("[data-focus-key]")) {
      if (candidate.dataset.focusKey === focusKey) {
        candidate.focus({ preventScroll: true });
        break;
      }
    }
  }
  return true;
}

/** Announces a message to assistive technology through the polite live region. */
export function announce(message) {
  const region = document.getElementById("live");
  if (!region) return;
  // Clearing first makes a repeated message audible again.
  region.textContent = "";
  window.setTimeout(() => {
    region.textContent = message;
  }, 30);
}

/** Elements inside `root` that can take keyboard focus, in document order. */
export function focusable(root) {
  return [...root.querySelectorAll('a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"]), input, select, textarea')]
    .filter((el) => !el.hasAttribute("hidden") && el.getClientRects().length > 0);
}
