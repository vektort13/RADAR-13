// RADAR-13 · the tooltip: one light floating box for the whole page.
//
//   showTip(content, { x, y })            near a point (viewport coordinates)
//   showTip(content, { anchor: element }) above or below an element
//   hideTip()
//   hint(element, "text")                 a text hint on hover and on keyboard focus
//
// `content` is a string or a DOM node. The box is positioned through the
// CSSOM, never clipped by the viewport, and never takes pointer events. It is
// a visual aid only: whatever it says is also available to assistive
// technology through the element's own label or description.

import { h, mount } from "../dom.js";
import { enterMotion, leaveMotion } from "../motion.js";

const GAP = 12;
let box = null;

function ensure() {
  if (box && box.isConnected) return box;
  const slot = document.getElementById("tip") ?? document.body;
  box = h("div", { class: "tip", role: "tooltip", id: "r13-tip", hidden: true });
  slot.appendChild(box);
  return box;
}

/**
 * Shows the tooltip.
 * @param {string|Node} content
 * @param {{ x?: number, y?: number, anchor?: Element, state?: string }} where
 */
export function showTip(content, where = {}) {
  const el = ensure();
  const opening = el.hidden || el.classList.contains("motion-leaving");
  mount(el, typeof content === "string" ? document.createTextNode(content) : content);
  el.className = where.state ? `tip s-${where.state}` : "tip";
  el.hidden = false;
  // Measure at the origin, then place.
  el.style.transform = "translate(0px, 0px)";
  const size = el.getBoundingClientRect();
  const vw = document.documentElement.clientWidth;
  const vh = document.documentElement.clientHeight;
  let x;
  let y;
  if (where.anchor) {
    const rect = where.anchor.getBoundingClientRect();
    x = rect.left + rect.width / 2 - size.width / 2;
    y = rect.top - size.height - 8;
    if (y < 8) y = rect.bottom + 8;
  } else {
    x = (where.x ?? 0) + GAP;
    y = (where.y ?? 0) - size.height - GAP;
    if (x + size.width > vw - 8) x = (where.x ?? 0) - size.width - GAP;
    if (y < 8) y = (where.y ?? 0) + GAP;
  }
  x = Math.max(8, Math.min(x, vw - size.width - 8));
  y = Math.max(8, Math.min(y, vh - size.height - 8));
  el.style.transform = `translate(${Math.round(x)}px, ${Math.round(y)}px)`;
  if (opening) enterMotion(el, "tooltip");
}

export function hideTip() {
  if (!box || box.hidden || box.classList.contains("motion-leaving")) return;
  const el = box;
  el.classList.add("motion-leaving");
  leaveMotion(el, "tooltip", () => {
    el.hidden = true;
    el.classList.remove("motion-leaving");
  });
}

/**
 * Gives an element a text hint that appears on hover and on keyboard focus.
 * The text also becomes the element's accessible description.
 * @param {Element} element
 * @param {string} text
 */
export function hint(element, text) {
  if (!text) return element;
  element.setAttribute("aria-description", text);
  const show = () => showTip(text, { anchor: element });
  element.addEventListener("pointerenter", show);
  element.addEventListener("pointerleave", hideTip);
  element.addEventListener("focus", show);
  element.addEventListener("blur", hideTip);
  element.addEventListener("keydown", (event) => {
    if (event.key === "Escape") hideTip();
  });
  return element;
}
