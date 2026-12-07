// RADAR-13 · toasts: a short confirmation that floats at the bottom centre
// and goes away by itself. The text is also announced through the polite
// live region, so it is not lost to a screen reader.
//
//   toast("Запись скопирована")               neutral, with the "fact" mark
//   toast("Не удалось…", { state: "problem" })

import { announce, h } from "../dom.js";
import { mark } from "./marks.js";
import { cancelMotion, enterMotion, leaveMotion } from "../motion.js";

const LIFETIME_MS = 3600;
const MAX_VISIBLE = 3;

/**
 * @param {string} message
 * @param {{ state?: "fact"|"prevented"|"attention"|"problem"|"unknown"|"live", lifetimeMs?: number }} [options]
 */
export function toast(message, options = {}) {
  const slot = document.getElementById("toasts");
  if (!slot) return;
  slot.classList.add("toasts");
  const state = options.state ?? "live";
  const item = h("div", { class: ["toast", `s-${state}`] }, mark(state === "live" ? "live" : state, { size: 16 }), h("span", null, message));
  slot.appendChild(item);
  while (slot.children.length > MAX_VISIBLE) {
    cancelMotion(slot.firstChild);
    slot.firstChild.remove();
  }
  enterMotion(item, "toast");
  announce(message);
  window.setTimeout(() => {
    if (!item.isConnected) return;
    item.classList.add("motion-leaving");
    leaveMotion(item, "toast", () => item.remove());
  }, options.lifetimeMs ?? LIFETIME_MS);
}
