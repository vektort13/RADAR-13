// RADAR-13 · what a view shows instead of data.
//
//   statePanel({ state, tag, word, title, lead, columns, detail, loud, action })
//       one statement that owns the sheet: service unavailable, untrusted
//       service, protocol mismatch, "open through the program", a placeholder
//   emptyState(title, text)        nothing to list
//   loadingState(text)             a request is on its way
//   placeholderView(n, viewId, t)  an honest «раздел ещё не готов»
//
// These never contain sample data. A panel says what is known, what it means
// and what the person can do.

import { h } from "../dom.js";
import { mark } from "./marks.js";

/**
 * @param {object} config
 * @param {"problem"|"unknown"|"attention"|"live"} config.state
 * @param {string} config.tag        kicker in the hanging column
 * @param {string} config.word       the state word next to the mark
 * @param {string} config.title
 * @param {string} config.lead
 * @param {{ h: string, items: string[] }[]} [config.columns]
 * @param {(string|Node)|null} [config.detail]   technical detail line
 * @param {boolean} [config.loud]    hatched top edge: the protection itself is in question
 * @param {Node|null} [config.action]
 */
export function statePanel(config) {
  const markName = config.state === "problem" ? "problem" : config.state === "live" ? "live" : config.state === "attention" ? "attention" : "unknown";
  return h("section", { class: ["panel", `s-${config.state}`, config.loud ? "panel--loud" : null], "aria-labelledby": "panel-title" },
    h("p", { class: "kicker panel__tag" }, config.tag),
    h("div", { class: "panel__in" },
      h("p", { class: "panel__mark" }, mark(markName, { size: 20 }), h("span", { class: "panel__state" }, config.word)),
      h("h1", { class: "panel__title", id: "panel-title" }, config.title),
      h("p", { class: "panel__lead" }, config.lead),
      config.columns && config.columns.length > 0
        ? h("div", { class: "panel__cols" }, config.columns.map((column) =>
          h("div", null,
            h("h2", { class: "kicker panel__h" }, column.h),
            h("ul", { class: "panel__list" }, column.items.map((item) => h("li", null, item))))))
        : null,
      config.action ? h("p", { class: "panel__detail" }, config.action) : null,
      config.detail ? h("p", { class: "panel__detail" }, config.detail) : null));
}

export function emptyState(title, text) {
  return h("div", { class: "empty" }, h("p", { class: "empty__title" }, title), text ? h("p", { class: "empty__text" }, text) : null);
}

export function loadingState(text) {
  return h("div", { class: "loading", role: "status" }, mark("unknown", { size: 18 }), h("span", null, text));
}

/**
 * The honest placeholder of a view that is not built yet: its number and
 * title, a plain statement, and what the view will contain.
 * @param {string} n       "02"
 * @param {string} viewId  "apps" — dictionary keys `<viewId>.title`, `<viewId>.will.1..3`
 * @param {Function} t
 */
export function placeholderView(n, viewId, t) {
  const items = [1, 2, 3].map((index) => `${viewId}.will.${index}`).filter((key) => t.has(key)).map((key) => t(key));
  return h("div", { class: "placeholder" },
    h("header", { class: "viewhead" },
      h("span", { class: "viewhead__n" }, n),
      h("h1", { class: "viewhead__title" }, t(`${viewId}.title`))),
    h("section", { class: "panel s-unknown" },
      h("p", { class: "kicker panel__tag" }, t("placeholder.tag")),
      h("div", { class: "panel__in" },
        h("p", { class: "panel__mark" }, mark("unknown", { size: 20 }), h("span", { class: "panel__state" }, t("placeholder.state"))),
        h("p", { class: "panel__lead" }, t("placeholder.lead")),
        h("div", { class: "panel__cols" },
          h("div", null,
            h("h2", { class: "kicker panel__h" }, t("placeholder.h")),
            h("ul", { class: "panel__list" }, items.map((item) => h("li", null, item))))),
        h("p", { class: "panel__detail" }, h("a", { class: "more", href: "#/overview" }, t("placeholder.back"))))));
}
