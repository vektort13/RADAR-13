// RADAR-13 · tables.
//
//   table({
//     caption: "Активность по минутам",          visible caption (or `label` for a hidden one)
//     columns: [
//       { key: "minute", label: "Минута", head: true },     // a row header cell
//       { key: "total", label: "Всего", num: true },         // right-aligned, monospace
//       { key: "note", label: "Наблюдение", render: (row) => node, className: "tbl__note" },
//     ],                                                   // className: extra class on the column's cells
//                                                          // cellClass: (row) => class of one cell (e.g. its hatch)
//     rows: [{ minute: "14:12", total: 7, note: "..." }, ...],
//     rowClass: (row) => "is-gap",                 optional class per row
//     tight: true,                                 smaller padding
//     pageSize: 30,                                rows per page, one document scrollbar
//   })
//
// Cell values are written as text; `render` may return a node built with dom.js.
// External strings must go through `extText` in a `render` function.

import { h, mount } from "../dom.js";
import { translator } from "../i18n/index.js";
import { pageWindow, pager } from "./pager.js";

const pages = new Map();

/**
 * @param {{ caption?: string, label?: string, tight?: boolean, pageSize?: number,
 *           columns: { key: string, label: string, num?: boolean, head?: boolean, className?: string,
 *                      cellClass?: (row: object) => string|null, render?: (row: object) => Node|string }[],
 *           rows: object[], rowClass?: (row: object) => string|null }} config
 * @returns {HTMLElement} a scroll wrapper that contains the table
 */
export function table(config) {
  const classOf = (column) => [column.num ? "num" : null, column.className ?? null];
  const head = h("tr", null, config.columns.map((column) =>
    h("th", { scope: "col", class: classOf(column) }, column.label)));
  const key = `${globalThis.location?.hash?.split("?")[0] ?? ""}|${config.caption ?? config.label}|${config.columns.map((column) => column.key).join(",")}`;
  let page = pageWindow(config.rows.length, pages.get(key) ?? 0, config.pageSize ?? 30);
  const makeRows = () => config.rows.slice(page.start, page.end).map((row) =>
    h("tr", { class: ["is-row", config.rowClass?.(row)] }, config.columns.map((column) => {
      const value = column.render ? column.render(row) : row[column.key];
      const content = value === null || value === undefined ? "" : value;
      const cls = [...classOf(column), column.cellClass?.(row) ?? null];
      return column.head
        ? h("th", { scope: "row", class: cls }, content)
        : h("td", { class: cls }, content);
    })));
  const element = h("table", { class: ["tbl", config.tight ? "tbl--tight" : null], "aria-label": config.caption ? null : config.label ?? null },
    config.caption ? h("caption", null, config.caption) : null,
    h("thead", null, head),
    h("tbody", null, makeRows()));
  const wrap = h("div", { class: "tblwrap" }, element);
  const controls = h("div");
  const result = h("div", { class: "paged-table" }, withScrollCue(wrap, config.caption ?? config.label ?? null), controls);
  const change = (value) => {
    const focus = controls.contains(document.activeElement) ? document.activeElement?.dataset.focusKey : null;
    page = pageWindow(config.rows.length, value, config.pageSize ?? 30);
    if (pages.size > 40) pages.clear();
    pages.set(key, page.page);
    mount(element.tBodies[0], makeRows());
    mount(controls, pager(page, translator(), change, "table-page"));
    if (focus) {
      const target = [...controls.querySelectorAll("button")].find((button) => button.dataset.focusKey === focus && !button.disabled) ?? controls.querySelector("button:not(:disabled)");
      target?.focus({ preventScroll: true });
    }
  };
  mount(controls, pager(page, translator(), change, "table-page"));
  return result;
}

/**
 * A table wider than its column scrolls sideways; the edge that hides more
 * columns fades into the paper and carries a cobalt rule, so the reader sees
 * that the table goes on (no shadow: the system has none). A table that
 * scrolls sideways is also reachable from the keyboard.
 * @returns {HTMLElement} the box that holds the scroll wrapper and its two cues
 */
function withScrollCue(wrap, label) {
  const box = h("div", { class: "tblbox" }, wrap,
    h("span", { class: "tblbox__cue tblbox__cue--start", "aria-hidden": "true" }),
    h("span", { class: "tblbox__cue tblbox__cue--end", "aria-hidden": "true" }));
  const sync = () => {
    const hidden = wrap.scrollWidth - wrap.clientWidth;
    const scrolls = hidden > 1;
    box.classList.toggle("is-more-start", scrolls && wrap.scrollLeft > 1);
    box.classList.toggle("is-more-end", scrolls && hidden - wrap.scrollLeft > 1);
    if (scrolls && !wrap.hasAttribute("tabindex")) {
      wrap.setAttribute("tabindex", "0");
      wrap.setAttribute("role", "region");
      if (label) wrap.setAttribute("aria-label", label);
    }
  };
  wrap.addEventListener("scroll", sync, { passive: true });
  if (typeof ResizeObserver === "function") {
    const observer = new ResizeObserver(sync);
    observer.observe(wrap);
    observer.observe(wrap.firstElementChild);
  }
  return box;
}
