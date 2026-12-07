import { h } from "../dom.js";

export function pageWindow(total, page, size = 30) {
  const count = Math.max(0, Math.trunc(Number(total) || 0));
  const pageSize = Math.max(1, Math.trunc(Number(size) || 30));
  const pages = Math.max(1, Math.ceil(count / pageSize));
  const current = Math.max(0, Math.min(pages - 1, Math.trunc(Number(page) || 0)));
  return { page: current, pages, start: current * pageSize, end: Math.min(count, (current + 1) * pageSize), total: count };
}

export function pager(window, t, onChange, key = "page") {
  if (window.pages <= 1) return null;
  return h("div", { class: "pager" },
    h("span", { class: "pager__range", role: "status" }, t("table.range", { first: window.start + 1, last: window.end, total: window.total })),
    h("button", { type: "button", class: "btn btn--sm", disabled: window.page === 0, dataset: { focusKey: `${key}:previous` }, on: { click: () => onChange(window.page - 1) } }, t("table.previous")),
    h("button", { type: "button", class: "btn btn--sm", disabled: window.page === window.pages - 1, dataset: { focusKey: `${key}:next` }, on: { click: () => onChange(window.page + 1) } }, t("table.next")));
}
