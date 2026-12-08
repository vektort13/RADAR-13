// RADAR-13 · the shell around every view: the spine texts, the masthead with
// the five numbered sections, the "local, no cloud" marker, the clock, the
// language switch, the status strip under the masthead and the demo bar.
//
// The shell owns every status surface that is not inside a view. When the
// status is not fresh the strip says so and says how old the data is.

import { h, mount, renderIfChanged } from "../dom.js";
import { fmtAge, fmtClock, fmtWeekdayDate } from "../format.js";
import { icon, mark } from "./marks.js";
import { hint } from "./tooltip.js";
import { languageSwitch } from "./language.js";

/** The five sections, in the order of the masthead. */
export const VIEWS = Object.freeze([
  { id: "overview", n: "01", icon: "radar" },
  { id: "apps", n: "02", icon: "process" },
  { id: "history", n: "03", icon: "journal" },
  { id: "remote", n: "04", icon: "remote" },
  { id: "health", n: "05", icon: "shield" },
]);

export function renderSpine(t, uiVersion) {
  const word = document.getElementById("spine-word");
  const meta = document.getElementById("spine-meta");
  const version = document.getElementById("spine-ver");
  if (meta) meta.textContent = t("spine.meta");
  if (version) version.textContent = t("spine.ver", { v: uiVersion });
  if (word) word.setAttribute("aria-label", `RADAR-13 — ${t("nav.overview")}`);
  const skip = document.getElementById("skip");
  if (skip) skip.textContent = t("skip");
}

/** The numbered table of contents. */
export function renderNav(container, activeId, t, health = null) {
  container.setAttribute("aria-label", t("nav.label"));
  const impaired = health?.rows.filter((row) => !row.known || row.lastKnown?.lost_events > 0 || (row.state !== "working" && row.present !== "narrowed")).length ?? 0;
  renderIfChanged(container, `${t.locale}|${activeId}|${impaired}`, () => VIEWS.map((view) =>
    h("a", {
      class: ["nav__item", view.id === activeId ? "is-active" : null],
      href: `#/${view.id}`,
      "aria-current": view.id === activeId ? "page" : null,
      "aria-label": view.id === "health" && impaired > 0 ? `${t("nav.health")}: ${t("overview.summary.impaired", { n: impaired })}` : null,
      dataset: { focusKey: `nav:${view.id}` },
      // below 1024 px only the numbers stay in view (shell.css); the name stays the link's text and its tooltip
      title: t(`nav.${view.id}`),
    }, icon(view.icon, { size: 18 }), h("span", { class: "nav__t" }, t(`nav.${view.id}`)),
    view.id === "health" && impaired > 0 ? h("span", { class: "nav__health-count s-problem", "aria-hidden": "true" }, String(impaired)) : null)));
}

/**
 * The right side of the masthead. Built once per locale; the clock is then
 * updated in place every second by the returned function.
 * @returns {(nowUtcMs: number) => void}
 */
export function renderMeta(container, { t, chooseLocale, showClock = false, devMode = false }) {
  const date = h("span", { class: "clock__d" });
  const time = h("b", null, "--:--:--");
  const clock = h("span", { class: "clock", role: "timer", "aria-label": t("clock.label") }, date, time);
  // A developer build (host or service in developer mode) never looks like the product: the tag stays
  // in the masthead at every window size, unlike the spine's version line.
  const dev = devMode
    ? hint(h("span", { class: "devtag", tabindex: "0", "aria-label": t("shell.dev.label") }, t("shell.dev")), t("shell.dev.hint"))
    : null;
  const settings = h("a", { class: "settings-open", href: "#/settings", title: t("nav.settings"), "aria-label": t("nav.settings"), dataset: { focusKey: "settings-open" } }, icon("settings", { size: 22 }));
  mount(container, dev, showClock ? clock : null, languageSwitch({ t, onChange: chooseLocale, compact: true }), settings);
  let lastDate = "";
  return (nowUtcMs) => {
    const text = fmtClock(nowUtcMs);
    if (time.textContent !== text) time.textContent = text;
    const day = fmtWeekdayDate(nowUtcMs, t.locale);
    if (day !== lastDate) {
      date.textContent = day;
      lastDate = day;
    }
  };
}

/**
 * The status strip. Empty while the status is fresh.
 * @param {HTMLElement} container
 * @param {import("../store.js").Status} status
 * @param {{ hasData: boolean, nowUtcMs: number }} info
 */
export function renderStrip(container, status, info, t) {
  let tag = null;
  let say = null;
  let state = "unknown";
  const aged = typeof status.ageMs === "number";
  const params = aged
    ? { age: fmtAge(status.ageMs, t), time: fmtClock(info.nowUtcMs - status.ageMs) }
    : null;
  if (info.hasData && status.mode === "stale") {
    tag = t("strip.stale.tag");
    say = aged ? t("strip.stale.say", params) : t("strip.stale.say.noage");
  } else if (info.hasData && (status.mode === "lost" || status.mode === "no_service")) {
    state = "problem";
    tag = t("strip.lost.tag");
    say = aged ? t("strip.lost.say", params) : t("strip.lost.say.noage");
  } else if (info.hasData && status.mode === "connecting") {
    tag = t("strip.connecting.tag");
    say = t("strip.connecting.say");
  }
  renderIfChanged(container, `${t.locale}|${state}|${tag}|${say}`, () => (tag === null ? [] : [
    h("div", { class: ["strip", `s-${state}`], role: "status" },
      h("span", { class: "strip__tag" }, mark(state === "problem" ? "problem" : "unknown", { size: 16 }), h("span", { class: "sword" }, tag)),
      h("span", { class: "strip__say" }, say)),
  ]));
  return say;
}

/** The persistent «ДЕМО · данные вымышлены» bar. Shown whenever the data comes from the demo transport. */
export function renderDemoBar(container, transport, t) {
  const demo = transport.kind === "demo";
  document.body.classList.toggle("is-demo", demo);
  renderIfChanged(container, `${t.locale}|${demo}|${transport.scene}`, () => (demo ? [
    h("div", { class: "demobar", role: "note" },
      h("strong", { class: "demoflag" }, t("demo.flag")),
      h("span", { class: "demobar__scene" }, t("demo.scene", {
        scene: t.has(`demo.scene.${transport.scene}`) ? t(`demo.scene.${transport.scene}`) : String(transport.scene ?? ""),
      })),
      h("span", { class: "demobar__hint", title: t("demo.hint") }, t("demo.hint"))),
  ] : []));
}
