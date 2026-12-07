// RADAR-13 · the list of observation sources next to the cobalt answer.
// The numbers match the segments at the foot of the cobalt field.
//
// One line per source: number, state mark, name, and on the right the state
// word with the age of the last event before it (the age steps under the word
// when the line is short); when something is wrong, the reason on a second
// line. In a narrow column the age is visually hidden (still read by a screen
// reader) so the list stays as tall as the two answers beside it.
// When the status is not fresh every row is "unknown" and says how old the
// data is; the last known state is not shown.

import { extText, h, renderIfChanged } from "../dom.js";
import { fmtAge, fmtAgo } from "../format.js";
import { sourceName, sourceReasonLabel, sourceStateWord } from "../sentences.js";
import { safeText } from "../format.js";
import { icon, mark } from "./marks.js";
import { hint } from "./tooltip.js";

function namePart(part) {
  return typeof part === "string" ? part : h("span", { class: "tok" }, part.code ?? part.ext ?? "");
}

function buildRow(row, model, t) {
  const status = model.status;
  const health = row.lastKnown;
  let why = null;
  let word;
  let age;

  if (!row.known) {
    word = t("srcstate.unknown");
    if (!status.fresh) {
      why = t("overview.src.unknown.why");
      age = typeof status.ageMs === "number" ? t("overview.src.aged", { age: fmtAge(status.ageMs, t) }) : t("overview.src.nodata");
    } else {
      why = t("overview.src.not_reported");
      age = t("overview.src.nodata");
    }
  } else {
    const stateWord = sourceStateWord(row.state, t);
    word = typeof stateWord === "string" ? stateWord : stateWord.code;
    age = typeof health.last_event_utc_ms === "number"
      ? fmtAgo(model.nowUtcMs - health.last_event_utc_ms, t, "overview.src.event")
      : t("overview.src.no_event");
    if (row.state !== "working") {
      const reason = sourceReasonLabel(health.reason, t);
      const lost = health.lost_events > 0 ? t("overview.src.lost", { n: health.lost_events }) : null;
      why = [
        reason === null ? extText(safeText(health.reason, { max: 64 }), { t }) : reason,
        lost ? `; ${lost}` : null,
      ];
    }
  }

  const name = sourceName(row.source, t);
  const detail = [typeof name === "string" ? name : name.code ?? name.ext, word,
    ...[why].flat(2).map((item) => typeof item === "string" ? item : item?.textContent ?? "")].filter(Boolean).join(" · ");
  return hint(h("li", { class: ["src", `s-${row.present}`], tabindex: "0", dataset: { focusKey: `source:${row.source}` } },
    h("span", { class: "src__n", "aria-hidden": "true" }, String(row.number)),
    mark(row.mark, { size: 18 }),
    h("span", { class: "src__name" }, namePart(sourceName(row.source, t))),
    h("span", { class: "src__side" },
      h("span", { class: "sword" }, word),
      h("span", { class: "src__age" }, age)),
    why ? h("span", { class: "src__why" }, why) : null), detail);
}

/**
 * @param {HTMLElement} slot
 * @param {{ status: import("../store.js").Status, nowUtcMs: number, heartbeat: object|null,
 *           rows: ReturnType<typeof import("../store.js").sourceRows> }} model
 * @param {Function} t
 */
export function renderSources(slot, model, t) {
  const rows = model.rows;
  const heartbeat = model.heartbeat;
  const built = rows.map((row) => {
    const health = row.lastKnown;
    const age = row.known && typeof health.last_event_utc_ms === "number" ? fmtAge(model.nowUtcMs - health.last_event_utc_ms, t) : "";
    return `${row.source}:${row.state}:${row.present}:${age}:${row.known ? `${health.reason}:${health.lost_events}` : ""}`;
  });
  const ageKey = model.status.fresh ? "" : typeof model.status.ageMs === "number" ? fmtAge(model.status.ageMs, t) : "-";
  const footKey = model.status.fresh && heartbeat ? `${heartbeat.mode}:${heartbeat.journal_seq}` : "";
  renderIfChanged(slot, [t.locale, model.status.mode, ageKey, footKey, ...built].join("|"), () => [
    h("header", { class: "srcs__head" },
      h("h2", { class: "kicker", id: "srcs-title" }, t("overview.sources.title")),
      h("a", { class: "more", href: "#/health", dataset: { focusKey: "srcs-more" } }, t("overview.sources.more"), icon("arrow", { size: 14 }))),
    h("ol", { class: "srcs__list", "aria-labelledby": "srcs-title" }, rows.map((row) => buildRow(row, model, t))),
    model.status.fresh && heartbeat
      ? h("p", { class: "srcs__foot" },
        h("span", null, t("overview.sources.mode", { mode: t(`mode.${heartbeat.mode}`) })),
        h("span", { class: "tok" }, t("overview.sources.journal", { seq: String(heartbeat.journal_seq) })))
      : null,
  ]);
}
