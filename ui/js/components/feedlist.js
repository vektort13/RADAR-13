// RADAR-13 · the feed of significant events on the Overview.
//
// One row: the time hangs in the left column (with the pin number that ties
// the row to the chart), then the state mark and state word, the sentence
// (a button that opens the record), the meta line, and for a suspicion the
// block «Причины» / «Или это». The left edge of the row carries the line
// style of its state: solid = fact, double = prevented, dashed = suspicion,
// hatch = protection problem, dotted = unknown.

import { h, parts, renderIfChanged } from "../dom.js";
import { fmtClock, fmtWeight } from "../format.js";
import { recordTimeLabel, riskAlternatives, riskReasons, stateWordKey, unknownCodeParts } from "../sentences.js";
import { CAPABILITY_ICON, icon, mark } from "./marks.js";
import { hint } from "./tooltip.js";
import { identityParts } from "./identity-tip.js";

const MAX_REASONS = 4;

function category(described, t) {
  if (described.securityFamily) return { icon: described.icon, label: t(`security.family.${described.securityFamily}`) };
  const family = described.family ?? described.capability;
  if (family) {
    return { icon: CAPABILITY_ICON[family] ?? "info", label: t(`cap.short.${family}`) };
  }
  // A hook that cannot see keystrokes has its own category, never «хуки клавиатуры».
  if (described.variant.startsWith("windows_hook.")) return { icon: "scope", label: t("cap.winhook") };
  if (described.icon === "process") return { icon: "process", label: t("cap.process") };
  if (described.icon === "rule") return { icon: "rule", label: t("cap.policy") };
  return { icon: described.icon === "journal" ? "journal" : "shield", label: t("cap.system") };
}

function metaLine(meta, t) {
  const out = [];
  meta.forEach((fragment, index) => {
    if (index > 0) out.push(h("span", { class: "sep", "aria-hidden": "true" }, "·"));
    out.push(parts(fragment, { t }));
  });
  return out;
}

function whyBlock(row, t) {
  const risk = row.record.body?.risk ?? null;
  if (!risk) return null;
  const reasons = riskReasons(risk, t).filter((reason) => reason.weight > 0);
  const shown = reasons.slice(0, MAX_REASONS);
  const alternatives = riskAlternatives(risk, t, row.described.alternatives);
  return h("div", { class: "ev__why" },
    h("div", null,
      h("h4", null, t("overview.feed.why")),
      h("ul", null,
        shown.map((reason) => h("li", null,
          h("span", { class: "ev__w" }, fmtWeight(reason.weight)),
          h("span", null, reason.label ?? parts(unknownCodeParts("reason", reason.code, t), { t })))),
        reasons.length > shown.length
          ? h("li", null, h("span", { class: "ev__w" }), h("span", null, t("overview.feed.more_reasons", { n: reasons.length - shown.length })))
          : null)),
    alternatives.length > 0
      ? h("div", null,
        h("h4", null, t("overview.feed.alt")),
        h("ul", null, alternatives.map((item) => h("li", { class: "is-plain" }, item.label ?? parts(unknownCodeParts("alt", item.code, t), { t })))))
      : null,
    h("p", { class: "ev__score" }, t("overview.feed.score", { score: risk.score })));
}

function buildRow(row, model, t) {
  const described = row.described;
  const ctx = { nowUtcMs: model.nowUtcMs };
  const kind = category(described, t);
  const markName = described.state === "live" ? "live" : described.state;
  const say = h("button", {
    class: "ev__say", type: "button", "aria-haspopup": "dialog",
    dataset: { focusKey: `ev:${row.seq}`, seq: row.seq },
    on: { click: () => model.onOpen(row.seq, row.count) },
  });
  say.append(identityParts(described.sentence, { record: row.record, t, focusTarget: say }));
  // integrity not verified: a problem, but the source observed — the solid problem line, not the hatch
  const integrity = described.variant === "source_state_changed.integrity_unverified" ? "is-integrity" : null;
  const item = h("li", { class: ["ev", `s-${described.state}`, integrity], id: `ev-${row.seq}`, dataset: { seq: row.seq } },
    h("div", { class: "ev__when" },
      h("time", { class: "ev__time" }, recordTimeLabel(described, ctx),
        row.count > 1 && row.span.to - row.span.from >= 1000 ? h("small", null, t("overview.feed.from", { time: fmtClock(row.span.from) })) : null),
      row.pin !== null ? hint(h("span", { class: "pin", tabindex: "0", "aria-label": t("overview.feed.pin", { n: row.pin }) }, String(row.pin)), t("overview.feed.pin", { n: row.pin })) : null),
    h("div", { class: "ev__body sline" },
      h("div", { class: "ev__top" },
        mark(markName, { size: 14 }),
        h("span", { class: "sword" }, t(stateWordKey(described))),
        row.count > 1 ? hint(h("span", { class: "ev__count", tabindex: "0" }, t("overview.feed.count", { n: row.count })), t("overview.feed.count.title", { n: row.count })) : null,
        h("span", { class: "ev__cap" }, icon(kind.icon, { size: 14 }), kind.label)),
      say,
      described.meta.length > 0 || described.state === "attention"
        ? h("details", { class: "event-details" },
          h("summary", null, icon("info", { size: 14 }), t("details")),
          described.meta.length > 0 ? h("p", { class: "ev__meta" }, metaLine(described.meta, t)) : null,
          described.state === "attention" ? whyBlock(row, t) : null)
        : null));
  if (row.pin !== null) {
    item.addEventListener("pointerenter", () => model.onHover?.(row.seq));
    item.addEventListener("pointerleave", () => model.onHover?.(null));
  }
  return item;
}

/**
 * @param {HTMLElement} slot
 * @param {object} model
 * @param {import("../feed.js").FeedRow[]} model.rows
 * @param {number} model.nowUtcMs
 * @param {boolean} model.loaded          whether a journal reply has arrived at all
 * @param {(seq: number, count: number) => void} model.onOpen
 * @param {(seq: number|null) => void} [model.onHover]
 * @param {Function} t
 */
export function renderFeed(slot, model, t) {
  const key = [
    t.locale, model.loaded, Math.floor(model.nowUtcMs / 60_000),
    ...model.rows.map((row) => `${row.seq}:${row.count}:${row.pin}:${row.span.from}:${row.described.state}`),
  ].join("|");
  renderIfChanged(slot, key, () => {
    if (model.rows.length === 0) {
      return h("div", { class: "feed__empty" },
        model.loaded
          ? [h("b", null, t("overview.feed.empty.title")), h("p", null, t("overview.feed.empty.text"))]
          : h("p", null, t("overview.feed.loading")));
    }
    return h("ol", { class: "feed" }, model.rows.map((row) => buildRow(row, model, t)));
  });
}

/** Highlights the row of a record (or none). */
export function lightFeedRow(slot, seq) {
  for (const item of slot.querySelectorAll(".ev")) item.classList.toggle("is-lit", seq !== null && item.dataset.seq === String(seq));
}

/** Scrolls to the row of a record and moves keyboard focus to its sentence. */
export function focusFeedRow(slot, seq) {
  const item = slot.querySelector(`#ev-${CSS.escape(String(seq))}`);
  if (!item) return false;
  item.scrollIntoView({ block: "center", behavior: "auto" });
  item.querySelector(".ev__say")?.focus({ preventScroll: true });
  return true;
}
