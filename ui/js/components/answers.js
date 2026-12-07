// RADAR-13 · the two answers of the Overview. They are never merged into one
// score: the citron field says what happened, the cobalt field says how well
// we were able to see it.
//
// HONESTY RULE (c): whenever the status is not fresh BOTH fields switch to
// the unknown presentation — a dotted outline, a question mark instead of a
// numeral — and say how old the data is. The last known numbers are never
// shown as current.
//
// The cobalt figure counts the sources that work fully. A source whose
// observation a setting narrows (a quiet partial, partial.js) is not counted
// there and not listed as impaired either: the field says the others work
// «полностью» and names it in a calm line of its own.

import { figure, h, renderIfChanged } from "../dom.js";
import { fmtAge, fmtClock, fmtClockRange, fmtInt } from "../format.js";
import { sourceName, sourceStateWord } from "../sentences.js";
import { mark, segClass } from "./marks.js";
import { hint } from "./tooltip.js";

function lowerFirst(text, locale) {
  return text.length > 0 ? text[0].toLocaleLowerCase(locale) + text.slice(1) : text;
}

function plain(part) {
  return typeof part === "string" ? part : part.code ?? part.ext ?? "";
}

/**
 * @typedef {object} AnswersModel
 * @property {import("../store.js").Status} status
 * @property {number} nowUtcMs
 * @property {number} windowFromUtcMs
 * @property {{ total: number, facts: number, suspicions: number, prevented: number, complete: boolean }} attention
 * @property {ReturnType<typeof import("../store.js").coverageSummary>} coverage
 * @property {number} [digestPending]  incidents (of any level) of the last 24 hours that wait in the digest because
 *           the service asks only a few questions a minute (model v5, Status.digest_pending); one honest line
 *           when above zero, and only while the status is fresh
 * @property {number|null} [journalStartUtcMs]  the journal's first record when it lies inside the window (model v5,
 *           Activity.journal_start): the time before it is not hatched (nothing was promised there), so the note says it
 */

function unknownNote(status, t) {
  const aged = typeof status.ageMs === "number";
  if (status.mode === "connecting" && !aged) return t("overview.unknown.connecting.note");
  if (!aged) return t("overview.unknown.noage.note");
  const age = fmtAge(status.ageMs, t);
  return status.mode === "stale" || status.mode === "connecting"
    ? t("overview.unknown.stale.note", { age })
    : t("overview.unknown.lost.note", { age });
}

function agedLabel(model, t) {
  if (typeof model.status.ageMs !== "number") return t("overview.unknown.nodata");
  return t("overview.unknown.aged", { time: fmtClock(model.nowUtcMs - model.status.ageMs), age: fmtAge(model.status.ageMs, t) });
}

function buildWhat(model, t) {
  const a = model.attention;
  if (!model.status.fresh) {
    const aged = typeof model.status.ageMs === "number";
    const before = !aged ? null
      : a.total === 0
        ? t("overview.unknown.before.zero", { time: fmtClock(model.nowUtcMs - model.status.ageMs) })
        : t("overview.unknown.before", { n: a.total, time: fmtClock(model.nowUtcMs - model.status.ageMs) });
    return h("article", { class: "ans ans--unknown s-unknown", "aria-label": t("overview.what.label") },
      h("header", { class: "ans__head" }, h("span", { class: "kicker" }, t("overview.what.kicker")), h("span", { class: "ans__win" }, t("state.unknown"))),
      h("div", { class: "ans__main" },
        h("p", { class: "ans__num", "aria-hidden": "true" }, "?"),
        h("div", { class: "ans__text" },
          h("h2", { class: "ans__say" }, t("overview.unknown.what.say")),
          h("p", { class: "ans__note" }, unknownNote(model.status, t), before ? ` ${before}` : ""))),
      h("ul", { class: "ans__chips" }, h("li", { class: "chip" }, mark("unknown", { size: 14 }), agedLabel(model, t))));
  }

  const say = a.total === 0 ? t("overview.what.zero") : t("overview.what.say", { n: a.total });
  // A protection problem has its own chip (hatched square), shown when there is one: it is not a fact.
  const chips = [
    ["fact", "overview.what.chip.facts", a.facts],
    ["attention", "overview.what.chip.suspicions", a.suspicions],
    ["prevented", "overview.what.chip.prevented", a.prevented],
    ...((a.problems ?? 0) > 0 ? [["problem", "overview.what.chip.problems", a.problems]] : []),
  ];
  const ahead = (a.ahead ?? 0) > 0 ? ` ${t("overview.what.ahead", { n: a.ahead })}` : "";
  // records that need attention but have no lane on the chart: named apart, so the figure matches the chart
  const other = (a.other ?? 0) > 0 ? ` ${t("overview.what.other", { n: a.other })}` : "";
  // incidents the service did not ask about yet (the per-minute prompt budget): their records are in the journal
  const pending = Number.isSafeInteger(model.digestPending) && model.digestPending > 0 ? model.digestPending : 0;
  return h("article", { class: "ans ans--what", "aria-label": t("overview.what.label") },
    h("header", { class: "ans__head" },
      h("span", { class: "kicker" }, t("overview.what.kicker")),
      h("span", { class: "ans__win" }, fmtClockRange(model.windowFromUtcMs, model.nowUtcMs))),
    h("div", { class: "ans__main" },
      h("p", { class: "ans__num", "aria-hidden": "true" },
        a.complete ? null : h("span", { class: "ans__ge" }, "≥"),
        figure(fmtInt(a.total, t.locale))),
      h("div", { class: "ans__text" },
        h("h2", { class: "ans__say" },
          a.total === 0 ? null : h("span", { class: "sr" }, `${a.complete ? "" : `${t("overview.what.atleast")} `}${fmtInt(a.total, t.locale)} `),
          say),
        h("p", { class: "ans__note" }, a.complete ? t("overview.what.note") : t("overview.what.note.partial"), other, ahead,
          // the hour began before the journal (model v5): that stretch is not hatched, so it is said here
          typeof model.journalStartUtcMs === "number" ? ` ${t("overview.what.jstart", { time: fmtClock(model.journalStartUtcMs) })}` : ""),
        // one short line; why they wait is the hint of the line (and its accessible description)
        pending > 0
          ? hint(h("p", { class: "ans__note ans__digest", tabindex: "0" }, t("overview.what.digest", { n: pending })), t("overview.what.digest.why"))
          : null)),
    h("ul", { class: "ans__chips" }, chips.map(([state, key, count]) =>
      h("li", { class: ["chip", `s-${state}`, count === 0 ? "is-zero" : null] }, mark(state, { size: 14 }), t(key, { n: count })))));
}

function buildHow(model, t) {
  const coverage = model.coverage;
  const rows = coverage.rows;
  if (!model.status.fresh) {
    return h("article", { class: "ans ans--unknown s-unknown", "aria-label": t("overview.how.label") },
      h("header", { class: "ans__head" }, h("span", { class: "kicker" }, t("overview.how.kicker")), h("span", { class: "ans__win" }, t("state.unknown"))),
      h("div", { class: "ans__main" },
        h("p", { class: "ans__num", "aria-hidden": "true" }, "?"),
        h("div", { class: "ans__text" },
          h("h2", { class: "ans__say" }, t("overview.unknown.how.say")),
          h("p", { class: "ans__note" }, t("overview.unknown.how.note")))),
      h("ol", { class: "ans__segs" }, rows.map((row) => {
        const label = t("overview.how.seg", { n: row.number, source: plain(sourceName(row.source, t)), state: t("srcstate.unknown") });
        return hint(h("li", { class: "seg-src", tabindex: "0", "aria-label": label },
          h("span", { class: "seg-src__plate" }, h("span", { class: "seg-src__n", "aria-hidden": "true" }, String(row.number)), mark("unknown", { size: 14 }))), label);
      })));
  }

  const working = coverage.working ?? 0;
  // A source narrowed by a setting (a quiet partial) is not "impaired": it is counted apart and
  // said calmly; the figure counts the sources that work fully.
  const narrowed = rows.filter((row) => row.known && row.present === "narrowed");
  const impaired = rows.filter((row) => row.state !== "working" && !narrowed.includes(row));
  const list = impaired.map((row) => t("overview.how.item", {
    source: lowerFirst(plain(sourceName(row.source, t)), t.locale),
    state: row.known ? plain(sourceStateWord(row.state, t)) : t("srcstate.unknown"),
  })).join("; ");
  const narrowedList = narrowed.map((row) => lowerFirst(plain(sourceName(row.source, t)), t.locale)).join(", ");
  const notes = [
    impaired.length > 0 ? t("overview.how.gaps", { list }) : null,
    narrowed.length > 0 ? t("overview.how.narrowed", { n: narrowed.length, list: narrowedList }) : null,
  ].filter(Boolean);
  const say = working === 0 && narrowed.length === 0 ? t("overview.how.zero")
    : [h("span", { class: "sr" }, `${working} ${t("overview.how.of", { n: coverage.total })} `),
      t(narrowed.length > 0 ? "overview.how.say.fully" : "overview.how.say",
        { noun: t("overview.how.noun", { n: coverage.total }), verb: t("overview.how.verb", { n: working }) })];
  return h("article", { class: "ans ans--how on-cobalt", "aria-label": t("overview.how.label") },
    h("header", { class: "ans__head" }, h("span", { class: "kicker" }, t("overview.how.kicker")), h("span", { class: "ans__win" }, t("overview.how.now"))),
    h("div", { class: "ans__main" },
      h("p", { class: "ans__num", "aria-hidden": "true" }, figure(fmtInt(working, t.locale)), h("small", null, t("overview.how.of", { n: coverage.total }))),
      h("div", { class: "ans__text" },
        h("h2", { class: "ans__say" }, say),
        h("p", { class: "ans__note" }, notes.length === 0 ? t("overview.how.all") : notes.join(" ")))),
    h("ol", { class: "ans__segs" }, rows.map((row) => {
      const stateWord = row.known ? plain(sourceStateWord(row.state, t)) : t("srcstate.unknown");
      const label = t("overview.how.seg", { n: row.number, source: plain(sourceName(row.source, t)), state: stateWord });
      const kind = segClass(row.mark, row.known ? row.state : null);
      return hint(h("li", { class: ["seg-src", kind], tabindex: "0", "aria-label": label },
        h("span", { class: "seg-src__plate" }, h("span", { class: "seg-src__n", "aria-hidden": "true" }, String(row.number)), mark(row.mark, { size: 14 }))), label);
    })));
}

/**
 * Renders both answer fields.
 * @param {HTMLElement} whatSlot
 * @param {HTMLElement} howSlot
 * @param {AnswersModel} model
 * @param {Function} t
 */
export function renderAnswers(whatSlot, howSlot, model, t) {
  const status = model.status;
  const ageKey = status.fresh ? "" : typeof status.ageMs === "number" ? fmtAge(status.ageMs, t) : "-";
  const a = model.attention;
  renderIfChanged(whatSlot,
    [t.locale, status.mode, ageKey, a.total, a.facts, a.suspicions, a.prevented, a.problems, a.other ?? 0, a.ahead, a.complete,
      model.digestPending ?? 0, model.journalStartUtcMs ?? "", status.fresh ? fmtClockRange(model.windowFromUtcMs, model.nowUtcMs) : ""].join("|"),
    () => buildWhat(model, t));
  renderIfChanged(howSlot,
    [t.locale, status.mode, ageKey, model.coverage.total, model.coverage.rows.map((row) => `${row.source}:${row.state}:${row.mark}:${row.present}`).join(",")].join("|"),
    () => buildHow(model, t));
}
