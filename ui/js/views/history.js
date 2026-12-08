// RADAR-13 · view 03 «История».
//
// The journal browser starts with filters and records. Daily counts, chain
// details and the reading key are available in a disclosure. Integrity failures,
// unknown service state and current gaps remain visible above the list.
//
// In the column the prompt cards never cover: filters (capability,
// program, minimum level, a switch for service records), what is happening
// now that the journal cannot show yet (sources that are not observing), and
// the list itself — newest first, with day separators, every kind of record
// as a row that opens the shared drawer, and the gaps in observation as
// hatched bands with their length. Older pages are fetched with before_seq;
// the page keeps at most HISTORY_CAP records, and says how much it shows.
//
// The pure decisions are in history-model.js (tested in ui/tests/history.test.mjs).

import * as clock from "../clock.js";
import { announce, figure, h, mount, parts, renderIfChanged, setVar } from "../dom.js";
import { fileNameOf, fmtAge, fmtClock, fmtDateTime, fmtDuration, fmtInt, fmtMoment, safeText, shortHash } from "../format.js";
import { CAPABILITIES, enforcementOf, sourcesOf } from "../model.js";
import { SECURITY_FAMILIES } from "../security.js";
import { serviceTimeline } from "../activity.js";
import { attentionSummary } from "../feed.js";
import { describeRecord, sourceName, sourceReasonLabel, sourceStateWord, stateWordKey } from "../sentences.js";
import { mergeRecords, processNameResolver, scanEventsOffResolver } from "../store.js";
import { CAPABILITY_ICON, icon, mark } from "../components/marks.js";
import { identityParts } from "../components/identity-tip.js";
import { segmented } from "../components/segmented.js";
import { emptyState, loadingState } from "../components/states.js";
import {
  buildTimeline, DAY_MS, dayKey, daysBetween, eventFilter, filterKey, gapsSince, gapSummary, HISTORY_CAP, HISTORY_PAGE, historyHash, isFiltered,
  journalGaps, journalIntegrity, matchesFilter, mergeOlder, newerThan, openGaps, parseHistoryHash, partialBySource, partialSpans, reachesBack,
  relevantGaps,
} from "./history-model.js";

/** Partial observation named in the paper column: at most this many sources, the rest counted. */
const PARTIAL_SHOWN = 3;

const plain = (part) => (typeof part === "string" ? part : part?.code ?? part?.ext ?? "");
const capitalize = (text, locale) => (text.length > 0 ? text[0].toLocaleUpperCase(locale) + text.slice(1) : text);

/** The localised reason of a source state, or the code itself in monospace. */
function reasonNode(reason, t) {
  if (typeof reason !== "string" || reason === "" || reason === "ok") return null;
  return sourceReasonLabel(reason, t) ?? h("span", { class: "tok tok--wrap" }, safeText(reason, { max: 64 }));
}

/** " Причина: …" after a full sentence (the labels are lower-case fragments), or nothing. */
function reasonTail(reason, t) {
  const node = reasonNode(reason, t);
  return node ? [" ", t("history.why"), " ", node] : null;
}

/** The category of a row (right side of its top line): the same words as the feed. */
function category(described, t) {
  if (described.securityFamily) return { icon: described.icon, label: t(`security.family.${described.securityFamily}`) };
  const family = described.family ?? described.capability;
  if (family && t.has(`cap.short.${family}`)) return { icon: CAPABILITY_ICON[family] ?? "info", label: t(`cap.short.${family}`) };
  if (described.variant.startsWith("windows_hook.")) return { icon: "scope", label: t("cap.winhook") };
  if (described.icon === "process") return { icon: "process", label: t("cap.process") };
  if (described.icon === "rule") return { icon: "rule", label: t("cap.policy") };
  return { icon: described.icon === "journal" ? "journal" : "shield", label: t("cap.system") };
}

/** "Сегодня · воскресенье, 6 декабря". */
function dayTitle(key, nowUtcMs, at, t) {
  const back = daysBetween(key, dayKey(nowUtcMs));
  const date = new Intl.DateTimeFormat(t.locale === "en" ? "en-GB" : "ru-RU", { weekday: "long", day: "numeric", month: "long", year: back > 300 ? "numeric" : undefined }).format(new Date(at));
  if (back === 0) return t("history.day.today", { date });
  if (back === 1) return t("history.day.yesterday", { date });
  return capitalize(date, t.locale);
}

// ---------------------------------------------------------------- top band

/**
 * The citron field: what happened — the records of the last 24 hours that need
 * attention, counted like the Overview counts its hour (facts, suspicions,
 * prevented, protection problems). A fixed period: the number does not grow as
 * the list is scrolled; until the whole day is loaded it is a lower bound.
 * A stale heartbeat makes it unknown.
 */
function buildWhat(ctx) {
  const { t, status, nowUtcMs, attention, from, loaded, loadedFrom } = ctx;
  const head = (win) => h("header", { class: "ans__head" }, h("span", { class: "kicker" }, t("history.what.kicker")), win ? h("span", { class: "ans__win" }, win) : null);
  if (!status.fresh || !loaded) {
    const aged = typeof status.ageMs === "number"
      ? t("history.journal.aged", { age: fmtAge(status.ageMs, t), time: fmtClock(nowUtcMs - status.ageMs) }) : t("history.journal.aged.none");
    return h("article", { class: "ans ans--unknown s-unknown hist-what", "aria-label": t("history.what.label") },
      head(t("state.unknown")),
      h("div", { class: "ans__main" },
        h("p", { class: "ans__num", "aria-hidden": "true" }, "?"),
        h("div", { class: "ans__text" },
          h("h2", { class: "ans__say" }, t(loaded ? "history.what.unknown.say" : "history.what.loading.say")),
          h("p", { class: "ans__note" },
            loaded && loadedFrom !== null ? [t("history.what.unknown.last", { n: attention.total, time: fmtDateTime(loadedFrom) }), " "] : null,
            status.fresh ? t("history.what.loading.note") : aged))),
      h("ul", { class: "ans__chips" }));
  }
  const chips = [
    ["fact", "overview.what.chip.facts", attention.facts],
    ["attention", "overview.what.chip.suspicions", attention.suspicions],
    ["prevented", "overview.what.chip.prevented", attention.prevented],
    ...(attention.problems > 0 ? [["problem", "overview.what.chip.problems", attention.problems]] : []),
  ];
  const lower = !attention.complete;
  return h("article", { class: "ans ans--what hist-what", "aria-label": t("history.what.label") },
    head(t("history.what.since", { time: fmtMoment(from, nowUtcMs) })),
    h("div", { class: "ans__main" },
      h("p", { class: "ans__num", "aria-hidden": "true" }, lower ? h("span", { class: "ans__ge" }, "≥") : null, figure(fmtInt(attention.total, t.locale))),
      h("div", { class: "ans__text" },
        h("h2", { class: "ans__say" }, attention.total > 0
          ? [h("span", { class: "sr" }, `${lower ? `${t("overview.what.atleast")} ` : ""}${fmtInt(attention.total, t.locale)} `), t("history.what.say", { n: attention.total })]
          : t("history.what.none")),
        h("p", { class: "ans__note" }, t(lower ? "history.what.note.partial" : "history.what.note"),
          attention.other > 0 ? ` ${t("history.what.other", { n: attention.other })}` : null,
          // the day began before the journal (model v5): that time is no gap, so it is said here
          typeof ctx.journalStartUtcMs === "number" ? ` ${t("history.what.jstart", { time: fmtMoment(ctx.journalStartUtcMs, nowUtcMs) })}` : null),
        // In a low window the explanation above steps aside; what qualifies the number (a lower bound, a
        // journal that began during the day) is a fact about it and stays, in short (ans__fact, shown only there)
        lower || typeof ctx.journalStartUtcMs === "number" ? h("p", { class: "ans__note ans__fact" },
          lower ? t("history.what.short.partial") : null,
          typeof ctx.journalStartUtcMs === "number"
            ? `${lower ? " " : ""}${t("history.what.short.jstart", { time: fmtMoment(ctx.journalStartUtcMs, nowUtcMs) })}` : null) : null)),
    h("ul", { class: "ans__chips" }, chips.map(([state, key, count]) =>
      h("li", { class: ["chip", `s-${state}`, count === 0 ? "is-zero" : null] }, mark(state, { size: 14 }), t(key, { n: count })))));
}

/**
 * The paper column: the gaps in observation of the same 24 hours (a readout over
 * the hatch swatch: gaps are about how we observe, so they are not in the citron
 * field), then how to read the list.
 */
function buildRead(t, gapsInfo) {
  const item = (glyph, tag, key) => h("li", { class: "hist-read__item" },
    glyph,
    h("div", null, h("span", { class: "kicker hist-read__tag" }, t(tag)), h("p", null, t(key))));
  let value;
  // the hatched swatch stands next to gaps that exist; with none (or none known) it is a plain frame
  let hatched = false;
  // only clean stops of the service and start-up seconds of sources among the gaps: the swatch is the
  // quiet cobalt hatch, not the red one
  let quiet = false;
  if (!gapsInfo.known) value = h("p", { class: "hist-read__val is-unknown" }, t("history.gaps.pending"));
  else {
    const summary = gapSummary(gapsInfo.gaps);
    hatched = summary.count > 0;
    quiet = hatched && gapsInfo.gaps.every((gap) => (gap.kind === "service" && gap.clean === true) || gap.startup === true);
    // «no gaps» in records that do not reach back 24 hours says how far back they reach; a journal that
    // begins inside the 24 hours (model v5) says so: the time before it is no gap, and not observed either
    const jstart = typeof gapsInfo.journalStartUtcMs === "number" ? fmtMoment(gapsInfo.journalStartUtcMs, gapsInfo.nowUtcMs) : null;
    const none = gapsInfo.complete ? (jstart ? t("history.gaps.none.jstart", { time: jstart }) : t("history.gaps.none"))
      : typeof gapsInfo.from === "number" ? t("history.gaps.none.since", { time: fmtMoment(gapsInfo.from, gapsInfo.nowUtcMs) })
        : t("history.gaps.none.partial");
    const count = summary.count === 0
      ? none
      : t(gapsInfo.complete ? "history.gaps.say" : "history.gaps.say.partial", { n: summary.count });
    value = h("p", { class: "hist-read__val" },
      h("b", null, count),
      summary.count > 0 ? [" · ", t("history.what.longest", { time: fmtDuration(summary.longestMs, t) })] : null);
  }
  // Partial observation is not a gap, but "no gaps" must not read as "observed fully".
  // one entry per source and kind: its total time, and whether it is still incomplete now; a source a setting
  // narrowed (partial.js: a quiet reason, nothing lost) is said apart, calmly, never as «incomplete»
  const partial = gapsInfo.known ? partialBySource(gapsInfo.partial ?? []) : [];
  const partialLine = (entries, lead) => entries.length > 0
    ? h("p", { class: "hist-read__partial" },
      h("b", null, t(lead)), " ",
      entries.slice(0, PARTIAL_SHOWN).map((entry, index) => [index > 0 ? "; " : "",
        parts(t.parts(entry.open ? "history.partial.open" : "history.partial.item", {
          source: sourceName(entry.source, t), duration: fmtDuration(entry.ms, t),
        }), { t })]),
      entries.length > PARTIAL_SHOWN ? ["; ", t("history.partial.more", { n: entries.length - PARTIAL_SHOWN })] : null,
      ".")
    : null;
  return [
    h("header", { class: "srcs__head" },
      h("h2", { class: "kicker", id: "hist-read-title" }, t("history.read.title")),
      h("a", { class: "more", href: "#/health", dataset: { focusKey: "hist-read-health" } }, t("history.read.link"), icon("arrow", { size: 14 }))),
    h("ul", { class: "hist-read__list", "aria-labelledby": "hist-read-title" },
      h("li", { class: "hist-read__item hist-read__item--gaps" },
        h("span", { class: ["hist-read__sw", hatched ? null : "is-none", quiet ? "is-quiet" : null], "aria-hidden": "true" }),
        h("div", null,
          h("span", { class: "kicker hist-read__tag" }, t("history.gaps.kicker")),
          value,
          partialLine(partial.filter((entry) => !entry.narrowed), "history.partial.lead"),
          partialLine(partial.filter((entry) => entry.narrowed), "history.partial.narrowed.lead"),
          h("p", null, t("history.read.gap")))),
      item(icon("journal", { size: 16 }), "history.read.seq.tag", "history.read.seq"),
      item(icon("shield", { size: 16 }), "history.read.svc.tag", "history.read.svc")),
  ];
}

function buildJournal(ctx) {
  const { t, status, heartbeat, nowUtcMs } = ctx;
  const integrity = journalIntegrity(heartbeat, status.fresh);
  const head = (win) => h("header", { class: "ans__head" }, h("span", { class: "kicker" }, t("history.journal.kicker")), h("span", { class: "ans__win" }, win));
  if (integrity.state === "unknown" || integrity.state === "not_reported") {
    const aged = typeof status.ageMs === "number"
      ? t("history.journal.aged", { age: fmtAge(status.ageMs, t), time: fmtClock(nowUtcMs - status.ageMs) }) : t("history.journal.aged.none");
    return h("article", { class: "ans ans--unknown s-unknown hist-journal", "aria-label": t("history.journal.label") },
      head(t("state.unknown")),
      h("div", { class: "ans__main" },
        h("p", { class: "ans__num", "aria-hidden": "true" }, "?"),
        h("div", { class: "ans__text" },
          h("h2", { class: "ans__say" }, t(integrity.state === "unknown" ? "history.journal.unknown.say" : "history.journal.none.say")),
          h("p", { class: "ans__note" },
            integrity.state === "unknown" ? aged : t("history.journal.none.note"),
            integrity.lastKnown ? [" ", t("history.journal.last", { state: plain(sourceStateWord(integrity.lastKnown, t)) })] : null))),
      h("p", { class: "hist-journal__foot" }, t("history.journal.proves")));
  }
  const source = integrity.source;
  const count = fmtInt(heartbeat.journal_seq, t.locale);
  if (integrity.state === "integrity_unverified") {
    return h("article", { class: "ans hist-journal is-broken s-problem", "aria-label": t("history.journal.label") },
      head(t("history.journal.since", { time: fmtMoment(source.since_utc_ms, nowUtcMs) })),
      h("div", { class: "ans__main" },
        h("p", { class: "hist-journal__state" }, mark("problem", { size: 20 }), h("span", null, t("history.journal.broken.word"))),
        h("div", { class: "ans__text" },
          h("h2", { class: "ans__say" }, t("history.journal.broken.say")),
          h("p", { class: "ans__note" }, t("history.journal.broken.note"), " ", reasonNode(source.reason, t)))),
      h("p", { class: "hist-journal__foot" }, t("history.journal.broken.count", { n: count })));
  }
  const notWorking = integrity.state !== "working";
  return h("article", { class: "ans ans--how on-cobalt hist-journal", "aria-label": t("history.journal.label") },
    head(t("overview.how.now")),
    h("div", { class: "ans__main" },
      h("p", { class: "hist-journal__num" }, figure(count)),
      h("div", { class: "ans__text" },
        h("h2", { class: "ans__say" }, t("history.journal.say", { n: heartbeat.journal_seq })),
        h("p", { class: "ans__note" }, t("history.journal.note"),
          notWorking ? [" ", t("history.journal.state", { state: plain(sourceStateWord(integrity.state, t)) }), reasonTail(source.reason, t)] : null))),
    h("p", { class: "hist-journal__foot" },
      h("span", null, t("history.journal.head")), " ",
      h("span", { class: "tok", title: safeText(heartbeat.journal_head, { max: 128 }) }, shortHash(heartbeat.journal_head))));
}

// ---------------------------------------------------------------- list items

function rowItem(record, ctx) {
  const { t } = ctx;
  const described = ctx.describe(record);
  const kind = category(described, t);
  const at = record.at?.utc_ms;
  const say = h("button", {
    class: "ev__say", type: "button", "aria-haspopup": "dialog",
    dataset: { focusKey: `hist:${record.seq}` }, on: { click: () => ctx.openRecord(record.seq) },
  });
  say.append(identityParts(described.sentence, { record, t, focusTarget: say }));
  // integrity not verified: a problem, but the source observed — the solid problem line, not the hatch
  const integrity = described.variant === "source_state_changed.integrity_unverified" ? "is-integrity" : null;
  return h("li", { class: ["ev", "hist-ev", `s-${described.state}`, integrity], dataset: { seq: record.seq } },
    h("div", { class: "ev__when" },
      h("time", { class: "ev__time" }, fmtClock(at)),
      h("span", { class: "hist-ev__seq" }, t("history.row.seq", { seq: String(record.seq) }))),
    h("div", { class: "ev__body sline" },
      h("div", { class: "ev__top" },
        mark(described.state, { size: 14 }),
        h("span", { class: "sword" }, t(stateWordKey(described))),
        h("span", { class: "ev__cap" }, icon(kind.icon, { size: 14 }), kind.label)),
      say,
      described.meta.length > 0
        ? h("details", { class: "event-details" },
          h("summary", { title: t("details") }, icon("info", { size: 14 }), h("span", { class: "sr" }, t("details"))),
          h("p", { class: "ev__meta" }, described.meta.map((fragment, index) => [
            index > 0 ? h("span", { class: "sep", "aria-hidden": "true" }, "·") : null, parts(fragment, { t })])))
        : null));
}

function gapItem(gap, ctx) {
  const { t } = ctx;
  const duration = fmtDuration(gap.to - gap.from, t);
  let title;
  const detail = [];
  // the service stopped on purpose (a stop record that is not a fatal stop): not observed, but known and
  // deliberate — the quiet cobalt hatch and the narrowed mark, with the stop reason; so are the seconds a
  // source took to connect after a start (history-model.js `startup`); any other gap is red
  const quiet = (gap.kind === "service" && gap.clean === true) || (gap.kind === "source" && (gap.startup === true || gap.narrowed === true));
  if (gap.kind === "service") {
    title = t(gap.clean ? "history.gap.stopped" : "history.gap.unclean");
    detail.push(t(gap.clean ? "history.gap.stopped.note" : "history.gap.unclean.note"));
    if (gap.reason !== "service.unclean_stop" && gap.reason !== "service.not_running") detail.push(reasonTail(gap.reason, t));
  } else {
    title = parts(t.parts("history.gap.source", { source: sourceName(gap.source, t) }), { t });
    if (gap.startup === true) detail.push(t("history.gap.startup.note"));
    detail.push(gap.lost === null ? t("history.gap.lost.unknown") : t("history.gap.lost", { n: gap.lost }));
    detail.push(reasonTail(gap.reason, t));
  }
  const seq = gap.seq ?? gap.startSeq;
  const minutes = Math.max(0, (gap.to - gap.from) / 60_000);
  const item = h("li", { class: ["hist-gap", `hist-gap--${gap.kind}`, quiet ? "hist-gap--stopped" : null, quiet ? "s-narrowed" : "s-problem"], dataset: { seq: seq ?? "" } },
    h("div", { class: "hist-gap__when" },
      h("time", { class: "hist-gap__to" }, fmtClock(gap.to)),
      h("time", { class: "hist-gap__from" }, fmtMoment(gap.from, gap.to))),
    h("div", { class: "hist-gap__band" },
      h("div", { class: "hist-gap__label" },
        h("p", { class: "hist-gap__title" }, mark(quiet ? "narrowed" : "problem", { size: 16 }), h("b", null, title), h("span", { class: "hist-gap__len" }, duration)),
        h("p", { class: "hist-gap__note" }, detail),
        seq !== null
          ? h("button", {
            class: "more hist-gap__open", type: "button", "aria-haspopup": "dialog",
            dataset: { focusKey: `hist-gap:${seq}` }, on: { click: () => ctx.openRecord(seq) },
          }, t("history.gap.record", { seq: String(seq) }), icon("arrow", { size: 14 }))
          : null)));
  // the band grows with the length of the gap, gently: a night is taller than a minute, not 600 times taller
  setVar(item, "--gap-h", `${Math.round(Math.min(168, 72 + 14 * Math.log2(1 + minutes)))}px`);
  return item;
}

function unknownGapsItem(at, ctx) {
  const { t } = ctx;
  return h("li", { class: "hist-nogaps s-unknown" },
    h("div", { class: "hist-nogaps__when" }, h("time", null, fmtClock(at))),
    h("p", { class: "hist-nogaps__say" }, mark("unknown", { size: 16 }),
      h("span", null, t("history.gaps.unknown", { time: fmtDateTime(at) }))));
}

// ---------------------------------------------------------------- the view

/**
 * @param {HTMLElement} container
 * @param {{ store: object, client: object, openRecord: (seq: number, count: number) => void }} app
 */
export function createHistory(container, app) {
  const ui = { filter: parseHistoryHash(location.hash, CAPABILITIES), filtersOpen: false, journalOpen: false, loadOpen: false };
  // the list as the service returned it for the current filter
  const list = { key: filterKey(ui.filter), records: [], more: null, load: "idle", trimmedNewer: false, fromStore: false, epoch: 0 };
  // unfiltered records this page knows: the gaps of a filtered list come from here
  const known = { records: [], more: null, load: "idle", epoch: 0 };
  const apps = { load: "idle" };
  let built = null;
  let last = null;
  let alive = true;
  let observer = null;
  let linkState = null;
  let integrityAnnounced = null;
  let described = { locale: null, map: new Map(), resolver: null, records: null };
  let day = { records: null, store: null, locale: null, minute: -1, complete: null, attention: null, gaps: [] };

  function rerender() {
    if (alive && last) update({ ...last, state: app.store.getState(), nowUtcMs: clock.now() });
  }

  function describe(record, t) {
    const state = app.store.getState();
    if (described.locale !== t.locale) described = { locale: t.locale, map: new Map(), resolver: null, records: null };
    if (described.records !== state.records) {
      described.records = state.records;
      described.resolver = processNameResolver(state.records);
      described.scanOff = scanEventsOffResolver([...state.records, ...known.records], state.heartbeat);
    }
    let out = described.map.get(record.seq);
    if (!out) {
      out = describeRecord(record, t, { nowUtcMs: last?.nowUtcMs ?? clock.now(), processName: described.resolver, scanEventsOff: described.scanOff });
      described.map.set(record.seq, out);
    }
    return out;
  }

  function resetList() {
    list.epoch += 1;
    list.key = filterKey(ui.filter);
    list.records = [];
    list.more = null;
    list.load = "idle";
    list.trimmedNewer = false;
    list.fromStore = false;
  }

  function requestPage(older) {
    const state = app.store.getState();
    if (state.link.state !== "connected" || list.load === "loading") return;
    if (older && (list.records.length === 0 || list.more !== true)) return;
    const before = older ? list.records[list.records.length - 1].seq : null;
    list.load = "loading";
    const epoch = ++list.epoch;
    const filtered = isFiltered(ui.filter);
    app.client.request({ type: "get_events", before_seq: before, limit: HISTORY_PAGE, filter: eventFilter(ui.filter) }).then((reply) => {
      if (epoch !== list.epoch) return;
      const records = Array.isArray(reply.records) ? reply.records : [];
      const merged = mergeOlder(older ? list.records : [], records, HISTORY_CAP);
      list.records = merged.records;
      list.trimmedNewer = (older && list.trimmedNewer) || merged.trimmedNewer;
      list.more = reply.more === true;
      list.load = "done";
      list.fromStore = false;
      if (!filtered) {
        // an unfiltered list is the gap knowledge of the page: kept for a filter chosen later
        known.epoch += 1;
        known.records = list.records.slice();
        known.more = list.more;
        known.load = "done";
      }
    }, () => {
      if (epoch === list.epoch) list.load = "failed";
    }).finally(rerender);
  }

  /** Unfiltered pages for the gaps of a filtered list, as far back as the list reaches (bounded). */
  function requestKnown() {
    const state = app.store.getState();
    if (state.link.state !== "connected" || known.load === "loading") return;
    if (known.records.length > 0 && known.more !== true) return;
    if (known.records.length >= HISTORY_CAP) return;
    const before = known.records.length > 0 ? known.records[known.records.length - 1].seq : null;
    known.load = "loading";
    const epoch = ++known.epoch;
    app.client.request({ type: "get_events", before_seq: before, limit: HISTORY_PAGE, filter: eventFilter({}) }).then((reply) => {
      if (epoch !== known.epoch) return;
      known.records = mergeOlder(known.records, Array.isArray(reply.records) ? reply.records : [], HISTORY_CAP).records;
      known.more = reply.more === true;
      known.load = "done";
    }, () => {
      if (epoch === known.epoch) known.load = "failed";
    }).finally(rerender);
  }

  function setFilter(next) {
    const serviceOnly = filterKey(next) === filterKey(ui.filter);
    ui.filter = next;
    history.replaceState(null, "", historyHash(next));
    if (!serviceOnly) {
      // Gap knowledge must reach the newest record: a list whose newest part was let go does not qualify.
      if (list.trimmedNewer || list.fromStore) {
        known.epoch += 1;
        known.records = [];
        known.more = null;
        known.load = "idle";
      }
      resetList();
      requestPage(false);
      window.scrollTo(0, Math.min(window.scrollY, built?.listTop?.offsetTop ?? 0));
    }
    rerender();
  }

  function onHash() {
    if (!/^#\/history(\?|$)/.test(location.hash)) return;
    const next = parseHistoryHash(location.hash, CAPABILITIES);
    if (historyHash(next) !== historyHash(ui.filter)) setFilter(next);
  }
  window.addEventListener("hashchange", onHash);

  function showNewer(newer) {
    const filtered = isFiltered(ui.filter);
    const combined = [...newer, ...list.records];
    list.records = combined.slice(0, HISTORY_CAP);
    if (combined.length > HISTORY_CAP) list.more = true;
    if (!filtered) known.records = list.records.slice();
    else known.records = [...newerThan(app.store.getState().records, known.records, {}), ...known.records].slice(0, HISTORY_CAP);
    window.scrollTo(0, 0);
    rerender();
    built?.list.querySelector(".ev__say")?.focus({ preventScroll: true });
  }

  function backToNewest() {
    resetList();
    requestPage(false);
    window.scrollTo(0, 0);
    rerender();
  }

  function build(t) {
    observer?.disconnect();
    const whatSlot = h("div", { class: "ov__slot" });
    const journalSlot = h("div", { class: "ov__slot" });
    const readSlot = h("section", { class: "srcs hist__read", "aria-labelledby": "hist-read-title" });
    const statusSlot = h("div", { class: "hist-status-slot" });
    const banner = h("div", { class: "hist-banner-slot" });
    const tools = h("div", { class: "hist-tools" });
    const now = h("div", { class: "hist-now" });
    const summary = h("div", { class: "hist-sum" });
    const listTop = h("div", { class: "hist-anchor" });
    const listSlot = h("div", { class: "hist-listwrap" });
    const foot = h("div", { class: "hist-foot" });
    const sentinel = h("div", { class: "hist-sentinel", "aria-hidden": "true" });
    mount(container,
      h("div", { class: "hist__main" },
        h("header", { class: "hist-head" }, h("h1", null, t("history.title")), statusSlot,
          h("details", { class: "hist-insight", open: ui.journalOpen, on: { toggle: (event) => { ui.journalOpen = event.currentTarget.open; } } },
            h("summary", { dataset: { focusKey: "hist-journal-details" } }, icon("journal", { size: 15 }), t("history.details"), icon("chevron", { size: 14 })),
            h("div", { class: "ov__top hist__top" }, whatSlot, journalSlot, readSlot))),
        banner,
        h("section", { class: "block ov__block hist-records", "aria-labelledby": "hist-title" },
          h("h2", { class: "sr", id: "hist-title" }, t("history.list.title")),
          tools, now, summary, listTop, listSlot, foot, sentinel)));
    if (typeof IntersectionObserver === "function") {
      observer = new IntersectionObserver((entries) => {
        if (entries.some((entry) => entry.isIntersecting) && list.load === "done" && list.more === true) {
          requestPage(true);
          rerender();
        }
      }, { rootMargin: "600px 0px" });
      observer.observe(sentinel);
    }
    built = { locale: t.locale, whatSlot, journalSlot, readSlot, statusSlot, banner, tools, now, summary, listTop, list: listSlot, foot };
  }

  /** The first row at the top of the window, to keep it in place when the list above it changes. */
  function anchorOf() {
    const top = (parseFloat(getComputedStyle(document.documentElement).getPropertyValue("--mast-h")) || 56) + 8;
    for (const item of built.list.querySelectorAll("li[data-seq]")) {
      const rect = item.getBoundingClientRect();
      if (rect.bottom > top) return { seq: item.dataset.seq, top: rect.top };
    }
    return null;
  }

  function update(props) {
    last = props;
    const { state, status, nowUtcMs, t } = props;
    if (!built || built.locale !== t.locale) build(t);
    const heartbeat = state.heartbeat;
    const filter = ui.filter;
    const filtered = isFiltered(filter);

    // ---- data
    if (state.link.state !== linkState) {
      const wasConnected = linkState === "connected";
      linkState = state.link.state;
      if (linkState === "connected" && !wasConnected && (list.fromStore || list.load === "failed")) resetList();
    }
    if (state.link.state === "connected") {
      if (list.load === "idle") requestPage(false);
      if (filtered) {
        const oldest = list.records.length > 0 ? list.records[list.records.length - 1].at?.utc_ms ?? 0 : null;
        const knownOldest = known.records.length > 0 ? known.records[known.records.length - 1].at?.utc_ms ?? 0 : null;
        if (known.load === "idle" || (known.load === "done" && oldest !== null && knownOldest !== null && oldest < knownOldest)) requestKnown();
      }
      // The top band counts a fixed period: the records of the whole last day are loaded (within the bound of the page).
      const dayFrom = nowUtcMs - DAY_MS;
      if (!filtered) {
        if (list.load === "done" && list.more === true && list.records.length < HISTORY_CAP && !reachesBack(list.records, list.more, dayFrom)) requestPage(true);
      } else if (known.load === "done" && known.more === true && known.records.length < HISTORY_CAP && !reachesBack(known.records, known.more, dayFrom)) {
        requestKnown();
      }
      if (state.data.apps === null && apps.load === "idle") {
        apps.load = "loading";
        app.client.request({ type: "get_apps" }).then(() => { apps.load = "done"; }, () => { apps.load = "failed"; }).finally(rerender);
      }
    } else if (list.records.length === 0 && state.records.length > 0) {
      // No link: what the page received earlier, read-only and honestly labelled.
      list.records = state.records.filter((record) => matchesFilter(record, filter)).slice(0, HISTORY_CAP);
      list.more = null;
      list.fromStore = true;
      list.load = "done";
      if (!filtered) known.records = list.records.slice();
    }

    const ageKey = status.fresh ? "" : typeof status.ageMs === "number" ? fmtAge(status.ageMs, t) : "-";
    const integrity = journalIntegrity(heartbeat, status.fresh);
    const journalSource = integrity.source;

    renderIfChanged(built.statusSlot, [t.locale, integrity.state, journalSource?.reason].join("|"), () => {
      const state = integrity.state === "working" ? "live" : ["unknown", "not_reported", "stale"].includes(integrity.state) ? "unknown" : "problem";
      const label = integrity.state === "working" ? t("history.status.verified")
        : integrity.state === "integrity_unverified" ? t("history.journal.broken.word")
          : ["unknown", "not_reported"].includes(integrity.state) ? t("history.status.unknown")
            : t("history.journal.state", { state: plain(sourceStateWord(integrity.state, t)) });
      return h("p", { class: ["hist-status", `s-${state}`] }, mark(state, { size: 14 }), label);
    });

    // ---- top band
    renderIfChanged(built.journalSlot, [t.locale, status.mode, ageKey, heartbeat?.journal_seq, heartbeat?.journal_head, integrity.state,
      journalSource?.since_utc_ms, journalSource?.reason, Math.floor(nowUtcMs / 60_000)].join("|"),
    () => buildJournal({ t, status, heartbeat, nowUtcMs }));

    // ---- the loud band: the chain did not verify
    const broken = integrity.state === "integrity_unverified";
    renderIfChanged(built.banner, [t.locale, broken, journalSource?.since_utc_ms, journalSource?.reason].join("|"), () => (broken
      ? h("div", { class: "hist-banner s-problem", role: "note" },
        h("p", { class: "hist-banner__title" }, mark("problem", { size: 20 }), h("b", null, t("history.banner.title", { time: fmtMoment(journalSource.since_utc_ms, nowUtcMs) }))),
        h("p", { class: "hist-banner__text" }, t("history.banner.text"), " ", reasonNode(journalSource.reason, t)))
      : null));
    if (broken && integrityAnnounced !== journalSource.since_utc_ms) {
      integrityAnnounced = journalSource.since_utc_ms;
      announce(t("history.banner.title", { time: fmtMoment(journalSource.since_utc_ms, nowUtcMs) }));
    }

    // ---- filters
    const appsReply = state.data.apps;
    const appsKey = appsReply ? appsReply.apps.map((summary) => summary.app?.key).join("\n").length : 0;
    renderIfChanged(built.tools, [t.locale, historyHash(filter), appsKey, heartbeat ? "hb" : "-",
      heartbeat ? CAPABILITIES.map((capability) => enforcementOf(heartbeat, capability)).join(",") : ""].join("|"), () => {
      const capSelect = h("select", { class: "hist-select", dataset: { focusKey: "hist-cap" }, "aria-label": t("history.f.cap") },
        h("option", { value: "" }, t("history.f.cap.all")),
        CAPABILITIES.map((capability) => {
          const unobserved = heartbeat && enforcementOf(heartbeat, capability) === "none";
          return h("option", { value: capability, selected: filter.capability === capability },
            capitalize(t.has(`cap.${capability}`) ? t(`cap.${capability}`) : capability, t.locale) + (unobserved ? t("history.f.cap.off") : ""));
        }),
        h("optgroup", { label: t("security.only") },
          h("option", { value: "security" }, t("security.family.all")),
          SECURITY_FAMILIES.map((family) => h("option", { value: `security:${family}` }, t(`security.family.${family}`)))));
      capSelect.value = filter.securityFamily ? `security:${filter.securityFamily}` : filter.securityOnly ? "security" : filter.capability ?? "";
      capSelect.addEventListener("change", () => {
        const value = capSelect.value;
        setFilter({ ...ui.filter, capability: value.startsWith("security") ? null : value || null,
          securityOnly: value === "security", securityFamily: value.startsWith("security:") ? value.slice(9) : null });
      });

      const entries = (appsReply?.apps ?? []).filter((summary) => typeof summary.app?.key === "string")
        .map((summary) => ({ key: summary.app.key, name: safeText(fileNameOf(summary.app.path ?? summary.app.key), { max: 80 }) }));
      if (filter.app && !entries.some((entry) => entry.key === filter.app)) entries.push({ key: filter.app, name: safeText(fileNameOf(filter.app), { max: 80 }) });
      const collator = new Intl.Collator(t.locale, { sensitivity: "base", numeric: true });
      entries.sort((a, b) => collator.compare(a.name, b.name));
      const appSelect = h("select", { class: "hist-select", dataset: { focusKey: "hist-app" }, "aria-label": t("history.f.app") },
        h("option", { value: "" }, t("history.f.app.all")),
        entries.map((entry) => h("option", { value: entry.key, selected: filter.app === entry.key }, entry.name)));
      appSelect.value = filter.app ?? "";
      appSelect.addEventListener("change", () => setFilter({ ...ui.filter, app: appSelect.value || null }));

      const field = (label, control) => h("label", { class: "hist-field" }, h("span", { class: "kicker hist-field__label" }, label),
        h("span", { class: "hist-field__box" }, control, icon("chevron", { size: 14, class: "hist-field__chev" })));
      const extraCount = Number(filter.minLevel !== null) + Number(filter.service === true);
      return [
        field(t("history.f.cap"), capSelect),
        field(t("history.f.app"), appSelect),
        h("details", { class: "hist-filter-more", open: ui.filtersOpen, on: { toggle: (event) => { ui.filtersOpen = event.currentTarget.open; } } },
          h("summary", { dataset: { focusKey: "hist-filters-more" } }, icon("sliders", { size: 14 }), t("history.f.more"),
            extraCount > 0 ? h("b", { class: "hist-filter-count" }, String(extraCount)) : null, icon("chevron", { size: 14 })),
          h("div", { class: "hist-filter-more__body" },
        h("div", { class: "hist-field" },
          h("span", { class: "kicker hist-field__label", id: "hist-level-label" }, t("history.f.level")),
          segmented({
            label: t("history.f.level"), value: filter.minLevel ?? "all", focusKey: "hist-level",
            options: [
              { value: "all", label: t("history.f.level.all") },
              { value: "attention", label: t("history.f.level.attention") },
              { value: "suspicious", label: t("history.f.level.suspicious") },
            ],
            onChange: (value) => setFilter({ ...ui.filter, minLevel: value === "all" ? null : value }),
          })),
        h("button", {
          class: "hist-switch", type: "button", role: "switch", "aria-checked": filter.service ? "true" : "false",
          dataset: { focusKey: "hist-svc" }, on: { click: () => setFilter({ ...ui.filter, service: !ui.filter.service }) },
        }, h("span", { class: "hist-switch__track", "aria-hidden": "true" }, h("span", { class: "hist-switch__knob" })),
        h("span", { class: "hist-switch__text" }, h("b", null, t("history.svc.label")), h("small", null, t("history.svc.note")))))),
        filtered
          ? h("button", { class: "btn btn--quiet btn--sm hist-reset", type: "button", dataset: { focusKey: "hist-reset" },
            on: { click: () => setFilter({ capability: null, app: null, minLevel: null, service: ui.filter.service }) } }, t("history.f.reset"))
          : null,
      ];
    });

    // ---- now: what the journal cannot show yet
    const relevant = filter.capability && heartbeat ? sourcesOf(heartbeat, filter.capability) : null;
    const open = openGaps(heartbeat, status.fresh, relevant);
    renderIfChanged(built.now, [t.locale, status.mode, ageKey, open.map((gap) => `${gap.source}:${gap.state}:${gap.since}:${gap.reason}`).join(",")].join("|"), () => {
      if (!status.fresh) {
        return h("p", { class: "hist-open hist-open--unknown s-unknown" }, mark("unknown", { size: 16 }), h("span", null,
          typeof status.ageMs === "number"
            ? t("history.now.unknown", { age: fmtAge(status.ageMs, t), time: fmtClock(nowUtcMs - status.ageMs) })
            : t("history.now.unknown.noage")));
      }
      if (open.length === 0) return null;
      // a source without a recent confirmation is unknown (dotted), one that does not observe is a problem (hatch)
      return h("ul", { class: "hist-open-list", "aria-label": t("history.now.label") }, open.map((gap) => h("li", { class: ["hist-open", gap.narrowed ? "s-narrowed" : gap.state === "stale" ? "s-unknown" : "s-problem"] },
        mark(gap.narrowed ? "narrowed" : gap.state === "stale" ? "unknown" : "problem", { size: 16 }),
        h("span", null,
          parts(t.parts("history.now.gap", { source: sourceName(gap.source, t), state: sourceStateWord(gap.state, t), time: fmtMoment(gap.since, nowUtcMs) }), { t }),
          reasonTail(gap.reason, t)))));
    });

    // ---- new records arrived while the list is open: offered, never pushed in
    const newer = list.load === "done" && !list.fromStore ? newerThan(state.records, list.records, filter) : [];

    // ---- the timeline
    const knowledge = filtered ? known.records : list.records;
    const gaps = journalGaps(knowledge);
    const knownOldest = known.records.length > 0 ? known.records[known.records.length - 1].at?.utc_ms ?? null : null;
    const knowledgeFrom = knowledge.length > 0 ? knowledge[knowledge.length - 1].at?.utc_ms ?? null : null;
    const loaded = filtered ? known.load === "done" || known.records.length > 0 : list.load === "done" || list.records.length > 0;
    // ---- the top band: one fixed period, the last 24 hours
    const dayFrom = nowUtcMs - DAY_MS;
    const minute = Math.floor(nowUtcMs / 60_000);
    const dayComplete = reachesBack(knowledge, filtered ? known.more : list.more, dayFrom) && !(!filtered && list.trimmedNewer);
    if (day.records !== knowledge || day.store !== state.records || day.locale !== t.locale || day.minute !== minute || day.complete !== dayComplete) {
      // The day is counted over every record the page holds (this list AND the store the Overview counts),
      // so the lower bound for 24 hours is never smaller than the Overview's for the last hour.
      const counted = mergeRecords(knowledge, state.records);
      const resolver = processNameResolver(counted);
      day = {
        records: knowledge, store: state.records, locale: t.locale, minute, complete: dayComplete,
        attention: attentionSummary(counted, t, { nowUtcMs, processName: resolver }, { windowFromUtcMs: dayFrom, complete: dayComplete }),
        gaps: gapsSince(gaps, dayFrom),
      };
    }
    const att = day.attention;
    // the journal's first record when the 24 hours began before it (model v5, from the activity reply)
    const start = serviceTimeline(state.activity).journalStartUtcMs;
    const journalStartUtcMs = start !== null && start > dayFrom && start <= nowUtcMs ? start : null;
    renderIfChanged(built.whatSlot, [t.locale, status.mode, ageKey, att.total, att.facts, att.suspicions, att.prevented, att.problems, att.other, att.complete, loaded, minute, journalStartUtcMs].join("|"),
      () => buildWhat({ t, status, nowUtcMs, attention: att, from: dayFrom, loaded, loadedFrom: knowledgeFrom, journalStartUtcMs }));
    const partial = partialSpans(knowledge, heartbeat, status.fresh, dayFrom, nowUtcMs);
    renderIfChanged(built.readSlot, [t.locale, loaded && status.fresh, day.gaps.length, gapSummary(day.gaps).longestMs, dayComplete,
      partial.map((span) => `${span.source}:${span.from}:${span.open ? minute : span.to}`).join(","), knowledgeFrom, minute, journalStartUtcMs].join("|"),
    () => buildRead(t, { known: loaded && status.fresh, gaps: day.gaps, complete: dayComplete, partial, from: knowledgeFrom, nowUtcMs, journalStartUtcMs }));
    const gapsKnownFrom = filtered && known.more !== false ? (knownOldest ?? nowUtcMs) : null;
    // a list narrowed to one capability draws the service gaps and the gaps of the sources that observe it
    const bands = relevantGaps(gaps, relevant);
    const timeline = buildTimeline({
      records: list.records, showService: filter.service, filtered, gaps: bands, gapsKnownFrom, trimmedNewer: list.trimmedNewer,
    });
    const today = dayKey(nowUtcMs);
    const listKey = [t.locale, list.key, list.records.length, list.records[0]?.seq, list.records[list.records.length - 1]?.seq, filter.service,
      gaps.length, bands.length, gapsKnownFrom, list.trimmedNewer, today, list.load === "done" ? "d" : list.load, list.fromStore].join("|");
    const anchor = built.list.__signature !== listKey && built.list.childElementCount > 0 && window.scrollY > 0 ? anchorOf() : null;
    const rebuilt = renderIfChanged(built.list, listKey, () => {
      if (list.records.length === 0) {
        if (list.load === "failed") return emptyState(t("history.failed.title"), t("history.failed.text"));
        if (list.load === "done") {
          return emptyState(t(filtered ? "history.empty.filtered.title" : "history.empty.title"), t(filtered ? "history.empty.filtered.text" : "history.empty.text"));
        }
        if (state.link.state !== "connected") return emptyState(t("history.offline.title"), t("history.offline.text"));
        return loadingState(t("history.loading"));
      }
      const ctx = { t, describe: (record) => describe(record, t), openRecord: (seq) => app.openRecord(seq, 1) };
      const items = [];
      for (const item of timeline.items) {
        if (item.kind === "day") {
          items.push(h("li", { class: "hist-day" },
            h("span", { class: "hist-day__d", "aria-hidden": "true" }, `${item.key.slice(8, 10)}.${item.key.slice(5, 7)}`),
            h("h3", { class: "hist-day__title" }, dayTitle(item.key, nowUtcMs, item.at, t))));
        } else if (item.kind === "row") items.push(rowItem(item.record, ctx));
        else if (item.kind === "gap") items.push(gapItem(item.gap, ctx));
        else if (item.kind === "unknown_gaps") items.push(unknownGapsItem(item.at, ctx));
      }
      return h("ol", { class: "hist-list", "aria-labelledby": "hist-title" }, items);
    });
    if (rebuilt && anchor) {
      const again = built.list.querySelector(`li[data-seq="${CSS.escape(anchor.seq)}"]`);
      if (again) window.scrollBy(0, again.getBoundingClientRect().top - anchor.top);
    }

    // ---- how much is shown, said plainly
    const oldest = list.records.length > 0 ? list.records[list.records.length - 1] : null;
    const hidden = timeline.hidden;
    renderIfChanged(built.summary, [t.locale, list.records.length, oldest?.seq, hidden, list.more, list.fromStore, list.trimmedNewer, newer.length, filter.service].join("|"), () => {
      if (!oldest) return null;
      const shown = list.records.length - hidden;
      return [
        h("details", { class: "hist-load-details", open: ui.loadOpen, on: { toggle: (event) => { ui.loadOpen = event.currentTarget.open; } } },
          h("summary", { dataset: { focusKey: "hist-loaded-details" } }, t("history.loaded.short", { n: shown }), icon("chevron", { size: 12 })),
          h("p", { class: "hist-sum__text" },
          h("b", null, t("history.loaded", { n: shown, time: fmtDateTime(oldest.at?.utc_ms) })), " ",
          t(list.fromStore ? "history.loaded.store" : list.more === true ? "history.loaded.more" : list.more === false ? "history.loaded.start" : "history.loaded.unknown"),
          hidden > 0 ? [" ", t("history.loaded.hidden", { n: hidden })] : null,
          list.trimmedNewer ? [" ", t("history.loaded.trimmed")] : null)),
        list.fromStore ? h("span", { class: "hist-cache-note s-unknown" }, mark("unknown", { size: 13 }), t("history.loaded.cached")) : null,
        hidden > 0 ? h("button", { class: "btn btn--link hist-service-show", type: "button", dataset: { focusKey: "hist-show-service" },
          on: { click: () => setFilter({ ...ui.filter, service: true }) } }, t("history.loaded.show_service", { n: hidden })) : null,
        list.trimmedNewer
          ? h("button", { class: "btn btn--sm", type: "button", dataset: { focusKey: "hist-newest" }, on: { click: backToNewest } }, t("history.newest"))
          : null,
        newer.length > 0
          ? h("button", { class: "hist-pill", type: "button", dataset: { focusKey: "hist-newer" }, on: { click: () => showNewer(newer) } },
            mark("live", { size: 14 }), t("history.newer", { n: newer.length }))
          : null,
      ];
    });

    // ---- foot: older pages
    renderIfChanged(built.foot, [t.locale, list.load, list.more, list.records.length, list.fromStore, state.link.state].join("|"), () => {
      if (list.records.length === 0) return null;
      if (list.fromStore) return h("p", { class: "hist-foot__text" }, t("history.foot.store"));
      if (list.load === "loading") return h("p", { class: "hist-foot__text", role: "status" }, mark("unknown", { size: 16 }), t("history.foot.loading"));
      if (list.load === "failed") {
        return h("p", { class: "hist-foot__text" }, t("history.foot.failed"), " ",
          h("button", { class: "btn btn--sm", type: "button", dataset: { focusKey: "hist-older" }, on: { click: () => { list.load = "done"; requestPage(true); rerender(); } } }, t("history.foot.retry")));
      }
      if (list.more === true) {
        return h("button", { class: "btn hist-older", type: "button", disabled: state.link.state !== "connected", dataset: { focusKey: "hist-older" },
          on: { click: () => { requestPage(true); rerender(); } } }, t("history.foot.older", { n: HISTORY_PAGE }));
      }
      return h("p", { class: "hist-foot__text hist-foot__start" }, icon("journal", { size: 16 }), t("history.foot.start"));
    });
  }

  return {
    update,
    destroy() {
      alive = false;
      window.removeEventListener("hashchange", onHash);
      observer?.disconnect();
      observer = null;
      list.epoch += 1;
      known.epoch += 1;
      built = null;
      mount(container);
    },
  };
}

/** The common view factory name used by the router (main.js). */
export const createView = createHistory;
