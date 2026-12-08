// RADAR-13 · view 01 «Обзор».
//
// A compact summary separates earlier events from current observation health.
// The full-width graph retains coverage gaps, keyboard exploration and its
// table view. Selecting a minute opens available journal records; numbered
// pins and the significant-event feed link to the same record details.
//
//   const view = createOverview(container, app);
//   view.update({ state, status, nowUtcMs, t, loads });
//   view.destroy();

import { h, mount, parts, renderIfChanged } from "../dom.js";
import { preferences } from "../preferences.js";
import { appCategory } from "../app-groups.js";
import { categoryFilter } from "../components/app-groups.js";
import { activityWindow, buildActivityModel, serviceTimeline } from "../activity.js";
import * as clock from "../clock.js";
import { createReadRequest } from "../read-request.js";
import { selectActivityWindow } from "../chart-series.js";
import { attentionSummary, buildFeed, WINDOW_MS } from "../feed.js";
import { fmtAge, fmtClock, fmtClockRange, fmtInt } from "../format.js";
import { coverageSummary, processNameResolver, scanEventsOffResolver } from "../store.js";
import { createActivityChart } from "../components/chart.js";
import { focusFeedRow, lightFeedRow, renderFeed } from "../components/feedlist.js";
import { icon, mark } from "../components/marks.js";
import { segmented } from "../components/segmented.js";
import { describeRecord, sourceName, sourceStateWord } from "../sentences.js";
import { securityStatus } from "../security.js";

const FEED_LIMIT = 8;

const plain = (part) => typeof part === "string" ? part : part?.code ?? part?.ext ?? "";

/** Keep current observation health separate from the count of earlier events. */
function renderSummary(slot, { state, status, nowUtcMs, attention, journalStart }, t) {
  const coverage = coverageSummary(state, status);
  const impaired = coverage.rows.filter((row) => !row.known || row.lastKnown?.lost_events > 0 || (row.state !== "working" && row.present !== "narrowed"));
  const narrowed = coverage.rows.filter((row) => row.present === "narrowed" && !impaired.includes(row));
  const pending = state.serviceStatus?.digestPending ?? 0;
  const windows = securityStatus(state.heartbeat, status, nowUtcMs);
  const signature = [t.locale, status.mode, status.fresh ? "" : fmtAge(status.ageMs ?? 0, t),
    JSON.stringify(attention), pending, journalStart, windows.reported, windows.fresh, windows.disabled, windows.unknown,
    coverage.rows.map((row) => `${row.source}:${row.state}:${row.present}:${row.lastKnown?.lost_events ?? 0}`).join("|")].join(":");
  renderIfChanged(slot, signature, () => {
    const healthState = !status.fresh ? "unknown" : impaired.length ? "problem" : narrowed.length ? "narrowed" : "live";
    const health = !status.fresh ? t("overview.unknown.how.say")
      : impaired.length ? t("overview.summary.impaired", { n: impaired.length })
        : t("overview.summary.working", { n: coverage.working, total: coverage.total });
    const notes = [];
    if (windows.reported) notes.push(h("a", { href: "#/health?tab=windows", class: `overview-summary__issue s-${!windows.fresh ? "unknown" : windows.disabled ? "attention" : "unknown"}` },
      icon("shield", { size: 14 }), t(windows.fresh ? "security.overview" : "security.overview.stale", { disabled: windows.disabled, unknown: windows.unknown })));
    if (!status.fresh) {
      if (typeof status.ageMs === "number") notes.push(t("overview.unknown.aged", { time: fmtClock(nowUtcMs - status.ageMs), age: fmtAge(status.ageMs, t) }));
    } else {
      for (const row of impaired) {
        notes.push(h("a", { class: `overview-summary__issue s-${row.present}`, href: "#/health" },
          mark(row.mark, { size: 14 }), `${plain(sourceName(row.source, t))} — ${row.known ? plain(sourceStateWord(row.state, t)) : t("srcstate.unknown")}`,
          row.lastKnown?.lost_events > 0 ? ` · ${t("overview.src.lost", { n: row.lastKnown.lost_events })}` : null));
      }
      if (narrowed.length) notes.push(t("overview.how.narrowed", { n: narrowed.length, list: narrowed.map((row) => plain(sourceName(row.source, t))).join(", ") }));
      if (!attention.complete) notes.push(t("overview.what.note.partial"));
      if (attention.other > 0) notes.push(t("overview.what.other", { n: attention.other }));
      if (attention.ahead > 0) notes.push(t("overview.what.ahead", { n: attention.ahead }));
      if (pending > 0) notes.push(h("a", { href: "#/history", class: "overview-summary__pending" }, icon("clock", { size: 14 }), t("overview.what.digest", { n: pending })));
      if (journalStart !== null) notes.push(t("overview.what.jstart", { time: fmtClock(journalStart, { seconds: false }) }));
    }
    return [
      h("div", { class: "overview-summary__row" },
        h("div", { class: ["overview-summary__count", status.fresh && attention.total > 0 ? "s-attention" : "s-unknown"] },
          mark(!status.fresh ? "unknown" : attention.total > 0 ? "attention" : "live", { size: 18 }),
          h("span", null, !status.fresh ? t("overview.unknown.what.say")
            : attention.total === 0 ? t("overview.what.zero")
              : [h("strong", null, `${attention.complete ? "" : "≥ "}${fmtInt(attention.total, t.locale)} `), t("overview.what.say", { n: attention.total })]),
          h("span", { class: "overview-summary__period" }, t("overview.summary.hour"))),
        h("a", { class: ["overview-summary__health", `s-${healthState}`], href: "#/health", dataset: { focusKey: "overview-health" } }, mark(healthState, { size: 16 }), health, icon("arrow", { size: 14 }))),
      notes.length ? h("div", { class: "overview-summary__notes" }, notes.map((note) => typeof note === "string" ? h("span", null, note) : note)) : null,
    ];
  });
}

/**
 * @param {HTMLElement} container
 * @param {{ store: object, openRecord: (seq: number, count: number) => void }} app
 */
export function createOverview(container, app) {
  let chartView = "chart";
  let rangeMinutes = preferences().graphMinutes;
  let chartDetails = preferences().graphDetails;
  let category = "all";
  let selectedMinute = null;
  const categoryLoad = createReadRequest({ request: (message) => app.client.request(message), onChange: () => {
    if (last && built) update({ ...last, state: app.store.getState() });
  } });
  let built = null;
  let chart = null;
  let lit = null;
  let memo = { records: null, locale: null, second: -1, windowFrom: 0, feed: [], attention: null, resolver: null };

  function light(seq) {
    if (lit === seq) return;
    lit = seq;
    if (built) lightFeedRow(built.feedSlot, seq);
    chart?.light(seq);
  }

  function build(t) {
    chart?.destroy();
    const summarySlot = h("section", { class: "overview-summary", "aria-label": t("overview.summary.label") });
    const actHost = h("div", { class: "ov__act" });
    const groupSlot = h("div");
    const feedSlot = h("div", { class: "ov__feed" });
    const minuteSlot = h("section", { class: "overview-minute", hidden: true, "aria-label": t("overview.minute.label") });
    const feedFoot = h("div", { class: "feed__foot" });
    const rangeSlot = h("div", { class: "ov__range" });
    const rangeLabel = h("span", { class: "block__sub" });
    const detailsButton = h("button", { class: "btn btn--quiet", type: "button", "aria-pressed": "false", dataset: { focusKey: "chart-details" }, on: { click: () => {
      chartDetails = !chartDetails;
      if (last) update(last);
    } } }, icon("table", { size: 14 }), t("overview.act.details"));

    const switcher = segmented({
      label: t("overview.act.view"), value: chartView, focusKey: "actview",
      options: [
        { value: "chart", label: t("overview.act.view.chart"), icon: "chart" },
        { value: "table", label: t("overview.act.view.table"), icon: "table" },
      ],
      onChange: (value) => {
        chartView = value;
        if (last) update(last);
      },
    });

    mount(container,
      h("h1", { class: "sr" }, t("overview.title")),
      summarySlot,
      h("div", { class: "ov__main" },
        h("section", { class: "block ov__block", "aria-labelledby": "act-title" },
          h("header", { class: "block__head" },
            h("span", { class: "kicker block__tag" }, t("overview.act.tag")),
            h("h2", { class: "block__title", id: "act-title" }, t("overview.act.title"),
              rangeLabel),
            h("div", { class: "block__aside" }, detailsButton, switcher)),
          h("div", { class: "ov__chart-tools" }, groupSlot, rangeSlot), actHost, minuteSlot),
        h("section", { class: "block ov__block", "aria-labelledby": "feed-title" },
          h("header", { class: "block__head" },
            h("span", { class: "kicker block__tag" }, t("overview.feed.tag")),
            h("h2", { class: "block__title", id: "feed-title" }, t("overview.feed.title"),
              h("span", { class: "block__sub" }, t("overview.feed.sub"))),
            h("div", { class: "block__aside" },
              h("a", { class: "more", href: "#/history", dataset: { focusKey: "feed-all" } }, t("overview.feed.all"), icon("arrow", { size: 14 })))),
          feedSlot, feedFoot)));

    chart = createActivityChart(actHost, {
      onMinute: (bucket) => {
        selectedMinute = { from: bucket.fromUtcMs, to: bucket.toUtcMs };
        if (last) update(last);
        built?.minuteSlot.querySelector("h3")?.focus({ preventScroll: true });
        built?.minuteSlot.scrollIntoView({ block: "nearest", behavior: "instant" });
      },
      onPin: (seq) => {
        if (built && focusFeedRow(built.feedSlot, seq)) light(seq);
      },
      onPinHover: (seq) => light(seq),
    });
    built = { locale: t.locale, summarySlot, groupSlot, rangeSlot, rangeLabel, detailsButton, actHost, minuteSlot, feedSlot, feedFoot };
    mount(rangeSlot, segmented({
      label: t("overview.act.period"), value: String(rangeMinutes), focusKey: "chart-period",
      options: [15, 30, 60].map((minutes) => ({ value: String(minutes), label: t(`overview.act.period.${minutes}`) })),
      onChange: (value) => { rangeMinutes = Number(value); if (last) update(last); },
    }));
  }

  /** Wording of the records is the expensive part: done once per second, per locale and per record set. */
  function derive(state, nowUtcMs, t, complete) {
    const second = Math.floor(nowUtcMs / 1000);
    if (memo.records === state.records && memo.locale === t.locale && memo.second === second && memo.complete === complete) return memo;
    const resolver = memo.records === state.records && memo.resolver ? memo.resolver : processNameResolver(state.records);
    const ctx = { nowUtcMs, processName: resolver, scanEventsOff: scanEventsOffResolver(state.records, state.heartbeat) };
    const windowFrom = nowUtcMs - WINDOW_MS;
    memo = {
      records: state.records, locale: t.locale, second, complete, resolver, windowFrom,
      feed: buildFeed(state.records, t, ctx, { limit: FEED_LIMIT, windowFromUtcMs: windowFrom }),
      attention: attentionSummary(state.records, t, ctx, { windowFromUtcMs: windowFrom, complete }),
    };
    return memo;
  }

  let last = null;

  /**
   * @param {{ state: object, status: import("../store.js").Status, nowUtcMs: number, t: Function,
   *           loads: { events: string, activity: string } }} props
   */
  function update(props) {
    last = props;
    const { state, status, nowUtcMs, t, loads } = props;
    if (!built || built.locale !== t.locale) build(t);

    // Whether the loaded records cover the whole window: otherwise the count is a lower bound.
    const oldest = state.records.length > 0 ? state.records[state.records.length - 1].at?.utc_ms ?? 0 : null;
    const complete = !state.recordsMore || (oldest !== null && oldest < nowUtcMs - WINDOW_MS);
    const derived = derive(state, nowUtcMs, t, complete);

    // ---- the two answers and the sources
    // the journal's first record, when the hour began before it (model v5): no hatch there, so the note says it
    const journalStart = serviceTimeline(state.activity).journalStartUtcMs;
    renderSummary(built.summarySlot, { state, status, nowUtcMs, attention: derived.attention,
      journalStart: journalStart !== null && journalStart > derived.windowFrom && journalStart <= nowUtcMs ? journalStart : null }, t);

    // ---- activity
    built.rangeLabel.textContent = t("overview.act.window", { minutes: rangeMinutes });
    built.detailsButton.setAttribute("aria-pressed", String(chartDetails));
    if (built.groupSlot.dataset.value !== category) {
      built.groupSlot.dataset.value = category;
      const menu = h("details", { class: "overview-groups" });
      mount(menu, h("summary", { class: ["category-menu", `cat--${category}`], dataset: { focusKey: "chart-group-menu" } },
        icon("scope", { size: 16 }), t(`group.${category}`), icon("chevron", { size: 14 })),
      categoryFilter({ value: category, t, id: "chart-group", onChange: (value) => {
        category = value;
        menu.open = false;
        if (last) update({ ...last, state: app.store.getState() });
      } }));
      mount(built.groupSlot, menu);
    }
    for (const name of [...built.actHost.classList]) if (name.startsWith("cat--")) built.actHost.classList.remove(name);
    if (category !== "all") built.actHost.classList.add(`cat--${category}`);
    if (category !== "all" && state.link.state === "connected" && state.heartbeatEpoch === state.linkEpoch) {
      const key = [category, Math.floor(nowUtcMs / 60_000), state.heartbeat?.boot, state.heartbeat?.generation, state.linkEpoch].join(":");
      categoryLoad.update(key, { type: "get_activity", ...activityWindow(nowUtcMs), category }, clock.mono());
    }
    const selectedActivity = selectActivityWindow(category === "all" ? state.activity : state.activityGroups?.[category] ?? null, rangeMinutes);
    const silentSince = !status.fresh && typeof status.ageMs === "number" ? nowUtcMs - status.ageMs : null;
    const model = selectedActivity
      ? buildActivityModel({
        activity: selectedActivity, heartbeat: state.heartbeat, nowUtcMs, silentSinceUtcMs: silentSince,
        // the inbound lane is counted from the loaded summaries; older minutes than the loaded records are unknown
        records: state.records, recordsFromUtcMs: complete ? null : oldest,
      })
      : null;
    const pins = derived.feed.filter((row) => row.pin !== null && (category === "all" || appCategory(state.records.find((record) => record.seq === row.seq)?.body?.app) === category)).map((row) => ({
      n: row.pin, seq: row.seq, fromUtcMs: row.span.from, toUtcMs: row.span.to,
      state: row.described.state, capability: row.described.family ?? null,
    }));
    let message = null;
    if (!model) {
      if (state.link.state !== "connected") message = t("overview.act.unknown");
      else if ((category === "all" ? loads.activity : categoryLoad.state) === "failed") message = t("overview.act.failed");
      else message = t("overview.act.loading");
    }
    chart.update({
      model, pins: chartDetails ? pins : pins.slice(0, 3), status, t, view: chartView, nowUtcMs, heartbeat: state.heartbeat,
      dataKey: `${category}:${rangeMinutes}:${selectedActivity?.receivedAtUtc ?? 0}:${state.records.length}`, message,
      rangeMinutes, details: chartDetails,
    });

    // The graph counts the complete minute; the drill-down names the available
    // journal records explicitly, so a retained graph never implies a full log.
    built.minuteSlot.hidden = selectedMinute === null;
    if (selectedMinute) {
      const minuteRecords = state.records.filter((record) => record.at?.utc_ms >= selectedMinute.from && record.at.utc_ms < selectedMinute.to
        && (category === "all" || appCategory(record.body?.app) === category));
      const minuteKey = [t.locale, selectedMinute.from, category, ...minuteRecords.map((record) => record.seq)].join(":");
      renderIfChanged(built.minuteSlot, minuteKey, () => {
        const minuteFeed = h("div", { class: "overview-minute__feed" });
        const context = { nowUtcMs, processName: derived.resolver, scanEventsOff: scanEventsOffResolver(state.records, state.heartbeat) };
        renderFeed(minuteFeed, { nowUtcMs, loaded: true,
          rows: minuteRecords.slice(0, 6).map((record) => { const described = describeRecord(record, t, context); return {
            seq: record.seq, seqs: [record.seq], record, described, span: described.span, count: 1, pin: null,
          }; }), onOpen: (seq, count) => app.openRecord(seq, count), onHover: () => {} }, t);
        for (const item of minuteFeed.querySelectorAll(".ev[id]")) item.id = `minute-${item.id}`;
        return [h("header", { class: "overview-minute__head" },
          h("h3", { tabindex: "-1", dataset: { focusKey: "minute-title" } }, fmtClockRange(selectedMinute.from, selectedMinute.to)),
          h("button", { type: "button", class: "btn btn--quiet", dataset: { focusKey: "minute-close" }, on: { click: () => {
            selectedMinute = null; if (last) update(last);
            const target = chartView === "chart" ? built.actHost.querySelector(".act__plot") : container.querySelector('[data-focus-key="actview:table"]');
            target?.focus({ preventScroll: true });
          } } }, t("action.close"))),
        h("p", { class: "overview-minute__note" }, t(minuteRecords.length ? "overview.minute.available" : "overview.minute.empty", { n: minuteRecords.length }),
          minuteRecords.length > 6 ? ` ${t("overview.minute.more")}` : null),
        minuteRecords.length ? minuteFeed : null,
        h("a", { class: "more overview-minute__history", href: "#/history" }, t("overview.feed.all"), icon("arrow", { size: 14 }))];
      });
    }

    // ---- feed
    renderFeed(built.feedSlot, {
      rows: derived.feed, nowUtcMs, loaded: loads.events === "done" || state.records.length > 0,
      onOpen: (seq, count) => app.openRecord(seq, count),
      onHover: (seq) => light(seq),
    }, t);
    if (lit !== null) lightFeedRow(built.feedSlot, lit);

    // ---- foot: what the feed is, and how old it is when the status is not fresh
    const staleNote = !status.fresh && typeof status.ageMs === "number" && state.records.length > 0
      ? t("overview.feed.stale", { time: fmtClock(nowUtcMs - status.ageMs) })
      : null;
    const footKey = `${t.locale}|${staleNote}`;
    if (built.feedFoot.__key !== footKey) {
      built.feedFoot.__key = footKey;
      mount(built.feedFoot,
        h("span", null, t("overview.feed.foot")),
        staleNote ? h("span", { class: "feed__stale s-unknown" }, parts([staleNote])) : null);
    }
  }

  return {
    update,
    destroy() {
      chart?.destroy();
      chart = null;
      built = null;
      mount(container);
    },
  };
}

/** The common view factory name used by the router (main.js). */
export const createView = createOverview;
