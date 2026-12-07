// RADAR-13 · view 01 «Обзор».
//
// Top band: the two answers that are never merged into one score (citron:
// what happened in the last 60 minutes; cobalt: how we observe right now) and
// the numbered list of observation sources. Below: the activity of the hour
// (chart with lanes, gap bands, coverage track, pins and "now", or the same
// numbers as a table) and the feed of significant events. Pins tie the chart
// to the feed in both directions: hover or focus lights the partner, a click
// on a pin moves to its row.
//
// The right column under the sources stays paper on purpose: the prompt cards
// float there, and the layout does not jump when a question arrives.
//
//   const view = createOverview(container, app);
//   view.update({ state, status, nowUtcMs, t, loads });
//   view.destroy();

import { h, mount, parts } from "../dom.js";
import { preferences } from "../preferences.js";
import { appCategory } from "../app-groups.js";
import { categoryFilter } from "../components/app-groups.js";
import { activityWindow, buildActivityModel, serviceTimeline } from "../activity.js";
import { selectActivityWindow } from "../chart-series.js";
import { attentionSummary, buildFeed, WINDOW_MS } from "../feed.js";
import { fmtClock } from "../format.js";
import { coverageSummary, processNameResolver, scanEventsOffResolver, sourceRows } from "../store.js";
import { renderAnswers } from "../components/answers.js";
import { createActivityChart } from "../components/chart.js";
import { focusFeedRow, lightFeedRow, renderFeed } from "../components/feedlist.js";
import { icon } from "../components/marks.js";
import { segmented } from "../components/segmented.js";
import { renderSources } from "../components/sources.js";

const FEED_LIMIT = 8;

/**
 * @param {HTMLElement} container
 * @param {{ store: object, openRecord: (seq: number, count: number) => void }} app
 */
export function createOverview(container, app) {
  let chartView = "chart";
  let rangeMinutes = preferences().graphMinutes;
  let chartDetails = preferences().graphDetails;
  let category = "all";
  let categoryLoad = { key: null, state: "idle" };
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
    const whatSlot = h("div", { class: "ov__slot" });
    const howSlot = h("div", { class: "ov__slot" });
    const srcSlot = h("section", { class: "srcs", "aria-labelledby": "srcs-title" });
    const actHost = h("div", { class: "ov__act" });
    const groupSlot = h("div");
    const feedSlot = h("div", { class: "ov__feed" });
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
      h("div", { class: "ov__top" }, whatSlot, howSlot, srcSlot),
      h("div", { class: "ov__main" },
        h("section", { class: "block ov__block", "aria-labelledby": "act-title" },
          h("header", { class: "block__head" },
            h("span", { class: "kicker block__tag" }, t("overview.act.tag")),
            h("h2", { class: "block__title", id: "act-title" }, t("overview.act.title"),
              rangeLabel),
            h("div", { class: "block__aside" }, detailsButton, switcher)),
          h("div", { class: "ov__chart-tools" }, groupSlot, rangeSlot), actHost),
        h("section", { class: "block ov__block", "aria-labelledby": "feed-title" },
          h("header", { class: "block__head" },
            h("span", { class: "kicker block__tag" }, t("overview.feed.tag")),
            h("h2", { class: "block__title", id: "feed-title" }, t("overview.feed.title"),
              h("span", { class: "block__sub" }, t("overview.feed.sub"))),
            h("div", { class: "block__aside" },
              h("a", { class: "more", href: "#/history", dataset: { focusKey: "feed-all" } }, t("overview.feed.all"), icon("arrow", { size: 14 })))),
          feedSlot, feedFoot)));

    chart = createActivityChart(actHost, {
      onPin: (seq) => {
        if (built && focusFeedRow(built.feedSlot, seq)) light(seq);
      },
      onPinHover: (seq) => light(seq),
    });
    built = { locale: t.locale, whatSlot, howSlot, srcSlot, groupSlot, rangeSlot, rangeLabel, detailsButton, actHost, feedSlot, feedFoot };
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
    const rows = sourceRows(state, status);
    // the journal's first record, when the hour began before it (model v5): no hatch there, so the note says it
    const journalStart = serviceTimeline(state.activity).journalStartUtcMs;
    renderAnswers(built.whatSlot, built.howSlot, {
      status, nowUtcMs, windowFromUtcMs: derived.windowFrom, attention: derived.attention, coverage: coverageSummary(state, status),
      // incidents that wait for the per-minute prompt budget (model v5); said only while fresh
      digestPending: state.serviceStatus?.digestPending ?? 0,
      journalStartUtcMs: journalStart !== null && journalStart > derived.windowFrom && journalStart <= nowUtcMs ? journalStart : null,
    }, t);
    renderSources(built.srcSlot, { status, nowUtcMs, heartbeat: state.heartbeat, rows }, t);

    // ---- activity
    built.rangeLabel.textContent = t("overview.act.window", { minutes: rangeMinutes });
    built.detailsButton.setAttribute("aria-pressed", String(chartDetails));
    if (built.groupSlot.dataset.value !== category) {
      built.groupSlot.dataset.value = category;
      mount(built.groupSlot, categoryFilter({ value: category, t, id: "chart-group", onChange: (value) => {
        category = value;
        if (last) update({ ...last, state: app.store.getState() });
      } }));
    }
    for (const name of [...built.actHost.classList]) if (name.startsWith("cat--")) built.actHost.classList.remove(name);
    if (category !== "all") built.actHost.classList.add(`cat--${category}`);
    if (category !== "all" && state.link.state === "connected") {
      const key = [category, Math.floor(nowUtcMs / 60_000), state.heartbeat?.boot, state.heartbeat?.generation, state.linkEpoch].join(":");
      if (categoryLoad.key !== key) {
        categoryLoad = { key, state: "loading" };
        app.client.request({ type: "get_activity", ...activityWindow(nowUtcMs), category }).then(() => {
          if (categoryLoad.key === key) categoryLoad.state = "done";
        }, () => { if (categoryLoad.key === key) categoryLoad.state = "failed"; }).finally(() => {
          if (last && built) update({ ...last, state: app.store.getState() });
        });
      }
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
      model, pins, status, t, view: chartView, nowUtcMs, heartbeat: state.heartbeat,
      dataKey: `${category}:${rangeMinutes}:${selectedActivity?.receivedAtUtc ?? 0}:${state.records.length}`, message,
      rangeMinutes, details: chartDetails,
    });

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
