// RADAR-13 · the activity chart of the Overview: the last 60 minutes.
//
// Form (chosen before any colour): one measure over time in equal buckets ->
// thin single-series columns on one axis, in one hue (cobalt = "how we
// observe"). Under the columns the same minutes are split into one lane per
// observed capability (a heat strip in one hue, light to dark), and under the
// lanes runs the coverage track.
//
// HONESTY RULE (e): an interval without observation is a gap, not silence.
// A bucket that overlaps a coverage gap is hatched across the columns, on the
// lanes it affects and on the coverage track; its zero is never drawn as a
// quiet zero. The hatch is the only pattern of the system and means only that.
// Its colour says whether that is a problem: red where a source did not
// observe, a lighter red where it observed incompletely for a problem (events
// lost, a failure, a reason not known), grey where it did not confirm it
// works, cobalt where a setting narrowed what it sees (a quiet partial,
// partial.js) and where the service was stopped on purpose (a clean stop).
// The time before the journal's first record is not hatched at all: nothing
// was recorded and nothing promised; a neutral dashed marker says where the
// journal begins, and its zero is still not a quiet zero (activity.js).
//
// Reading the data: hover shows a crosshair band and a light tooltip with
// every lane; the same works from the keyboard (focus the plot, then the
// arrow keys, Home, End, Escape) with a polite live readout; the «Таблица»
// switch shows the same numbers as a table.
//
// Numbered pins tie moments of the chart to rows of the feed below.
//
//   const chart = createActivityChart(host, { onPin(seq), onPinHover(seq|null) });
//   chart.update({ model, pins, status, t, view, nowUtcMs, heartbeat, dataKey, message });

import { h, mount, s } from "../dom.js";
import { areaPath, curvePath, observedRuns } from "../chart-series.js";
import { isQuietZero, lastCompleteIndex, niceMax, spreadPins, worseGap } from "../activity.js";
import { fmtClock, fmtClockRange, fmtInt } from "../format.js";
import { ENFORCEMENTS, enforcementOf } from "../model.js";
import { sourceName, sourceReasonLabel } from "../sentences.js";
import { icon, mark } from "./marks.js";
import { loadingState } from "./states.js";
import { table } from "./table.js";
import { hideTip, showTip } from "./tooltip.js";

const BARS_H = 244;
const RAIL_H = 32;          // pin rail above the columns
const LANE_H = 12;
const LANE_PITCH = 18;
const COVER_H = 6;
const INBOUND_SEP = 14;     // space above the inbound-drops lane, with a hairline in it
const PIN = 20;

// Fit the coordinate system to a short work area; text keeps its font size.
function plotHeight() {
  const style = getComputedStyle(document.body);
  const header = parseFloat(style.getPropertyValue("--mast-h")) || 68;
  const footer = parseFloat(style.getPropertyValue("--demo-h")) || 0;
  const queue = 46;
  const svgChrome = RAIL_H + 4 + 15 + COVER_H + 17 + 8;
  return Math.max(80, Math.min(BARS_H, window.innerHeight - header - footer - queue - svgChrome - 14));
}

function plain(part) {
  return typeof part === "string" ? part : part.code ?? part.ext ?? "";
}

function capitalize(text, locale) {
  return text.length > 0 ? text[0].toLocaleUpperCase(locale) + text.slice(1) : text;
}

function laneLabel(capability, t) {
  const key = `cap.short.${capability}`;
  return t.has(key) ? capitalize(t(key), t.locale) : capability;
}

/** The hatch of a table cell: the same as the chart draws for that stretch ("before": a plain cell). */
function hatchClass(gap) {
  return gap === "hard" || gap === "partial" || gap === "soft" || gap === "narrowed" || gap === "stopped" || gap === "before" ? `is-${gap}` : null;
}

/**
 * The fill class of a gap run: the hatch of its kind (`over`: the lines alone, laid over cells). The
 * time before the journal is not hatched: a plain fill that hides the lane, and nothing laid over.
 */
function gapFill(kind, over = false) {
  if (kind === "before") return over ? null : "c-before";
  const name = kind === "hard" || kind === "partial" || kind === "narrowed" || kind === "stopped" ? kind : "soft";
  return over ? `c-gap-over--${name}` : `c-gap--${name}`;
}

/** A count that was not observed at all: shown as «—», never as a zero. */
const unobservedZero = (gap, count) => (gap === "hard" || gap === "stopped" || gap === "before") && count === 0;

/**
 * The words of a lane cell in a gap: «не наблюдали», «неполно», «не подтверждено», «сужено настройкой»,
 * «служба остановлена» or «журнал ещё не вёлся».
 */
function laneGapWord(gap, t) {
  if (gap === "hard") return t("overview.act.tip.lane.hard");
  if (gap === "narrowed") return t("overview.act.tip.lane.narrowed");
  if (gap === "stopped") return t("overview.act.tip.lane.stopped");
  if (gap === "before") return t("overview.act.tip.lane.before");
  if (gap === "partial") return t("overview.act.tip.lane.incomplete");
  return t("overview.act.tip.lane.unconfirmed");
}

/**
 * «служба RADAR-13»: a name inside a sentence starts small and the rest of it keeps its case; a name
 * that starts with an abbreviation («RADAR-13 service», «WTS») is left as it is.
 */
function lowerFirst(text, locale) {
  if (text.length === 0 || (text.length > 1 && text[1] !== text[1].toLocaleLowerCase(locale))) return text;
  return text[0].toLocaleLowerCase(locale) + text.slice(1);
}

/**
 * The sources whose gaps touch a minute: those of the capability lanes and those of the
 * inbound-drops lane (wfp_inbound feeds no capability lane, but its lane is in the chart).
 */
function minuteGapSources(model, bucket) {
  const out = [...bucket.gapSources];
  for (const item of model.inbound?.gapSources?.[bucket.index] ?? []) {
    if (!out.some((other) => other.source === item.source && other.state === item.state && other.kind === item.kind
      && (other.stop ?? null) === (item.stop ?? null))) out.push(item);
  }
  return out;
}

/** An entry for the time the service itself explains: before the journal or a downtime (activity.js). */
const isServiceTime = (item) => item.source === "service" && item.state === "unavailable";

/** The worst gap of a minute over everything the chart draws: the column, the lanes and the inbound lane. */
function minuteGap(model, bucket) {
  return worseGap(bucket.gap ?? null, model.inbound?.gaps?.[bucket.index] ?? null);
}

/** Whether any minute of the chart has a gap, the inbound lane included. */
/** Whether the chart hatches anything: the time before the journal (model v5) is no gap and is not hatched. */
function chartHasGap(model) {
  const hatched = (gap) => typeof gap === "string" && gap !== "before";
  return model.buckets.some((bucket) => hatched(bucket.gap)) || (model.inbound?.gaps ?? []).some(hatched);
}

/**
 * The names of the sources whose gap of this kind (hard, partial, soft, narrowed) touches the minute.
 * The time the service itself explains is said by `serviceNotes`, not as a list of sources.
 */
function gapList(model, bucket, kind, t) {
  const names = [];
  for (const item of minuteGapSources(model, bucket)) {
    if ((item.kind ?? "hard") !== kind || isServiceTime(item)) continue;
    const name = lowerFirst(plain(sourceName(item.source, t)), t.locale);
    if (!names.includes(name)) names.push(name);
  }
  return names.join(", ");
}

/**
 * The sentences of the time the service explains in a minute: [kind, text]. Before the journal: where it
 * begins. A downtime: from when to when the service did not run, and why; a clean stop says «была
 * остановлена» (the quiet hatch), any other end «не работала» (the problem hatch). `short`: the words of
 * a table cell, which every minute of the stretch repeats (the readout and the live region say it whole).
 */
function serviceNotes(model, bucket, t, short = false) {
  const out = [];
  const clock = (utcMs) => fmtClock(utcMs, { seconds: false });
  const base = short ? "overview.act.table.svc" : "overview.act.svc";
  for (const item of minuteGapSources(model, bucket)) {
    if (!isServiceTime(item)) continue;
    if (item.kind === "before") {
      const start = (model.service?.spans ?? []).find((span) => span.kind === "before")?.toUtcMs ?? bucket.toUtcMs;
      out.push(["before", t(`${base}.before`, { time: clock(start) })]);
      continue;
    }
    const stop = item.stop;
    if (!stop) continue;
    const reason = stop.reason === null ? null : sourceReasonLabel(stop.reason, t) ?? stop.reason;
    const key = item.kind === "stopped" ? `${base}.stopped` : `${base}.down`;
    const range = { from: clock(stop.fromUtcMs), to: clock(stop.toUtcMs) };
    out.push([item.kind, reason === null ? t(`${key}.noreason`, range) : t(key, { ...range, reason })]);
  }
  return out;
}

/** Level of a lane cell: one hue, three steps. */
function cellLevel(count) {
  if (count >= 10) return 3;
  if (count >= 3) return 2;
  return 1;
}

/** Level of an inbound-drops cell: packets, not records, so the steps are wider. */
function inboundLevel(drops) {
  if (drops >= 20) return 3;
  if (drops >= 5) return 2;
  return 1;
}

/**
 * Words for one minute of the inbound lane: the count, a gap, "not loaded", or — for the
 * minute that is still running — no number at all: its InboundSummary is written when the
 * minute ends, so a zero there would claim a quiet the service has not counted yet.
 */
function inboundCell(model, bucket, t) {
  const value = model.inbound.counts[bucket.index];
  const gap = model.inbound.gaps[bucket.index];
  if (gap === "before") return { value: "—", note: laneGapWord(gap, t) };
  if (value === null) return { value: "—", note: t("overview.act.inbound.unloaded") };
  if (bucket.current && value === 0) return { value: "—", note: t("overview.act.inbound.running") };
  if (unobservedZero(gap, value)) return { value: "—", note: laneGapWord(gap, t) };
  return { value: fmtInt(value, t.locale), note: gap ? laneGapWord(gap, t) : null };
}

/** The gap sentences of a minute, worst first: [kind, text]; the service's own time first of all. */
function gapNotes(model, bucket, t, prefix) {
  const out = serviceNotes(model, bucket, t, prefix === "overview.act.table");
  for (const kind of ["hard", "partial", "soft", "narrowed"]) {
    const list = gapList(model, bucket, kind, t);
    if (list) out.push([kind, t(`${prefix}.${kind}`, { list })]);
  }
  return out;
}

/** Text of one bucket for the live region and the table. */
function bucketSummary(model, bucket, t) {
  const range = fmtClockRange(bucket.fromUtcMs, bucket.toUtcMs);
  if (bucket.future) return `${range}. ${t("overview.act.tip.future")}`;
  const partsOut = [`${range}.`];
  const perLane = model.lanes.filter((lane) => bucket.counts[lane] > 0)
    .map((lane) => `${laneLabel(lane, t).toLocaleLowerCase(t.locale)} ${fmtInt(bucket.counts[lane], t.locale)}`);
  partsOut.push(bucket.total === 0
    ? `${capitalize(t("overview.act.tip.zero"), t.locale)}.`
    : `${capitalize(t("overview.act.tip.total", { n: bucket.total }), t.locale)}${perLane.length > 0 ? `: ${perLane.join(", ")}` : ""}.`);
  for (const [, text] of gapNotes(model, bucket, t, "overview.act.tip")) partsOut.push(text);
  if (bucket.attention > 0) partsOut.push(`${capitalize(t("overview.act.tip.attention", { n: bucket.attention }), t.locale)}.`);
  if (bucket.current) partsOut.push(t("overview.act.tip.open"));
  return partsOut.join(" ");
}

function tipContent(model, bucket, t) {
  const rows = [];
  for (const lane of model.lanes) {
    const gap = bucket.laneGaps[lane] ?? null;
    const count = bucket.counts[lane] ?? 0;
    const label = laneLabel(lane, t);
    if (bucket.future) continue;
    if (unobservedZero(gap, count)) rows.push(h("dt", null, "—"), h("dd", null, `${label} · ${laneGapWord(gap, t)}`));
    else if (gap) rows.push(h("dt", null, fmtInt(count, t.locale)), h("dd", null, `${label} · ${laneGapWord(gap, t)}`));
    else rows.push(h("dt", null, fmtInt(count, t.locale)), h("dd", null, label));
  }
  if (model.inbound && !bucket.future) {
    const cell = inboundCell(model, bucket, t);
    rows.push(h("dt", null, cell.value), h("dd", null, `${t("overview.act.inbound")} · ${cell.note ?? t("overview.act.inbound.note")}`));
  }
  const notes = [];
  // the mark of each gap kind: the problem square, the partial square in the problem colour, the unknown
  // mark (grey), the narrowed ring (cobalt) — also for a clean stop; before the journal: no mark at all
  const noteLook = {
    hard: ["s-problem", "problem"], partial: ["s-problem", "partial"], soft: ["s-unknown", "unknown"], narrowed: ["s-narrowed", "narrowed"],
    stopped: ["s-narrowed", "narrowed"], before: [null, null],
  };
  for (const [kind, text] of gapNotes(model, bucket, t, "overview.act.tip")) {
    const [cls, markName] = noteLook[kind] ?? noteLook.hard;
    notes.push(h("p", { class: ["tip__note", cls] }, markName ? mark(markName, { size: 14 }) : null, h("span", null, text)));
  }
  if (bucket.attention > 0) {
    notes.push(h("p", { class: "tip__note s-attention" }, mark("attention", { size: 14 }),
      h("span", null, capitalize(t("overview.act.tip.attention", { n: bucket.attention }), t.locale))));
  }
  if (bucket.current) notes.push(h("p", { class: "tip__note" }, h("span", null, t("overview.act.tip.open"))));
  if (bucket.future) notes.push(h("p", { class: "tip__note" }, h("span", null, t("overview.act.tip.future"))));
  return h("div", null,
    h("div", { class: "tip__head" },
      h("b", null, fmtClockRange(bucket.fromUtcMs, bucket.toUtcMs)),
      bucket.future ? null : h("span", { class: "tok" }, bucket.total === 0
        ? (unobservedZero(bucket.gap, 0) ? "—" : t("overview.act.tip.zero"))
        : t("overview.act.tip.total", { n: bucket.total }))),
    rows.length > 0 ? h("dl", { class: "tip__rows" }, rows) : null,
    notes);
}

/** A column with a rounded top (radius up to 4 px) and a square base standing on `bottom`. */
export function columnPath(x, top, width, bottom) {
  const r = Math.max(0, Math.min(4, width / 2, bottom - top));
  return `M${x} ${bottom}V${top + r}A${r} ${r} 0 0 1 ${x + r} ${top}H${x + width - r}A${r} ${r} 0 0 1 ${x + width} ${top + r}V${bottom}Z`;
}

/** Merges consecutive buckets that satisfy `pick` into runs: [{ from, to, value }]. */
function runs(buckets, pick) {
  const out = [];
  let current = null;
  for (const bucket of buckets) {
    const value = pick(bucket);
    if (value && current && current.value === value && current.to === bucket.index - 1) current.to = bucket.index;
    else if (value) {
      current = { from: bucket.index, to: bucket.index, value };
      out.push(current);
    } else current = null;
  }
  return out;
}

/**
 * @param {HTMLElement} host
 * @param {{ onPin?: (seq: number) => void, onPinHover?: (seq: number|null) => void }} [handlers]
 */
export function createActivityChart(host, handlers = {}) {
  const legend = h("div", { class: "act__legend" });
  const plot = h("div", { class: "act__plot", tabindex: "0", role: "group" });
  const tableSlot = h("div", { class: "act__tablewrap", hidden: true });
  const foot = h("div", { class: "act__foot monitor-chips" });
  const live = h("div", { class: "sr", "aria-live": "polite", "aria-atomic": "true" });
  host.classList.add("act");
  mount(host, legend, plot, tableSlot, foot, live);

  let props = null;
  let signature = "";
  let geometry = null;
  let active = -1;
  let band = null;
  let byKeyboard = false;
  let pinEls = new Map();

  const resize = () => { if (props) draw(false); };
  const observer = typeof ResizeObserver === "function" ? new ResizeObserver(resize) : null;
  observer?.observe(host);
  window.addEventListener("resize", resize);

  function clearActive() {
    active = -1;
    if (band) band.setAttribute("visibility", "hidden");
    hideTip();
  }

  function setActive(index, pointer) {
    if (!props?.model || !geometry) return;
    const model = props.model;
    const clamped = Math.max(0, Math.min(model.buckets.length - 1, index));
    const bucket = model.buckets[clamped];
    active = clamped;
    if (band) {
      band.setAttribute("x", String(geometry.x(clamped)));
      band.setAttribute("visibility", "visible");
    }
    const content = tipContent(model, bucket, props.t);
    if (pointer) showTip(content, pointer);
    else {
      const rect = plot.getBoundingClientRect();
      showTip(content, { x: rect.left + geometry.x(clamped) + geometry.slot, y: rect.top + geometry.barsTop + 24 });
      live.textContent = bucketSummary(model, bucket, props.t);
    }
  }

  plot.addEventListener("keydown", (event) => {
    if (event.target !== plot || event.defaultPrevented) return;
    if (!props?.model || props.view !== "chart") return;
    const count = props.model.buckets.length;
    const start = active >= 0 ? active : Math.max(0, lastCompleteIndex(props.model));
    let next = null;
    if (event.key === "ArrowLeft") next = active < 0 ? start : start - 1;
    else if (event.key === "ArrowRight") next = active < 0 ? start : start + 1;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = count - 1;
    else if (event.key === "Enter" && active >= 0) {
      event.preventDefault();
      const bucket = props.model.buckets[active];
      if (!bucket.future) handlers.onMinute?.(bucket);
      return;
    }
    else if (event.key === "Escape") {
      clearActive();
      return;
    }
    if (next === null) return;
    event.preventDefault();
    byKeyboard = true;
    setActive(next, null);
  });
  plot.addEventListener("blur", () => {
    if (byKeyboard) clearActive();
    byKeyboard = false;
  });

  function drawLegend() {
    const { t, status, model, nowUtcMs } = props;
    const items = [
      h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--bar" }), t("overview.act.key.bar")),
      h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--attention" }), t("overview.act.key.attention")),
    ];
    // the lane of inbound drops hatches on its own (model v4): its gaps need the key too
    const inboundGaps = model?.inbound?.gaps ?? [];
    if (model?.anyGap || inboundGaps.some(Boolean)) {
      if (model.buckets.some((bucket) => bucket.gap === "hard") || inboundGaps.includes("hard")) {
        items.push(h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--hard" }), t("overview.act.key.hard")));
      }
      // a problem partial (red, lighter) and an unconfirmed stretch (grey) have keys of their own
      if (model.buckets.some((bucket) => bucket.gap === "partial" || Object.values(bucket.laneGaps).includes("partial")) || inboundGaps.includes("partial")) {
        items.push(h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--partial" }), t("overview.act.key.partial")));
      }
      if (model.buckets.some((bucket) => bucket.gap === "soft" || Object.values(bucket.laneGaps).includes("soft")) || inboundGaps.includes("soft")) {
        items.push(h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--soft" }), t("overview.act.key.soft")));
      }
      if (model.buckets.some((bucket) => bucket.gap === "narrowed" || Object.values(bucket.laneGaps).includes("narrowed")) || inboundGaps.includes("narrowed")) {
        items.push(h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--narrowed" }), t("overview.act.key.narrowed")));
      }
      // the service stopped on purpose: the same quiet hatch, its own words
      if (model.buckets.some((bucket) => bucket.gap === "stopped")) {
        items.push(h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--narrowed" }), t("overview.act.key.stopped")));
      }
    }
    if (!props.details && items.length > 2) {
      const coverageKeys = items.splice(2);
      items.push(h("details", { class: "act__coverage-key" },
        h("summary", null, h("i", { class: "act__sw act__sw--soft" }), t("overview.act.key.coverage")),
        h("div", { class: "act__coverage-items" }, coverageKeys)));
    }
    if (props.details && props.pins.length > 0) items.push(h("span", { class: "act__key" }, h("span", { class: "pin", "aria-hidden": "true" }, "1"), t("overview.act.key.pin")));
    if (!status.fresh && typeof status.ageMs === "number") {
      items.push(h("span", { class: "act__key s-unknown" }, mark("unknown", { size: 14 }), t("overview.act.silent", { time: fmtClock(nowUtcMs - status.ageMs) })));
    }
    // The two numbers of the hour, at the end of the legend line.
    if (model) {
      const total = t("overview.act.total.window", { n: model.sum, minutes: props.rangeMinutes ?? 60 });
      items.push(h("span", { class: "act__sum" }, model.max > 0 && model.peakIndex >= 0
        ? t("overview.act.sum", { total, peak: t("overview.act.peak", { n: model.max, time: fmtClock(model.buckets[model.peakIndex].fromUtcMs, { seconds: false }) }) })
        : total));
    }
    mount(legend, items);
  }

  function drawFoot() {
    const { t, status, heartbeat } = props;
    if (!props.details || !status.fresh || !heartbeat) {
      mount(foot);
      foot.hidden = true;
      return;
    }
    const groups = [
      ["clipboard", "clip", ["clip.read", "clip.write"]],
      ["keyboard", "kbd", ["kbd.hook", "kbd.raw", "kbd.poll"]],
      ["net", "net", ["net"]],
      ["remote", "remote", ["remote"]],
    ].map(([glyph, family, caps]) => {
      const modes = caps.map(capability => enforcementOf(heartbeat, capability));
      const mode = ENFORCEMENTS[Math.min(...modes.map(value => ENFORCEMENTS.indexOf(value)))];
      return h("span", { class: "monitor-chip" }, icon(glyph, { size: 18 }),
        h("b", null, t(`cap.short.${family}`)), t(`enf.${mode}`));
    });
    foot.hidden = false;
    mount(foot, groups);
  }

  function drawTable() {
    const { t, model } = props;
    const rows = model.buckets.filter((bucket) => !bucket.future).reverse();
    mount(tableSlot, table({
      caption: t("overview.act.table.caption"), tight: true, pageSize: 60,
      // Whether the minute was observed comes right after the minute: a count means little without it.
      // Then the two numbers of the minute (all events, those that need attention), then one column per
      // lane: in a narrow window only the lanes scroll out of view. A cell is hatched only where that
      // count was not observed, with the hatch of the chart (red: not observed, lighter red: incompletely for a
      // problem, grey: not confirmed,
      // cobalt: narrowed by a setting).
      columns: [
        { key: "minute", label: t("overview.act.table.minute"), head: true, render: (bucket) => h("time", null, fmtClock(bucket.fromUtcMs, { seconds: false })) },
        {
          key: "coverage", label: t("overview.act.table.coverage"), className: "tbl__note",
          render: (bucket) => {
            const out = gapNotes(model, bucket, t, "overview.act.table").map(([, text]) => text);
            if (bucket.current) out.push(t("overview.act.table.open"));
            return out.length > 0 ? out.join("; ") : t("overview.act.table.full");
          },
        },
        {
          key: "total", label: t("overview.act.table.total"), num: true, cellClass: (bucket) => hatchClass(bucket.gap),
          // the service stopped, or the journal not yet begun: every lane unobserved, so no total at all
          render: (bucket) => h("span", null, (bucket.gap === "stopped" || bucket.gap === "before") && bucket.total === 0 ? "—" : fmtInt(bucket.total, t.locale)),
        },
        { key: "attention", label: t("overview.act.table.attention"), num: true, className: "tbl__key", render: (bucket) => fmtInt(bucket.attention, t.locale) },
        ...model.lanes.map((lane) => ({
          key: lane, label: laneLabel(lane, t), num: true, cellClass: (bucket) => hatchClass(bucket.laneGaps[lane]),
          render: (bucket) => h("span", null, unobservedZero(bucket.laneGaps[lane], bucket.counts[lane]) ? "—" : fmtInt(bucket.counts[lane], t.locale)),
        })),
        ...(model.inbound ? [{
          key: "inbound", label: t("overview.act.inbound"), num: true, cellClass: (bucket) => hatchClass(model.inbound.gaps[bucket.index]),
          render: (bucket) => h("span", null, inboundCell(model, bucket, t).value),
        }] : []),
      ],
      rows,
    }));
  }

  function drawSvg() {
    const { t, model, status, nowUtcMs } = props;
    const style = getComputedStyle(host);
    const gutter = parseFloat(style.getPropertyValue("--gutter-w")) || 104;
    const width = Math.max(320, Math.floor(host.clientWidth));
    const narrow = width < 760;
    const labelW = props.details ? (narrow ? 126 : 150) : 28;
    const padRight = narrow ? 12 : 20;
    const plotL = gutter;
    const plotR = width - labelW - padRight;
    const count = model.buckets.length;
    const slot = (plotR - plotL) / count;
    const barW = Math.max(2, Math.min(24, Math.floor(slot) - 2));
    const barsTop = RAIL_H + 4;
    const barsH = plotHeight();
    const barsBottom = barsTop + barsH;
    const lanesTop = barsBottom + 16;
    const lanesBottom = lanesTop + model.lanes.length * LANE_PITCH - (LANE_PITCH - LANE_H);
    // the inbound lane stands apart from the capability lanes: it is not part of the column totals
    const inboundTop = lanesBottom + INBOUND_SEP;
    const coverTop = props.details ? (model.inbound ? inboundTop + LANE_H : lanesBottom) + 12 : barsBottom + 15;
    const axisY = coverTop + COVER_H + 17;
    const height = axisY + 8;
    const x = (index) => plotL + index * slot;
    const barX = (index) => Math.round(x(index) + (slot - barW) / 2);
    const xOfTime = (utcMs) => plotL + ((utcMs - model.fromUtcMs) / model.bucketMs) * slot;
    const yMax = niceMax(model.max);
    const y = (value) => barsBottom - (value / yMax) * barsH;
    geometry = { x, slot, barsTop, plotL, plotR, count };

    const svg = s("svg", { class: "act__svg", width, height, viewBox: `0 0 ${width} ${height}`, role: "img", "aria-hidden": "true", focusable: "false" });
    const defs = s("defs", null);
    for (const name of ["activity", "attention"]) defs.append(s("linearGradient", { id: `r13-area-${name}`, x1: "0", y1: "0", x2: "0", y2: "1" },
      s("stop", { offset: "0%", class: `c-gradient-${name} c-gradient-top` }),
      s("stop", { offset: "100%", class: `c-gradient-${name} c-gradient-bottom` })));

    // gap bands behind the columns; none before the journal (nothing was promised there)
    const bands = s("g", null);
    for (const run of runs(model.buckets, (bucket) => (bucket.gap === "before" ? null : bucket.gap))) {
      bands.append(s("rect", {
        class: gapFill(run.value),
        x: x(run.from), y: barsTop, width: x(run.to + 1) - x(run.from), height: barsH,
      }));
    }

    // value axis: three solid hairlines, labels in the hanging column
    const axis = s("g", null);
    for (const value of [yMax, yMax / 2]) {
      axis.append(
        s("line", { class: "c-grid", x1: plotL, x2: plotR, y1: Math.round(y(value)) + 0.5, y2: Math.round(y(value)) + 0.5 }),
        s("text", { class: "c-tick c-tick--y", x: plotL - 10, y: Math.round(y(value)) + 4 }, fmtInt(value, t.locale)));
    }
    axis.append(s("text", { class: "c-tick c-tick--y", x: plotL - 10, y: barsBottom + 4 }, "0"));

    // columns: a 4 px rounded data end, a square base on the axis
    const bars = s("g", { class: "c-series" });
    for (const run of observedRuns(model.buckets)) {
      for (const [field, name] of [["total", "activity"], ["attention", "attention"]]) {
        if (!run.some((bucket) => bucket[field] > 0)) continue;
        const points = run.map((bucket) => ({ x: x(bucket.index) + slot / 2, y: y(bucket[field]) }));
        if (points.length > 1) bars.append(
          s("path", { class: `c-area c-area--${name}`, d: areaPath(points, barsBottom), fill: `url(#r13-area-${name})` }),
          s("path", { class: `c-curve c-curve--${name}`, d: curvePath(points) }));
        else bars.append(s("circle", { class: `c-sample c-sample--${name}`, cx: points[0].x, cy: points[0].y, r: 3.5 }));
      }
    }
    for (const bucket of model.buckets) {
      if (bucket.future || bucket.total === 0) continue;
      if (!bucket.gap || bucket.gap === "partial" || bucket.gap === "narrowed") continue;
      const top = Math.min(Math.round(y(bucket.total)), barsBottom - 2);
      const inset = bucket.current ? 0.75 : 0;
      bars.append(s("path", {
        class: bucket.current ? "c-bar c-bar--open" : "c-bar",
        d: columnPath(barX(bucket.index) + inset, top + inset, barW - 2 * inset, barsBottom),
      }));
    }
    const base = s("line", { class: "c-base", x1: plotL, x2: plotR, y1: barsBottom + 0.5, y2: barsBottom + 0.5 });

    // lanes
    const lanes = s("g", null);
    // The hatch lines again, over the cells of a gap run: an opaque cell must not hide that its minute was not fully observed.
    const hatchOver = (layer, gapRuns, top) => {
      for (const run of gapRuns) {
        if (gapFill(run.value, true) === null) continue;
        layer.append(s("rect", {
          class: gapFill(run.value, true),
          x: x(run.from), y: top, width: x(run.to + 1) - x(run.from), height: LANE_H,
        }));
      }
    };
    model.lanes.forEach((lane, laneIndex) => {
      const top = lanesTop + laneIndex * LANE_PITCH;
      lanes.append(s("rect", { class: "c-lane", x: plotL, y: top, width: plotR - plotL, height: LANE_H }));
      for (const run of runs(model.buckets, (bucket) => bucket.laneGaps[lane] ?? null)) {
        lanes.append(s("rect", {
          class: gapFill(run.value),
          x: x(run.from), y: top, width: x(run.to + 1) - x(run.from), height: LANE_H,
        }));
      }
      for (const bucket of model.buckets) {
        const value = bucket.counts[lane] ?? 0;
        if (bucket.future || value === 0) continue;
        lanes.append(s("rect", { class: `c-cell c-cell--${cellLevel(value)}`, x: barX(bucket.index), y: top, width: barW, height: LANE_H }));
      }
      hatchOver(lanes, runs(model.buckets, (bucket) => bucket.laneGaps[lane] ?? null), top);
      lanes.append(s("text", { class: "c-lanelabel", x: plotR + 10, y: top + LANE_H - 2 }, laneLabel(lane, t)));
    });
    if (model.inbound) {
      const inbound = model.inbound;
      lanes.append(s("line", { class: "c-insep", x1: plotL, x2: plotR, y1: inboundTop - INBOUND_SEP / 2 + 0.5, y2: inboundTop - INBOUND_SEP / 2 + 0.5 }));
      lanes.append(s("rect", { class: "c-lane", x: plotL, y: inboundTop, width: plotR - plotL, height: LANE_H }));
      for (const run of runs(model.buckets, (bucket) => inbound.gaps[bucket.index] ?? null)) {
        lanes.append(s("rect", {
          class: gapFill(run.value),
          x: x(run.from), y: inboundTop, width: x(run.to + 1) - x(run.from), height: LANE_H,
        }));
      }
      for (const bucket of model.buckets) {
        const value = inbound.counts[bucket.index];
        if (bucket.future || inbound.gaps[bucket.index] === "before") continue;
        // a minute older than the loaded records is not known: an outline, never a zero
        if (value === null) lanes.append(s("rect", { class: "c-cell c-cell--unknown", x: barX(bucket.index) + 0.5, y: inboundTop + 0.5, width: barW - 1, height: LANE_H - 1 }));
        else if (value > 0) {
          const level = inboundLevel(value);
          // the two lighter steps carry a 1 px edge drawn inside the cell
          const inset = level < 3 ? 0.5 : 0;
          lanes.append(s("rect", { class: `c-cell c-cell--in${level}`, x: barX(bucket.index) + inset, y: inboundTop + inset, width: barW - 2 * inset, height: LANE_H - 2 * inset }));
        }
      }
      hatchOver(lanes, runs(model.buckets, (bucket) => inbound.gaps[bucket.index] ?? null), inboundTop);
      lanes.append(s("text", { class: "c-lanelabel c-lanelabel--in", x: plotR + 10, y: inboundTop + LANE_H - 2 }, t("overview.act.inbound")));
    }

    // coverage track: every gap the chart draws, the inbound lane's included
    const cover = s("g", null);
    for (const run of runs(model.buckets, (bucket) => (bucket.future ? null : minuteGap(model, bucket) ?? "ok"))) {
      // before the journal the track stays empty: there was nothing to cover
      if (run.value === "before") continue;
      const to = Math.min(x(run.to + 1), run.to === count - 1 || model.buckets[run.to].current ? xOfTime(Math.min(nowUtcMs, model.toUtcMs)) : x(run.to + 1));
      cover.append(s("rect", {
        class: run.value === "ok" ? "c-cover" : gapFill(run.value),
        x: x(run.from), y: coverTop, width: Math.max(1, to - x(run.from)), height: COVER_H,
      }));
    }
    if (props.details) cover.append(s("text", { class: "c-lanelabel c-lanelabel--off", x: plotR + 10, y: coverTop + COVER_H + 1 }, t("overview.act.cover")));

    // time axis: a label every ten minutes
    const ticks = s("g", null);
    const tenMinutes = (props.rangeMinutes === 15 ? 3 : props.rangeMinutes === 30 ? 5 : 10) * 60_000;
    const stepBuckets = Math.max(1, Math.round(tenMinutes / model.bucketMs));
    for (const bucket of model.buckets) {
      if (bucket.fromUtcMs % tenMinutes !== 0 && stepBuckets > 1) continue;
      const tx = Math.round(x(bucket.index)) + 0.5;
      if (tx < plotL + 14 || tx > plotR - 14) continue;
      ticks.append(
        s("line", { class: "c-grid", x1: tx, x2: tx, y1: barsBottom, y2: barsBottom + 5 }),
        s("text", { class: "c-tick c-tick--x", x: tx, y: axisY }, fmtClock(bucket.fromUtcMs, { seconds: false })));
    }

    // where the journal begins (model v5): a neutral dashed line across the plot and its words at the top,
    // in the empty time before it when they fit there, otherwise after it
    const journalStart = s("g", null);
    const startUtc = model.service?.journalStartUtcMs ?? null;
    if (startUtc !== null) {
      const sx = Math.round(xOfTime(startUtc)) + 0.5;
      const words = t("overview.act.jstart", { time: fmtClock(startUtc, { seconds: false }) });
      // Golos 12 px: up to ~7 px a letter, estimated generously
      const fitsLeft = sx - plotL > words.length * 7 + 12;
      journalStart.append(
        s("line", { class: "c-jstart", x1: sx, x2: sx, y1: barsTop - 2, y2: coverTop + COVER_H + 2 }),
        s("text", { class: ["c-jstart__label", fitsLeft ? "c-jstart__label--left" : null], x: fitsLeft ? sx - 6 : sx + 6, y: barsTop + 12 }, words));
    }

    // "now"
    const nowX = Math.round(Math.max(plotL, Math.min(plotR, xOfTime(nowUtcMs))));
    const nowGroup = s("g", null,
      s("line", { class: "c-now-line", x1: nowX + 0.5, x2: nowX + 0.5, y1: barsTop - 6, y2: coverTop + COVER_H }),
      s("circle", { class: status.fresh ? "c-now-dot" : "c-now-dot c-now-dot--unknown", cx: nowX + 0.5, cy: barsTop - 6, r: 5 }),
      props.details ? s("text", { class: "c-now-label", x: plotR + 10, y: barsTop - 2 }, `${t("overview.act.now")} ${fmtClock(nowUtcMs, { seconds: false })}`) : null);

    // direct label on the peak only
    const labels = s("g", null);
    const pins = props.pins
      .filter((pin) => pin.toUtcMs >= model.fromUtcMs && pin.fromUtcMs < model.toUtcMs)
      .map((pin) => {
        const at = Math.max(model.fromUtcMs, Math.min(model.toUtcMs - 1, (pin.fromUtcMs + pin.toUtcMs) / 2));
        const index = Math.max(0, Math.min(count - 1, Math.floor((at - model.fromUtcMs) / model.bucketMs)));
        return { ...pin, index, x: x(index) + slot / 2 };
      })
      // In time order; pins of the same minute read from the larger number (older) to the smaller.
      .sort((a, b) => a.x - b.x || b.n - a.n);
    if (model.peakIndex >= 0 && model.max > 0 && !pins.some((pin) => Math.abs(pin.index - model.peakIndex) <= 1)) {
      labels.append(s("text", { class: "c-peak", x: x(model.peakIndex) + slot / 2, y: Math.round(y(model.max)) - 5 }, fmtInt(model.max, t.locale)));
    }

    // crosshair band and the hit area
    band = s("rect", { class: "c-crossband", x: plotL, y: barsTop, width: Math.max(2, slot), height: coverTop + COVER_H - barsTop, visibility: "hidden" });
    const frame = s("rect", { class: "c-frame act__frame", x: plotL - 4, y: barsTop - 4, width: plotR - plotL + 8, height: coverTop + COVER_H - barsTop + 8, rx: 4 });
    const hit = s("rect", { class: "c-hit", x: plotL, y: barsTop, width: plotR - plotL, height: coverTop + COVER_H - barsTop });
    hit.addEventListener("pointermove", (event) => {
      const rect = svg.getBoundingClientRect();
      byKeyboard = false;
      setActive(Math.floor((event.clientX - rect.left - plotL) / slot), { x: event.clientX, y: event.clientY });
    });
    hit.addEventListener("pointerleave", () => { if (!byKeyboard) clearActive(); });
    hit.addEventListener("click", (event) => {
      const rect = svg.getBoundingClientRect();
      const index = Math.max(0, Math.min(model.buckets.length - 1, Math.floor((event.clientX - rect.left - plotL) / slot)));
      const bucket = model.buckets[index];
      if (!bucket.future) { clearActive(); handlers.onMinute?.(bucket); }
    });

    // pins: a numbered box on the rail, a stem to its minute, the state mark on its lane
    const pinLayer = s("g", null);
    const laneMarks = s("g", null);
    pinEls = new Map();
    const centers = spreadPins(pins, PIN + 3, plotL + PIN / 2, plotR - PIN / 2);
    pins.forEach((pin, order) => {
      const cx = Math.round(centers[order]);
      const bx = Math.round(pin.x);
      const label = t("overview.act.pin", { n: pin.n, time: fmtClock(pin.toUtcMs) });
      const group = s("g", { class: ["c-pin", `s-${pin.state}`], tabindex: "0", role: "button", "aria-label": label },
        s("path", { class: "c-stem", d: `M${cx + 0.5} ${PIN + 3}V${PIN + 6}L${bx + 0.5} ${PIN + 10}V${barsTop - 1}` }),
        s("rect", { class: "c-pin__box", x: cx - PIN / 2 + 0.5, y: 2.5, width: PIN, height: PIN, rx: 5 }),
        s("text", { class: "c-pin__n", x: cx + 0.5, y: 16.5 }, String(pin.n)));
      const go = () => handlers.onPin?.(pin.seq);
      group.addEventListener("click", go);
      group.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          go();
        }
      });
      group.addEventListener("pointerenter", () => handlers.onPinHover?.(pin.seq));
      group.addEventListener("pointerleave", () => handlers.onPinHover?.(null));
      group.addEventListener("focus", () => handlers.onPinHover?.(pin.seq));
      group.addEventListener("blur", () => handlers.onPinHover?.(null));
      pinLayer.append(group);
      pinEls.set(pin.seq, group);

      const laneIndex = model.lanes.indexOf(pin.capability);
      if (laneIndex >= 0) {
        const cy = lanesTop + laneIndex * LANE_PITCH + LANE_H / 2;
        const glyph = mark(pin.state === "live" ? "live" : pin.state, { size: 14 });
        glyph.setAttribute("x", String(bx - 7 + 0.5));
        glyph.setAttribute("y", String(cy - 7));
        laneMarks.append(s("g", { class: ["c-lanemark", `s-${pin.state}`] },
          s("circle", { class: "c-lanemark__bg", cx: bx + 0.5, cy, r: 9 }), glyph));
      }
    });

    lanes.classList.add("c-lanes");
    laneMarks.classList.add("c-lane-marks");
    if (!props.details) { lanes.setAttribute("display", "none"); laneMarks.setAttribute("display", "none"); }
    svg.append(defs, bands, axis, bars, base, lanes, cover, ticks, journalStart, labels, band, frame, laneMarks, nowGroup, hit, pinLayer);
    mount(plot, svg);
  }

  function draw(force) {
    const { t, model, view, status } = props;
    const width = Math.floor(host.clientWidth);
    const next = [
      t.locale, view, props.details, props.rangeMinutes, plotHeight(), status.mode, status.fresh ? "" : Math.floor((status.ageMs ?? 0) / 60_000), width, props.dataKey,
      model ? `${model.fromUtcMs}:${Math.floor(model.nowUtcMs / model.bucketMs)}` : "none",
      props.message ?? "", JSON.stringify(props.heartbeat?.capabilities ?? []),
      props.pins.map((pin) => `${pin.n}:${pin.seq}:${pin.state}`).join(","),
    ].join("|");
    if (!force && next === signature) return;
    signature = next;
    clearActive();

    if (!model) {
      mount(legend);
      mount(plot, props.message ? loadingState(props.message) : null);
      plot.removeAttribute("aria-label");
      tableSlot.hidden = true;
      plot.hidden = false;
      foot.hidden = true;
      return;
    }
    drawLegend();
    drawFoot();
    const total = t("overview.act.total.window", { n: model.sum, minutes: props.rangeMinutes ?? 60 });
    // where the journal begins inside the hour (model v5) is said next to the gaps: no hatch shows it
    const journalStart = model.service?.journalStartUtcMs ?? null;
    plot.setAttribute("aria-label", t("overview.act.aria", {
      minutes: props.rangeMinutes ?? 60,
      total: capitalize(total, t.locale),
      gaps: [
        chartHasGap(model) ? t("overview.act.aria.gaps") : t(journalStart === null ? "overview.act.aria.nogaps" : "overview.act.aria.nogaps.since"),
        journalStart === null ? null : t("overview.what.jstart", { time: fmtClock(journalStart, { seconds: false }) }),
      ].filter(Boolean).join(" "),
    }));
    if (view === "table") {
      plot.hidden = true;
      tableSlot.hidden = false;
      drawTable();
    } else {
      tableSlot.hidden = true;
      plot.hidden = false;
      drawSvg();
    }
  }

  return {
    /**
     * @param {object} next
     * @param {import("../activity.js").ActivityModel|null} next.model
     * @param {{ n: number, seq: number, fromUtcMs: number, toUtcMs: number, state: string, capability: string|null }[]} next.pins
     * @param {import("../store.js").Status} next.status
     * @param {Function} next.t
     * @param {"chart"|"table"} next.view
     * @param {number} next.nowUtcMs
     * @param {object|null} next.heartbeat
     * @param {string|number} next.dataKey   changes whenever new data arrived
     * @param {string|null} [next.message]   shown instead of the chart while there is no model
     */
    update(next) {
      props = next;
      draw(false);
    },
    /** Highlights the pin of a feed row (or none). */
    light(seq) {
      for (const [key, element] of pinEls) element.classList.toggle("is-lit", key === seq);
    },
    /** Summary numbers for the block head. */
    summary() {
      const model = props?.model;
      if (!model) return null;
      return { sum: model.sum, max: model.max, peakUtcMs: model.peakIndex >= 0 ? model.buckets[model.peakIndex].fromUtcMs : null };
    },
    destroy() {
      observer?.disconnect();
      window.removeEventListener("resize", resize);
      hideTip();
    },
  };
}

export { isQuietZero };
