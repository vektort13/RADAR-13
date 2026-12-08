// Source health, observation coverage and service diagnostics.
// Issues and reported losses stay visible; healthy-source facts and technical
// service/journal information are disclosed on demand. Historical data retains
// its age, and quiet setting changes remain separate from observation failures.

import { extText, h, mount, parts, renderIfChanged, s } from "../dom.js";
import { fmtAge, fmtAgo, fmtClock, fmtClockRange, fmtInt, fmtMoment, safeText, shortHash } from "../format.js";
import { reasonWords, sourceName, sourceStateWord } from "../sentences.js";
import { SOURCE_STATES, sourceStateMark } from "../model.js";
import { CAPABILITY_ICON, icon, mark } from "../components/marks.js";
import { loadingState } from "../components/states.js";
import { toast } from "../components/toast.js";
import { hint } from "../components/tooltip.js";
import { segmented } from "../components/segmented.js";
import { securityStatus } from "../security.js";
import {
  capabilityRows, counterRows, coverageLanes, groupSources, LADDER, laneGap, LINK_WORDS, observationSummary, sourceLedger, VERDICT_REASONS,
} from "./health-model.js";

const plain = (part) => (typeof part === "string" ? part : part?.code ?? part?.ext ?? "");
const lowerFirst = (text, locale) => (text.length > 0 ? text[0].toLocaleLowerCase(locale) + text.slice(1) : text);

/** A name or word that may come back as a code part: plain text, or the code in the monospace face. */
function namePart(part) {
  return typeof part === "string" ? part : h("span", { class: "tok" }, part.code ?? part.ext ?? "");
}

function reasonNode(reason, t) {
  if (typeof reason !== "string" || reason === "") return null;
  // a known code in words (with its technical tail), an unknown one said to be unknown, with the code
  return h("span", { class: "reasonwords" }, parts(reasonWords(reason, t), { t }));
}

/** The mark of a source state (null: not reported, unknown); a partial state by its reason (partial.js). */
function segMark(state, reason = null, source = null) {
  if (state === null || state === undefined) return "unknown";
  return sourceStateMark(state, reason, source);
}

/** The interface class that goes with a mark. */
function markTone(name) {
  return name === "live" || name === "unknown" || name === "narrowed" ? name : "problem";
}

// ---------------------------------------------------------------- top band: the cobalt field

function buildField(summary, rows, ctx) {
  const { t, status, nowUtcMs } = ctx;
  const issues = groupSources(rows).attention.length;
  const tone = !summary.known ? "unknown" : issues > 0 ? "problem" : summary.narrowed.length ? "narrowed" : "live";
  const say = !summary.known ? t("health.how.unknown.say") : issues > 0 ? t("health.how.some", { n: issues })
    : summary.narrowed.length ? t("health.summary.narrowed", { n: summary.narrowed.length }) : t("health.how.all");
  return h("header", { class: "health-summary" },
    h("div", { class: "health-summary__heading" }, icon("shield", { size: 22 }), h("h1", null, t("health.title"))),
    h("p", { class: ["health-summary__state", `s-${tone}`] }, mark(tone, { size: 16 }), h("span", null, say)),
    h("span", { class: "health-summary__time" }, summary.known && summary.lastCheckUtcMs !== null
      ? t("health.how.checked", { time: fmtClock(summary.lastCheckUtcMs) })
      : typeof status.ageMs === "number" ? t("health.how.unknown.note", { age: fmtAge(status.ageMs, t), time: fmtClock(nowUtcMs - status.ageMs) })
        : t("health.how.unknown.noage")));
}

// ---------------------------------------------------------------- top band: readouts

/** One readout: a mono caps label over a value, optionally with a state class and a note. */
function readout(label, value, options = {}) {
  return h("div", { class: ["health-ro", options.state ? `s-${options.state}` : null, options.wide ? "health-ro--wide" : null] },
    h("dt", { class: "kicker health-ro__k" }, label),
    h("dd", { class: "health-ro__v" },
      h("span", { class: "health-ro__main" },
        options.mark ? mark(options.mark, { size: 14 }) : null,
        h("span", { class: "health-ro__text" }, value)),
      options.note ? h("small", { class: "health-ro__note" }, options.note) : null,
      options.action ?? null));
}

function linkWord(linkState, t) {
  return LINK_WORDS.includes(linkState) ? t(`health.link.${linkState}`) : h("span", { class: "tok" }, safeText(linkState, { max: 64 }));
}

function verdictReason(reason, t) {
  if (reason === null || reason === undefined) return null;
  return VERDICT_REASONS.includes(reason) ? t(`health.verdict.reason.${reason}`) : h("span", { class: "tok tok--wrap" }, safeText(reason, { max: 64 }));
}

function buildLink(ctx) {
  const { t, state, status } = ctx;
  const link = state.link.state;
  const linkState = link === "connected" ? (status.fresh ? "live" : "unknown") : link === "connecting" ? "unknown" : "problem";
  const verdict = state.verdict;
  let verdictValue;
  let verdictState;
  if (status.mode === "stale" && status.reason === "watchdog") {
    verdictValue = t("health.verdict.watchdog");
    verdictState = "unknown";
  } else if (!verdict) {
    verdictValue = t("health.verdict.none");
    verdictState = "unknown";
  } else {
    verdictValue = verdict.fresh ? t("health.verdict.fresh") : t("health.verdict.stale");
    verdictState = verdict.fresh ? "live" : "unknown";
  }
  const reason = status.mode === "stale" && status.reason === "watchdog" ? verdictReason("watchdog", t) : verdictReason(verdict?.reason ?? null, t);
  const age = typeof status.ageMs === "number" ? fmtAgo(status.ageMs, t, "health.beat.age") : t("health.beat.none");
  const service = state.service;
  const dev = service?.devMode === true || state.host?.devMode === true;
  return [
    h("header", { class: "srcs__head" }, h("h2", { class: "kicker", id: "health-link-title" }, t("health.link.title"))),
    h("dl", { class: "health-ro__grid", "aria-labelledby": "health-link-title" },
      readout(t("health.ro.link"), linkWord(link, t), { mark: linkState === "live" ? "live" : linkState, state: linkState === "live" ? null : linkState }),
      readout(t("health.ro.verdict"), verdictValue, { mark: verdictState, state: verdictState === "live" ? null : verdictState, note: reason }),
      readout(t("health.ro.beat"), age, {
        state: status.fresh ? null : "unknown",
        note: state.heartbeat ? t("health.beat.at", { time: fmtClock(state.heartbeat.utc_ms) }) : null,
      }),
      readout(t("health.ro.version"), service ? h("span", { class: "tok" }, safeText(service.version, { max: 64 })) : t("health.none"), {
        note: service ? t("health.version.protocol", { n: String(service.protocol ?? "?") }) : null,
      }),
      readout(t("health.ro.dev"), dev ? t("health.dev.on") : t("health.dev.off"), { state: dev ? "attention" : null, note: dev ? t("health.dev.on.note") : null, wide: true })),
  ];
}

async function copyText(text, t) {
  try {
    await navigator.clipboard.writeText(text);
    toast(t("health.copy.done"));
  } catch {
    toast(t("health.copy.failed"), { state: "problem" });
  }
}

function buildJournal(ctx) {
  const { t, state, status, nowUtcMs } = ctx;
  const hb = state.heartbeat;
  if (!hb) return [h("header", { class: "srcs__head" }, h("h2", { class: "kicker", id: "health-journal-title" }, t("health.journal.title"))), loadingState(t("health.none"))];
  const head = safeText(hb.journal_head, { max: 128 });
  const dropped = state.dropped.envelopes + state.dropped.messages;
  return [
    h("header", { class: "srcs__head" },
      h("h2", { class: "kicker", id: "health-journal-title" }, t("health.journal.title")),
      status.fresh ? null : h("span", { class: "health__aged s-unknown" }, mark("unknown", { size: 14 }), t("health.journal.aged", { time: fmtMoment(hb.utc_ms, nowUtcMs) }))),
    h("dl", { class: "health-ro__grid", "aria-labelledby": "health-journal-title" },
      // a record NUMBER, grouped like every other number of the interface (fmtInt), never called a count
      readout(t("health.ro.seq"), t("health.seq.value", { n: fmtInt(hb.journal_seq, t.locale) })),
      // the policy version is an internal counter: it lives among the identifiers for diagnostics
      readout(t("health.ro.policy"), t("health.policy.value", { mode: t(`mode.${hb.mode}`) })),
      readout(t("health.ro.head"), hint(h("span", { class: "tok health__hash", tabindex: "0" }, shortHash(head)), head), {
        wide: true,
        action: h("button", {
          class: "iconbtn health__copy", type: "button", "aria-label": t("health.copy.label"), dataset: { focusKey: "health-copy" },
          on: { click: () => copyText(head, t) },
        }, icon("copy", { size: 16 })),
      }),
      readout(t("health.ro.dropped"), dropped === 0 ? t("health.dropped.none") : t("health.dropped.some", { env: state.dropped.envelopes, msg: state.dropped.messages }), {
        state: dropped === 0 ? null : "attention", wide: true, note: t("health.dropped.note"),
      })),
    technical(hb, ctx),
  ];
}

/**
 * Identifiers a support person asks for, folded away from the readouts a
 * person reads: the Windows boot, the run of the service, the number of its
 * confirmation and the version of the policy. The block is rebuilt on every
 * confirmation, so whether it is open lives in the view (ctx.tech), not in
 * the element.
 */
function technical(hb, ctx) {
  const { t, tech } = ctx;
  return h("details", { class: "health-tech", open: tech.open, on: { toggle: (event) => tech.set(event.currentTarget.open) } },
    h("summary", { class: "health-tech__sum", dataset: { focusKey: "health-tech" } }, icon("chevron", { size: 14 }), t("health.tech.summary")),
    h("dl", { class: "health-ro__grid health-tech__grid" },
      readout(t("health.ro.boot"), h("span", { class: "tok tok--wrap" }, safeText(hb.boot, { max: 128 })), { note: t("health.boot.note"), wide: true }),
      readout(t("health.ro.gen"), h("span", { class: "tok" }, String(hb.generation)), { note: t("health.gen.note") }),
      readout(t("health.ro.beatn"), h("span", { class: "tok" }, String(hb.beat)), { note: t("health.beatn.note") }),
      readout(t("health.ro.policyv"), h("span", { class: "tok" }, String(hb.policy_version)), { note: t("health.policyv.note") })));
}

// ---------------------------------------------------------------- the sources ledger

function ledgerRow(row, ctx) {
  const { t, status, nowUtcMs } = ctx;
  const health = row.health;
  const ago = (utc) => (utc === null ? t("health.src.never") : fmtAgo(nowUtcMs - utc, t, "health.src.ago"));
  const at = (utc) => (utc === null ? null : fmtMoment(utc, nowUtcMs));
  let word;
  let why = null;
  if (row.known) {
    word = namePart(sourceStateWord(row.state, t));
    if (row.state !== "working") why = reasonNode(row.reason, t);
    if (row.reason === "security.sampled" && t.has(`security.coverage.${row.source}`)) why = t(`security.coverage.${row.source}`);
    // The scan-events setting is machine-wide and RADAR-13 never turns it on by itself: say so, and name the command.
    if (why && row.reason === "wfp.scan_events_off") {
      why = [why, h("span", { class: "health-src__explain" },
        parts(t.parts("inbound.scan_events.explain", { command: { code: "radar13-service ctl scan-events enable" } }), { t }))];
    }
  } else {
    word = t("srcstate.unknown");
    why = !health ? t("health.src.not_reported")
      : [t("health.src.lastknown", { state: plain(sourceStateWord(health.state, t)), time: typeof status.ageMs === "number" ? fmtClock(nowUtcMs - status.ageMs) : "--:--" })];
  }
  const fact = (label, value, sub, cls) => h("div", { class: ["health-src__fact", cls] },
    h("dt", { class: "health-src__k" }, label),
    h("dd", null, h("span", { class: "health-src__v" }, value), sub ? h("small", null, sub) : null));
  // Not fresh: the old numbers are not shown as the present; the last known state is in the reason line.
  const shown = row.known && health;
  const affected = capabilityRows(ctx.state.heartbeat, status).filter((cap) => cap.sources.some((entry) => entry.source === row.source))
    .map((cap) => t.has(`cap.short.${cap.capability}`) ? t(`cap.short.${cap.capability}`) : safeText(cap.capability, { max: 32 }));
  const impact = row.state === "integrity_unverified" ? t("health.impact.integrity")
    : !row.known ? t("health.impact.unknown") : affected.length ? t("health.impact.sources", { list: affected.join(", ") }) : null;
  return h("li", { class: ["health-src", `s-${row.present}`] },
    h("span", { class: "health-src__n", "aria-hidden": "true" }, String(row.number)),
    mark(row.mark, { size: 18 }),
    h("div", { class: "health-src__name" }, h("b", null, namePart(sourceName(row.source, t)))),
    why ? h("p", { class: "health-src__why" }, why) : null,
    impact ? h("p", { class: "health-src__impact" }, impact) : null,
    shown ? h("dl", { class: ["health-src__facts", row.known ? null : "is-old"] },
      fact(t("health.src.col.state"), h("span", { class: "sword" }, word),
        row.known && row.sinceUtcMs !== null ? t("health.src.since", { time: at(row.sinceUtcMs) }) : null, "health-src__fact--state"),
      fact(t("health.src.col.event"), shown ? ago(row.lastEventUtcMs) : "—", shown ? at(row.lastEventUtcMs) : null),
      fact(t("health.src.col.selftest"), shown ? ago(row.lastSelftestUtcMs) : "—", shown ? at(row.lastSelftestUtcMs) : null),
      fact(t("health.src.col.lost"), shown && row.lost !== null ? fmtInt(row.lost, t.locale) : "—", null, shown && row.lost > 0 ? "is-lost" : null)) : null);
}

function workingSource(row, ctx) {
  const { t, sourceOpen } = ctx;
  const details = h("details", { open: sourceOpen.has(row.source), on: { toggle: (event) => {
    if (event.currentTarget.open) sourceOpen.add(row.source); else sourceOpen.delete(row.source);
  } } },
    h("summary", { dataset: { focusKey: `health-source:${row.source}` } }, mark(row.mark, { size: 16 }),
      h("span", { class: "health-source-compact__name" }, namePart(sourceName(row.source, t))),
      h("span", { class: "health-source-compact__state" }, namePart(sourceStateWord(row.state, t))), icon("chevron", { size: 14 })),
    h("ul", { class: "health-source-compact__facts" }, ledgerRow(row, ctx)));
  return h("li", { class: ["health-source-compact", `s-${row.present}`] }, details);
}

function sourceList(rows, ctx) {
  const { t } = ctx;
  const groups = groupSources(rows);
  return h("div", { class: "health-srcs health-srcs--focused" },
    groups.attention.length ? h("ol", { class: "health-srcs__list health-issues", "aria-label": t("health.sources.attention") }, groups.attention.map((row) => ledgerRow(row, ctx))) : null,
    groups.narrowed.length ? h("section", { class: "health-source-group" }, h("h3", null, t("health.sources.narrowed")),
      h("ol", { class: "health-srcs__list" }, groups.narrowed.map((row) => ledgerRow(row, ctx)))) : null,
    groups.working.length ? h("section", { class: "health-source-group" }, h("h3", null, t("health.sources.working", { n: groups.working.length })),
      h("ul", { class: "health-source-compact-list" }, groups.working.map((row) => workingSource(row, ctx)))) : null);
}

function serviceAlerts(model, ctx) {
  const { t, state, nowUtcMs } = ctx;
  const nonzero = model.rows.filter((row) => row.nonzero);
  const dropped = state.dropped.envelopes + state.dropped.messages;
  if (!nonzero.length && !dropped) return null;
  return h("section", { class: "health-alerts", "aria-label": t("health.sources.attention") },
    !model.fresh && model.atUtcMs !== null && nonzero.length ? h("p", { class: "s-unknown" }, t("health.refuse.aged", { time: fmtMoment(model.atUtcMs, nowUtcMs) })) : null,
    nonzero.map((row) => h("p", { class: `s-${model.fresh ? row.tone : "unknown"}` }, mark(model.fresh ? row.tone : "unknown", { size: 16 }),
      h("span", null, t(`health.refuse.${row.name}`), ": ", h("b", null, fmtInt(row.value, t.locale))))),
    dropped ? h("p", { class: "s-attention" }, mark("attention", { size: 16 }), t("health.dropped.some", { env: state.dropped.envelopes, msg: state.dropped.messages })) : null);
}

/**
 * The five states grouped by their mark: a mark appears once, so the legend
 * never shows one shape for two meanings without saying so. States that share
 * a mark (the protection itself is impaired: not observing, integrity not
 * verified) stand in one entry under that mark, told apart by their word.
 * `partial` has two marks, by its reason (partial.js): narrowed by a setting
 * (calm, right after «работает») and a problem; each entry says which.
 */
function stateLegend(t, openDocs) {
  /** @type {Map<string, { state: string, key: string }[]>} */
  const byMark = new Map();
  const put = (name, entry) => byMark.set(name, [...(byMark.get(name) ?? []), entry]);
  for (const state of SOURCE_STATES) {
    put(segMark(state), { state, key: `health.legend.${state}` });
    if (state === "working") put("narrowed", { state: "partial", key: "health.legend.narrowed" });
  }
  return h("details", { class: "health-legend compact-details" },
    h("summary", null, icon("info", { size: 16 }), t("health.legend.title")),
    h("dl", { class: "health-legend__list" }, [...byMark].map(([name, entries]) => h("div", { class: ["health-legend__item", `s-${markTone(name)}`, entries.length > 1 ? "health-legend__item--shared" : null] },
      entries.flatMap((entry, index) => [
        h("dt", null, index === 0 ? mark(name, { size: 16 }) : null, h("span", { class: "sword" }, t(`srcstate.${entry.state}`))),
        h("dd", null, t(entry.key)),
      ])))),
    h("p", { class: "health-legend__foot" },
      h("button", { class: "more", type: "button", dataset: { focusKey: "health-docs-states" }, on: { click: () => openDocs("properties/observation-states") } },
        t("health.legend.docs"), icon("arrow", { size: 14 }))));
}

// ---------------------------------------------------------------- coverage of the hour

const COV = { laneH: 14, pitch: 26, top: 22 };

function drawCoverage(host, model, ctx) {
  const { t, status } = ctx;
  const style = getComputedStyle(host);
  const gutter = parseFloat(style.getPropertyValue("--gutter-w")) || 104;
  const width = Math.max(320, Math.floor(host.clientWidth));
  const narrow = width < 760;
  const pitch = narrow ? 44 : COV.pitch;
  const padRight = narrow ? 12 : 20;
  // Room for the widest label: a source name (Golos, 12 px: up to ~7.6 px a Cyrillic letter) and its
  // gap (mono condensed, 12 px: ~7.4 px a Cyrillic letter, measured in the window at 144 dpi; 7.6 to spare),
  // estimated from the text itself.
  // A label that would not fit the widest room the plot can give says its worst gap only; the stop beside
  // it is still drawn (the quiet hatch and its key) and said in the lane's text for screen readers.
  const room = Math.round(width * 0.42);
  const estimate = (name, gap) => narrow ? 10 + Math.max(name.length, gap.length) * 7.6 : 10 + name.length * 7.6 + 6 + gap.length * 7.6;
  const laneText = (lane) => {
    const name = plain(sourceName(lane.source, t));
    const gap = laneGap(lane, t);
    return [name, estimate(name, gap) + 4 <= room ? gap : laneGap(lane, t, { withStop: false })];
  };
  const widest = Math.max(0, ...model.lanes.map((lane) => { const [name, gap] = laneText(lane); return estimate(name, gap); }));
  const labelW = Math.min(Math.max(narrow ? 150 : 196, widest + 4), room);
  const plotL = gutter;
  const plotR = width - labelW - padRight;
  const span = Math.max(1, model.toUtcMs - model.fromUtcMs);
  const full = Math.max(span, ctx.nowUtcMs - model.fromUtcMs);
  const x = (utc) => plotL + ((utc - model.fromUtcMs) / full) * (plotR - plotL);
  const lanesBottom = COV.top + model.lanes.length * pitch - (pitch - COV.laneH);
  const axisY = lanesBottom + 22;
  const height = axisY + 8;
  const svg = s("svg", { class: "health-cov__svg", width, height, viewBox: `0 0 ${width} ${height}`, "aria-hidden": "true", focusable: "false" });

  const grid = s("g", null);
  const ticks = s("g", null);
  const ten = 10 * 60_000;
  for (let at = Math.ceil(model.fromUtcMs / ten) * ten; at <= model.fromUtcMs + full; at += ten) {
    const tx = Math.round(x(at)) + 0.5;
    grid.append(s("line", { class: "c-grid", x1: tx, x2: tx, y1: COV.top - 6, y2: lanesBottom + 5 }));
    if (tx > plotL + 14 && tx < plotR - 14) ticks.append(s("text", { class: "c-tick c-tick--x", x: tx, y: axisY }, fmtClock(at, { seconds: false })));
  }

  const lanes = s("g", null);
  model.lanes.forEach((lane, index) => {
    const top = COV.top + index * pitch;
    lanes.append(s("rect", { class: "c-lane", x: plotL, y: top, width: plotR - plotL, height: COV.laneH }));
    for (const run of lane.runs) {
      const x1 = x(run.fromUtcMs);
      const w = Math.max(run.kind === "ok" ? 1 : 2, x(run.toUtcMs) - x1);
      if (run.kind === "integrity") {
        // observed, but not verified: the problem tint under a solid problem line and the problem mark — no hatch
        lanes.append(s("rect", { class: "health-cov__integrity", x: x1, y: top, width: w, height: COV.laneH }),
          s("line", { class: "health-cov__integrity-line", x1, x2: x1 + w, y1: top + COV.laneH - 1, y2: top + COV.laneH - 1 }));
        // the mark sits at the start of the run, inside the lane; a run narrower than the mark gets it centred
        const mx = Math.round(w >= 14 ? x1 + 1 : x1 + w / 2 - 6);
        const glyph = mark("problem", { size: 12 });
        glyph.setAttribute("x", String(mx));
        glyph.setAttribute("y", String(top + 1));
        lanes.append(s("g", { class: "s-problem health-cov__integrity-mark" }, s("rect", { class: "health-cov__plate", x: mx - 1, y: top, width: 14, height: COV.laneH }), glyph));
        continue;
      }
      // before the journal: the lane gives way to the paper — no hatch, no edge (nothing was promised there)
      const cls = {
        ok: "health-cov__ok", hard: "c-gap--hard", partial: "c-gap--partial", soft: "c-gap--soft", narrowed: "c-gap--narrowed",
        stopped: "c-gap--stopped", before: "c-before",
      }[run.kind] ?? "health-cov__unknown";
      lanes.append(s("rect", { class: cls, x: x1, y: top, width: w, height: COV.laneH }));
      if (run.kind === "hard" || run.kind === "partial" || run.kind === "soft" || run.kind === "narrowed" || run.kind === "stopped") {
        const edge = {
          hard: "c-gapline", partial: "health-cov__edge health-cov__edge--partial", soft: "health-cov__edge",
          narrowed: "health-cov__edge health-cov__edge--narrowed", stopped: "health-cov__edge health-cov__edge--narrowed",
        }[run.kind];
        lanes.append(s("line", { class: edge, x1: x1 + 0.5, x2: x1 + 0.5, y1: top - 3, y2: top + COV.laneH + 3 }));
      }
    }
    lanes.append(s("text", { class: "c-tick c-tick--y", x: plotL - 10, y: top + COV.laneH - 3 }, String(index + 1)));
    const [name, gap] = laneText(lane);
    lanes.append(s("text", { class: ["c-lanelabel", lane.missingMs > 0 ? null : "c-lanelabel--off"], x: plotR + 10, y: top + COV.laneH - 2 },
      name, s("tspan", { class: "c-lanetag", ...(narrow ? { x: plotR + 10, dy: 16 } : { dx: 6 }) }, gap)));
  });

  // where the journal begins (model v5): the neutral dashed marker of the activity chart, its words above
  // the lanes, in the empty time before it when they fit there
  const journalStart = s("g", null);
  if (model.journalStartUtcMs !== null && model.journalStartUtcMs !== undefined) {
    const sx = Math.round(x(model.journalStartUtcMs)) + 0.5;
    const words = t("overview.act.jstart", { time: fmtClock(model.journalStartUtcMs, { seconds: false }) });
    const fitsLeft = sx - plotL > words.length * 7 + 12;
    journalStart.append(
      s("line", { class: "c-jstart", x1: sx, x2: sx, y1: COV.top - 12, y2: lanesBottom + 4 }),
      s("text", { class: ["c-jstart__label", fitsLeft ? "c-jstart__label--left" : null], x: fitsLeft ? sx - 6 : sx + 6, y: COV.top - 6 }, words));
  }

  const nowX = Math.round(x(Math.min(ctx.nowUtcMs, model.fromUtcMs + full)));
  const now = s("g", null,
    s("line", { class: "c-now-line", x1: nowX + 0.5, x2: nowX + 0.5, y1: COV.top - 10, y2: lanesBottom + 4 }),
    s("circle", { class: status.fresh ? "c-now-dot" : "c-now-dot c-now-dot--unknown", cx: nowX + 0.5, cy: COV.top - 10, r: 5 }),
    s("text", { class: "c-now-label", x: plotR + 10, y: COV.top - 6 }, `${t("overview.act.now")} ${fmtClock(ctx.nowUtcMs, { seconds: false })}`));
  svg.append(grid, lanes, ticks, journalStart, now);
  return svg;
}

function coverageText(model, t) {
  return model.lanes.map((lane) => {
    const runs = lane.runs.filter((run) => run.kind !== "ok")
      .map((run) => t("health.cov.sr.run", { kind: t(`health.cov.kind.${run.kind}`), range: fmtClockRange(run.fromUtcMs, run.toUtcMs) }));
    return t("health.cov.sr.lane", { source: plain(sourceName(lane.source, t)), runs: runs.length > 0 ? runs.join(", ") : t("health.cov.sr.none") });
  }).join(" ");
}

function coverageLegend(t, model) {
  const integrity = model.lanes.some((lane) => lane.integrityMs > 0);
  const narrowed = model.lanes.some((lane) => lane.narrowedMs > 0);
  const stopped = model.lanes.some((lane) => (lane.stoppedMs ?? 0) > 0);
  return h("div", { class: "act__legend health-cov__legend" },
    h("span", { class: "act__key" }, h("i", { class: "health-cov__sw", "aria-hidden": "true" }), t("health.cov.key.ok")),
    h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--hard", "aria-hidden": "true" }), t("health.cov.key.hard")),
    // a problem partial (lighter red) and an unconfirmed stretch (grey): two keys, the colour says which is a problem
    h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--partial", "aria-hidden": "true" }), t("health.cov.key.partial")),
    h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--soft", "aria-hidden": "true" }), t("health.cov.key.soft")),
    // only when a lane has it: the cobalt hatch of a source a setting narrows
    narrowed ? h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--narrowed", "aria-hidden": "true" }), t("health.cov.key.narrowed")) : null,
    // only when a lane has it: the same quiet hatch where the service was stopped on purpose
    stopped ? h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--narrowed", "aria-hidden": "true" }), t("health.cov.key.stopped")) : null,
    h("span", { class: "act__key" }, h("i", { class: "health-cov__sw health-cov__sw--unknown", "aria-hidden": "true" }), t("health.cov.key.unknown")),
    // only when a lane has it: the problem mark on the solid line, told apart from the hatch in words
    integrity ? h("span", { class: "act__key s-problem" }, h("i", { class: "health-cov__sw health-cov__sw--integrity", "aria-hidden": "true" }, mark("problem", { size: 12 })), t("health.cov.key.integrity")) : null);
}

// ---------------------------------------------------------------- what the service could not do

/**
 * The service's refusal counters since it started (model v5): every counter, a zero said plainly, one
 * above zero marked (a missing record or question: problem; less context: attention). Not fresh: the last
 * known numbers, said to be old (rule c). An older service: «не сообщает», never a zero.
 */
function serviceRefusals(model, ctx) {
  const { t, nowUtcMs } = ctx;
  const head = h("h3", { class: "kicker health-refuse__title", id: "health-refuse-title" }, t("health.refuse.title"));
  if (!model.known) {
    return h("section", { class: "health-refuse", "aria-labelledby": "health-refuse-title" }, head,
      h("p", { class: "health-refuse__none s-unknown" }, mark("unknown", { size: 14 }),
        h("span", null, t(model.received ? "health.refuse.not_reported" : "health.refuse.waiting"))));
  }
  const old = !model.fresh;
  return h("section", { class: ["health-refuse", old ? "is-old" : null], "aria-labelledby": "health-refuse-title" }, head,
    old && model.atUtcMs !== null
      ? h("p", { class: "health__aged s-unknown" }, mark("unknown", { size: 14 }), t("health.refuse.aged", { time: fmtMoment(model.atUtcMs, nowUtcMs) }))
      : null,
    h("dl", { class: "health-refuse__list" }, model.rows.map((row) => {
      const tone = row.nonzero && !old ? row.tone : null;
      return h("div", { class: ["health-refuse__item", tone ? `s-${tone}` : null] },
        h("dt", null, t(`health.refuse.${row.name}`)),
        h("dd", null,
          h("span", { class: "health-refuse__n" }, tone ? mark(tone, { size: 14 }) : null, h("b", null, fmtInt(row.value ?? 0, t.locale))),
          h("small", null, t(`health.refuse.${row.name}.note`))));
    })),
    h("p", { class: "health__note" }, t("health.refuse.foot")));
}

// ---------------------------------------------------------------- capabilities

function ladder(rank, t) {
  return h("span", { class: "health-ladder", "aria-hidden": "true" },
    LADDER.map((step, index) => h("i", { class: index < rank ? "is-on" : null, title: t(`enf.${step}`) })));
}

/**
 * The capability table as a grid list (like the sources ledger): three columns when there is room;
 * in a narrow column the name takes its own line and the enforcement and the sources share the next one.
 * Each row carries its own column labels for screen readers.
 */
function capabilityTable(rows, ctx) {
  const { t, status, nowUtcMs } = ctx;
  const enforcement = (row) => {
    if (!row.known) {
      return h("div", { class: "health-cap__enf s-unknown" }, mark("unknown", { size: 14 }),
        h("span", null, h("b", null, t("srcstate.unknown")),
          row.lastKnown ? h("small", null, t("health.cap.lastknown", { word: lowerFirst(t(`health.enf.${row.lastKnown}`), t.locale), time: typeof status.ageMs === "number" ? fmtClock(nowUtcMs - status.ageMs) : "--:--" })) : null));
    }
    return h("div", { class: "health-cap__enf" }, ladder(row.rank, t),
      h("span", null, h("b", null, t(`health.enf.${row.enforcement}`)),
        row.capability === "net" && row.enforcement === "prevent_before" ? h("small", null, t("enf.net_scope")) : null,
        row.enforcement === "none" ? h("small", null, t("health.cap.none.note")) : null));
  };
  const sources = (row) => {
    if (row.sources.length === 0) return h("span", { class: "health-cap__nosrc" }, t("health.cap.nosrc"));
    return h("ul", { class: "health-cap__chips" }, row.sources.map((entry) => {
      const markName = row.known ? segMark(entry.state, entry.reason, entry.source) : "unknown";
      const word = row.known ? (entry.state ? plain(sourceStateWord(entry.state, t)) : t("health.src.not_reported")) : t("srcstate.unknown");
      return h("li", { class: ["health-chip", `s-${markTone(markName)}`] },
        mark(markName, { size: 14 }), h("span", null, namePart(sourceName(entry.source, t))), h("span", { class: "sr" }, ` — ${word}`));
    }));
  };
  return h("div", { class: "health-caps" },
    h("div", { class: "health-caps__head", "aria-hidden": "true" },
      ["cap", "enf", "src"].map((key) => h("span", { class: "health-caps__h" }, t(`health.cap.col.${key}`)))),
    h("ul", { class: "health-caps__list", "aria-label": t("health.cap.title") }, rows.map((row) => h("li", {
      class: ["health-cap", row.impaired ? "is-impaired" : null, row.known && row.enforcement === "none" ? "is-none" : null],
    },
    h("div", { class: "health-cap__name" },
      icon(CAPABILITY_ICON[row.capability] ?? "info", { size: 16 }),
      h("b", null, t.has(`cap.${row.capability}`) ? t(`cap.${row.capability}`) : h("span", { class: "tok" }, safeText(row.capability, { max: 32 })))),
    h("div", { class: "health-cap__cell" }, h("span", { class: "sr" }, `${t("health.cap.col.enf")}: `), enforcement(row)),
    h("div", { class: "health-cap__cell" }, h("span", { class: "sr" }, `${t("health.cap.col.src")}: `), sources(row),
      row.impaired ? h("span", { class: "sr" }, ` ${t("health.cap.impaired")}`) : null)))));
}

function windowsProtection(model, ctx) {
  const { t, nowUtcMs } = ctx;
  if (!model.reported) return h("p", { class: "health__note s-unknown" }, mark("unknown", { size: 16 }), t("security.health.waiting"));
  const tone = !model.fresh ? "unknown" : model.disabled > 0 ? "attention" : model.unknown > 0 ? "unknown" : "live";
  const stateWord = (check, state) => {
    if (check.id === "driver_indicators" && state === "enabled") return t("security.catalog.loaded");
    return t(check.id === "defender.exclusions" && ["enabled", "disabled"].includes(state) ? `security.exclusions.${state}` : `security.state.${state}`);
  };
  return [
    h("div", { class: "health-os__summary" },
      h("p", { class: `s-${tone}` }, mark(tone, { size: 16 }),
        h("b", null, t(model.fresh ? "security.health.current" : "security.health.stale")),
        model.fresh ? h("span", null, t("security.health.summary", { disabled: model.disabled, unknown: model.unknown })) : null),
      model.at === null ? null : h("span", { class: "health__note" }, t("security.health.updated", { time: fmtMoment(model.at, nowUtcMs) })),
      h("a", { class: "more", href: "#/history?security=all" }, t("security.health.history"), icon("arrow", { size: 14 }))),
    h("ul", { class: "health-os__checks" }, [...model.rows].sort((a, b) => {
      const rank = { disabled: 0, unknown: 1, enabled: 2, not_applicable: 3 };
      return rank[a.present] - rank[b.present];
    }).map((check) => {
      const rowTone = check.present === "enabled" ? "live" : check.present === "disabled" ? "attention" : "unknown";
      return h("li", { class: "health-os__check", dataset: { checkId: check.id, state: check.present } },
        h("div", { class: "health-os__line" },
          h("b", null, t.has(`security.check.${check.id}`) ? t(`security.check.${check.id}`) : extText(check.id, { t, max: 96 })),
          h("span", { class: `health-os__state s-${rowTone}` }, mark(rowTone, { size: 14 }), stateWord(check, check.present))),
        check.value || check.reason || !check.known ? h("details", { class: "health-os__detail" },
          h("summary", null, t("security.health.more")),
          !check.known ? h("p", null, t("health.cap.lastknown", { word: stateWord(check, check.lastKnown), time: model.at === null ? "—" : fmtClock(model.at) })) : null,
          check.value ? h("p", null, extText(check.value, { t, title: false })) : null,
          check.reason ? h("p", null, reasonNode(check.reason, t)) : null) : null);
    })),
  ];
}


// ---------------------------------------------------------------- the view

/**
 * @param {HTMLElement} container
 * @param {{ store: object, client: object }} app
 */
export function createHealth(container, app) {
  let built = null;
  let resize = null;
  let lastCoverage = null;
  let last = null;
  const tabs = ["sources", "windows", "coverage", "capabilities"];
  const readTab = () => {
    const value = new URLSearchParams(location.hash.split("?")[1] ?? "").get("tab");
    return tabs.includes(value) ? value : "sources";
  };
  let tab = readTab();
  const sourceOpen = new Set();
  const onHash = () => { if (/^#\/health(?:\?|$)/.test(location.hash)) { tab = readTab(); if (last) update(last); } };
  window.addEventListener("hashchange", onHash);
  // the technical identifiers under «Журнал и политика»: open or folded, kept across re-renders
  const tech = { open: false, set: (open) => { tech.open = open; } };
  const openDocs = (page) => app.client.ui("open_docs", page);

  function block(id, tagKey, titleKey, subKey, t, body, aside = null) {
    return h("section", { class: "block ov__block", "aria-labelledby": id },
      h("header", { class: "block__head" },
        h("span", { class: "kicker block__tag" }, t(tagKey)),
        h("h2", { class: "block__title", id }, t(titleKey), subKey ? h("span", { class: "block__sub" }, t(subKey)) : null),
        aside ?? h("div", { class: "block__aside" })),
      body);
  }

  function build(t) {
    resize?.disconnect();
    const fieldSlot = h("div", { class: "ov__slot" });
    const linkSlot = h("section", { class: "srcs health__link", "aria-labelledby": "health-link-title" });
    const journalSlot = h("section", { class: "srcs health__journal", "aria-labelledby": "health-journal-title" });
    const ledgerSlot = h("div", { class: "block__body health__ledger" });
    const refuseSlot = h("div", { class: "block__body" });
    const legendSlot = h("div", { class: "block__body" });
    const covHost = h("div", { class: "health-cov" });
    const covText = h("p", { class: "sr" });
    const covFoot = h("div", { class: "feed__foot health-cov__foot" });
    const capSlot = h("div", { class: "block__body health__caps" });
    const windowsSlot = h("div", { class: "block__body health-os" });
    const tabsSlot = h("div", { class: "health-tabs" });
    const alertSlot = h("div", { class: "health-alert-slot" });
    const diagnostics = h("details", { class: "health-diagnostics" },
      h("summary", { dataset: { focusKey: "health-diagnostics" } }, icon("sliders", { size: 16 }), t("health.diagnostics")),
      h("div", { class: "health-diagnostics__grid" }, linkSlot, journalSlot), refuseSlot, legendSlot);

    mount(container,
      fieldSlot,
      h("div", { class: "health__main" },
        alertSlot, tabsSlot,
        block("health-src-title", "health.src.tag", "health.src.title", null, t, ledgerSlot),
        block("health-windows-title", "security.tab", "security.title", null, t, windowsSlot,
          h("div", { class: "block__aside" }, h("button", { type: "button", class: "btn btn--quiet btn--sm", dataset: { focusKey: "windows-security" },
            on: { click: () => app.client.ui("open_windows_security", null) } }, icon("sliders", { size: 14 }), t("security.settings")))),
        block("health-cov-title", "health.cov.tag", "health.cov.title", "health.cov.sub", t, [covHost, covText, covFoot]),
        block("health-cap-title", "health.cap.tag", "health.cap.title", "health.cap.sub", t, capSlot), diagnostics));

    if (typeof ResizeObserver === "function") {
      let width = 0;
      resize = new ResizeObserver(() => {
        const next = Math.floor(covHost.clientWidth);
        if (next !== width && lastCoverage) {
          width = next;
          mount(covHost, drawCoverage(covHost, lastCoverage.model, lastCoverage.ctx), coverageLegend(lastCoverage.ctx.t, lastCoverage.model));
        }
      });
      resize.observe(covHost);
    }
    built = { locale: t.locale, fieldSlot, linkSlot, journalSlot, ledgerSlot, refuseSlot, legendSlot, covHost, covText, covFoot, capSlot, windowsSlot, tabsSlot, alertSlot,
      panels: ["health-src-title", "health-windows-title", "health-cov-title", "health-cap-title"].map((id) => container.querySelector(`[aria-labelledby="${id}"]`)) };
  }

  function update(props) {
    last = props;
    const { state, status, nowUtcMs, t, loads } = props;
    if (!built || built.locale !== t.locale) build(t);
    renderIfChanged(built.tabsSlot, `${t.locale}|${tab}`, () => segmented({
      label: t("health.title"), value: tab, focusKey: "health-tab",
      options: tabs.map((value, index) => ({ value, label: t(value === "windows" ? "security.tab" : `health.tab.${value}`), icon: ["service", "shield", "chart", "shield"][index] })),
      onChange: (value) => { tab = value; history.replaceState(null, "", `#/health?tab=${value}`); update(last); },
    }));
    built.panels.forEach((panel, index) => { panel.hidden = tabs[index] !== tab; });
    const ctx = { t, state, status, nowUtcMs, tech, sourceOpen };
    const ageKey = status.fresh ? "" : typeof status.ageMs === "number" ? fmtAge(status.ageMs, t) : "-";
    const hb = state.heartbeat;
    const windows = securityStatus(hb, status, nowUtcMs);
    renderIfChanged(built.windowsSlot, [t.locale, windows.fresh, JSON.stringify(hb?.os_security), Math.floor(nowUtcMs / 30_000)].join("|"),
      () => windowsProtection(windows, ctx));
    const srcKey = (hb?.sources ?? []).map((entry) => `${entry.source}:${entry.state}:${entry.since_utc_ms}:${entry.reason}:${entry.lost_events}`).join(",");

    // ---- top band
    const summary = observationSummary(state, status);
    const ledger = sourceLedger(state, status);
    renderIfChanged(built.fieldSlot, [t.locale, status.mode, ageKey, srcKey, summary.lastCheckUtcMs, summary.oldestSelftestUtcMs, summary.newestSelftestUtcMs].join("|"),
      () => buildField(summary, ledger, ctx));
    renderIfChanged(built.linkSlot, [t.locale, status.mode, status.reason, ageKey, fmtAge(status.ageMs ?? 0, t), state.link.state, state.verdict?.fresh, state.verdict?.reason,
      state.service?.version, state.service?.devMode, state.host?.devMode, hb?.utc_ms].join("|"), () => buildLink(ctx));
    renderIfChanged(built.journalSlot, [t.locale, status.fresh, hb?.boot, hb?.generation, hb?.beat, hb?.journal_seq, hb?.journal_head, hb?.policy_version, hb?.mode,
      state.dropped.envelopes, state.dropped.messages, hb ? fmtMoment(hb.utc_ms, nowUtcMs) : ""].join("|"), () => buildJournal(ctx));

    // ---- sources
    const minute = Math.floor(nowUtcMs / 60_000);
    const tick = Math.floor(nowUtcMs / 10_000);
    renderIfChanged(built.ledgerSlot, [t.locale, status.mode, ageKey, srcKey, tick, minute].join("|"), () =>
      sourceList(ledger, ctx));
    // what the service could not do since it started (model v5 counters)
    const refusals = counterRows(state.serviceStatus, status);
    renderIfChanged(built.refuseSlot, [t.locale, status.fresh, refusals.received, refusals.known, refusals.atUtcMs, minute,
      refusals.rows.map((row) => row.value).join(",")].join("|"), () => serviceRefusals(refusals, ctx));
    renderIfChanged(built.alertSlot, [t.locale, status.fresh, refusals.atUtcMs, state.dropped.envelopes, state.dropped.messages,
      refusals.rows.map((row) => row.value).join(",")].join("|"), () => serviceAlerts(refusals, ctx));
    renderIfChanged(built.legendSlot, t.locale, () => stateLegend(t, openDocs));

    // ---- coverage of the last hour
    // the loaded records tell a partial stretch narrowed by a setting from a problem one
    const model = coverageLanes({ activity: state.activity, heartbeat: hb, status, nowUtcMs, records: state.records });
    const covKey = [t.locale, status.mode, Math.floor(nowUtcMs / 30_000), model ? JSON.stringify(model.lanes) : (loads?.activity ?? "-")].join("|");
    if (built.covHost.__key !== covKey) {
      built.covHost.__key = covKey;
      if (model) {
        lastCoverage = { model, ctx };
        mount(built.covHost, drawCoverage(built.covHost, model, ctx), coverageLegend(t, model));
        built.covText.textContent = coverageText(model, t);
      } else {
        lastCoverage = null;
        mount(built.covHost, loadingState(loads?.activity === "failed" ? t("health.cov.failed") : t("health.cov.loading")));
        built.covText.textContent = "";
      }
      mount(built.covFoot, h("span", null, t("health.cov.foot")));
    }

    // ---- capabilities
    const caps = capabilityRows(hb, status);
    const capKey = [t.locale, status.mode, ageKey, srcKey, (hb?.capabilities ?? []).map((entry) => `${entry.capability}:${entry.enforcement}:${entry.sources.join("+")}`).join(",")].join("|");
    renderIfChanged(built.capSlot, capKey, () => [
      capabilityTable(caps.filter(row => row.sources.length > 0), ctx),
      caps.some((row) => row.impaired)
        ? h("p", { class: "health-cap__warn" }, h("i", { class: "health-cap__stripe", "aria-hidden": "true" }), h("span", null, t("health.cap.impaired.foot")))
        : null,
    ]);
  }

  return {
    update,
    destroy() {
      window.removeEventListener("hashchange", onHash);
      resize?.disconnect();
      resize = null;
      built = null;
      mount(container);
    },
  };
}

/** The common view factory name used by the router (main.js). */
export const createView = createHealth;
