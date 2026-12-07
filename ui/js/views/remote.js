// RADAR-13 · view 04 «Удалённый доступ и сеть».
//
// Top band, built by the same hand as the Overview: the citron field answers
// "is anyone connected remotely right now?", the cobalt field "how do we see
// remote access and the network?", and the paper column says what is seen and
// what is not (a third-party remote-control tool is not a Windows session; an
// installed agent is not an active session).
//
// Below, in the column the prompt cards never cover:
//   Сеансы Windows        the get_sessions reply as a table, with the time of the reply
//   Сеансы за час         lanes per remote session from the journal, gaps hatched,
//                         and the session records with pins that tie them to the lanes
//   Сетевые попытки       its whole presentation follows the enforcement of "net" in the
//                         heartbeat: "none" is a calm panel and nothing else; otherwise the
//                         attempts grouped per application, the deny → allow → retry model,
//                         the three statements of decision 0010, and port-sweep suspicions.
//   Входящие отказы       model v4, observation only: the inbound packets Windows' own filters
//                         dropped, per minute of the hour (InboundSummary, local network over
//                         internet, gaps of wfp_inbound hatched), the port-scan findings by scope
//                         (PortScan: local network = suspicion, internet = fact) and the state of
//                         the computer-wide scan events with the command that turns them on.
//                         Scan events off is a quiet partial (partial.js): calm cobalt, «narrowed
//                         by a setting», never the problem look; its minutes are hatched in cobalt.
//                         Model v4b: under the hour's sum, how many drops looked like late replies
//                         (InboundSummary.reply_shaped_drops) and were left out of the scan search;
//                         the facts list says what that rule misses.
//
// The pure decisions live in remote-model.js (tested in ui/tests/remote.test.mjs).

import * as clock from "../clock.js";
import { extText, figure, h, mount, parts, renderIfChanged, s } from "../dom.js";
import { fmtAge, fmtClock, fmtCompact, fmtDuration, fmtEndpoint, fmtInt, fmtMoment, safeText } from "../format.js";
import { processNameResolver } from "../store.js";
import { reasonWords, sourceName, sourceStateWord, U32_MAX } from "../sentences.js";
import { enforcementOf, SOURCES, sourceStateMark } from "../model.js";
import { isNarrowed } from "../partial.js";
import { appIdentity } from "../components/identity.js";
import { renderFeed } from "../components/feedlist.js";
import { icon, mark, segClass } from "../components/marks.js";
import { emptyState, loadingState } from "../components/states.js";
import { table } from "../components/table.js";
import { hint } from "../components/tooltip.js";
import {
  gapSpans, inboundModel, isRemoteActive, isServicesSession, mergeSpans, networkModel, personSessions, REMOTE_SOURCES, SESSION_WINDOW_MS,
  sessionFeedRows, sessionLanes, sessionsAreCurrent, sessionStatement, sourceHealth, SWEEP_DISTINCT_PORTS,
} from "./remote-model.js";

const SESSIONS_REFRESH_MS = 15_000;
const FEED_LIMIT = 8;
const GROUP_ROWS = 6;

const plain = (part) => (typeof part === "string" ? part : part?.code ?? part?.ext ?? "");
const lowerFirst = (text, locale) => (text.length > 0 ? text[0].toLocaleLowerCase(locale) + text.slice(1) : text);
const numberOf = (source) => SOURCES.indexOf(source) + 1;

/** "47 с назад, в 14:12:15" for the unknown presentation. */
function agedNote(status, nowUtcMs, t, key, noAgeKey) {
  if (typeof status.ageMs !== "number") return t(noAgeKey);
  return t(key, { age: fmtAge(status.ageMs, t), time: fmtClock(nowUtcMs - status.ageMs) });
}

/** The localised reason of a source state, or the code itself when this build does not know it. */
function reasonNode(reason, t) {
  if (typeof reason !== "string" || reason === "" || reason === "ok") return null;
  return h("span", { class: "reasonwords" }, parts(reasonWords(reason, t), { t }));
}

// ---------------------------------------------------------------- top band

function buildWhat(statement, ctx) {
  const { t, status, nowUtcMs } = ctx;
  const current = sessionsAreCurrent(statement);
  const replyTime = statement.replyAtUtcMs !== null ? fmtClock(statement.replyAtUtcMs) : null;
  if (!current) {
    let note;
    switch (statement.kind) {
      case "unknown_status":
        note = agedNote(status, nowUtcMs, t, "remote.what.unknown.stale", "remote.what.unknown.noage");
        break;
      case "unknown_source": {
        const wts = statement.wts;
        const reason = wts ? reasonNode(wts.reason, t) : null;
        note = wts
          ? [t("remote.what.unknown.source", { state: plain(sourceStateWord(wts.state, t)), time: fmtMoment(wts.since_utc_ms, nowUtcMs) }),
            reason ? [" ", t("remote.what.unknown.because"), " ", reason, "."] : null]
          : t("remote.what.unknown.missing");
        break;
      }
      case "outdated":
        note = t("remote.what.outdated.note", { time: fmtClock(statement.newerRecordUtcMs) });
        break;
      case "failed":
        note = t("remote.what.failed.note");
        break;
      default:
        note = t("remote.what.loading.note");
    }
    const say = statement.kind === "loading" ? t("remote.what.loading.say")
      : statement.kind === "failed" ? t("remote.what.failed.say")
        : statement.kind === "outdated" ? t("remote.what.outdated.say") : t("remote.what.unknown.say");
    const chips = statement.lastKnownActive !== null && replyTime !== null && statement.kind !== "loading"
      ? [h("li", { class: "chip" }, mark("unknown", { size: 14 }), t("remote.what.chip.lastknown", { n: statement.lastKnownActive, time: replyTime }))]
      : typeof status.ageMs === "number" && !status.fresh
        ? [h("li", { class: "chip" }, mark("unknown", { size: 14 }), t("overview.unknown.aged", { time: fmtClock(nowUtcMs - status.ageMs), age: fmtAge(status.ageMs, t) }))]
        : [];
    return h("article", { class: "ans ans--unknown s-unknown", "aria-label": t("remote.what.label") },
      h("header", { class: "ans__head" }, h("span", { class: "kicker" }, t("remote.what.kicker")), h("span", { class: "ans__win" }, t("state.unknown"))),
      h("div", { class: "ans__main" },
        h("p", { class: "ans__num", "aria-hidden": "true" }, "?"),
        h("div", { class: "ans__text" },
          h("h2", { class: "ans__say" }, say),
          h("p", { class: "ans__note" }, note))),
      h("ul", { class: "ans__chips" }, chips));
  }

  const active = statement.sessions.filter(isRemoteActive);
  // a cut reply (model v5, Sessions.more): the count is a lower bound and «none» is not known
  const cut = statement.truncated === true;
  const say = statement.kind === "none" ? t(cut ? "remote.what.none.cut" : "remote.what.none") : t("remote.what.active", { n: active.length });
  const chips = statement.kind === "active"
    ? active.slice(0, 3).map((session) => h("li", { class: "chip s-fact" }, mark("fact", { size: 14 }),
      t("remote.what.chip.session", { n: String(session.session) }), " ",
      session.clientAddress ? extText(session.clientAddress, { max: 28, t }) : t("remote.what.chip.noaddr")))
    : [
      // the services session (0) and a listener are not sessions a person is in (remote-model.js personSessions)
      h("li", { class: "chip is-zero" }, mark("fact", { size: 14 }), t("remote.what.chip.sessions", { n: personSessions(statement.sessions).length })),
      statement.listening ? h("li", { class: "chip is-zero" }, icon("remote", { size: 14 }), t("remote.what.chip.listening")) : null,
    ];
  return h("article", { class: "ans ans--what remote__what", "aria-label": t("remote.what.label") },
    h("header", { class: "ans__head" },
      h("span", { class: "kicker" }, t("remote.what.kicker")),
      h("span", { class: "ans__win" }, t("remote.what.at", { time: replyTime ?? "--:--" }))),
    h("div", { class: "ans__main" },
      h("p", { class: "ans__num", "aria-hidden": "true" }, cut ? h("span", { class: "ans__ge" }, "≥") : null, figure(fmtInt(active.length, t.locale))),
      h("div", { class: "ans__text" },
        h("h2", { class: "ans__say" },
          statement.kind === "active" ? h("span", { class: "sr" }, `${cut ? `${t("overview.what.atleast")} ` : ""}${active.length} `) : null, say),
        h("p", { class: "ans__note" }, statement.kind === "none" ? t("remote.what.none.note") : t("remote.what.active.note"),
          cut ? ` ${t("remote.what.truncated")}` : null))),
    h("ul", { class: "ans__chips" }, chips));
}

function buildHow(ctx) {
  const { t, status, heartbeat } = ctx;
  const rows = REMOTE_SOURCES.map((source) => ({ source, number: numberOf(source), health: sourceHealth(heartbeat, source) }));
  if (!status.fresh) {
    return h("article", { class: "ans ans--unknown s-unknown", "aria-label": t("remote.how.label") },
      h("header", { class: "ans__head" }, h("span", { class: "kicker" }, t("remote.how.kicker")), h("span", { class: "ans__win" }, t("state.unknown"))),
      h("div", { class: "ans__main" },
        h("p", { class: "ans__num", "aria-hidden": "true" }, "?"),
        h("div", { class: "ans__text" },
          h("h2", { class: "ans__say" }, t("remote.how.unknown.say")),
          h("p", { class: "ans__note" }, t("remote.how.unknown.note")))),
      h("ol", { class: "ans__segs" }, rows.map((row) => {
        const label = t("overview.how.seg", { n: row.number, source: plain(sourceName(row.source, t)), state: t("srcstate.unknown") });
        return hint(h("li", { class: "seg-src", tabindex: "0", "aria-label": label },
          h("span", { class: "seg-src__plate" }, h("span", { class: "seg-src__n", "aria-hidden": "true" }, String(row.number)), mark("unknown", { size: 14 }))), label);
      })));
  }
  // A source narrowed by a setting (a quiet partial, partial.js) is not "not working as it should":
  // counted apart, as on the overview; the figure counts the sources that work fully.
  const narrowedRows = rows.filter((row) => row.health && isNarrowed(row.health.state, row.health.reason ?? null));
  const working = rows.filter((row) => row.health?.state === "working").length;
  const impaired = rows.filter((row) => row.health?.state !== "working" && !narrowedRows.includes(row)).map((row) => t("overview.how.item", {
    source: lowerFirst(plain(sourceName(row.source, t)), t.locale),
    state: row.health ? plain(sourceStateWord(row.health.state, t)) : t("remote.how.not_reported"),
  })).join("; ");
  const narrowed = narrowedRows.map((row) => lowerFirst(plain(sourceName(row.source, t)), t.locale)).join(", ");
  const say = working === rows.length ? t("remote.how.all")
    : working + narrowedRows.length === rows.length ? t("remote.how.all.narrowed")
      : t("remote.how.some", { n: working });
  const remoteWord = lowerFirst(t(`enf.${ctx.enforcement.remote}`), t.locale);
  const netWord = lowerFirst(t(`enf.${ctx.enforcement.net}`), t.locale);
  return h("article", { class: "ans ans--how on-cobalt", "aria-label": t("remote.how.label") },
    h("header", { class: "ans__head" }, h("span", { class: "kicker" }, t("remote.how.kicker")), h("span", { class: "ans__win" }, t("overview.how.now"))),
    h("div", { class: "ans__main" },
      h("p", { class: "ans__num", "aria-hidden": "true" }, figure(fmtInt(working, t.locale)), h("small", null, t("overview.how.of", { n: rows.length }))),
      h("div", { class: "ans__text" },
        h("h2", { class: "ans__say" }, h("span", { class: "sr" }, `${working} ${t("overview.how.of", { n: rows.length })} `), say),
        h("p", { class: "ans__note" },
          t("remote.how.enf", { remote: remoteWord, net: netWord }),
          ctx.enforcement.net === "prevent_before" ? ` ${t("enf.net_scope")}` : null, ".",
          impaired ? ` ${t("remote.how.gaps", { list: impaired })}` : null,
          narrowed ? ` ${t("remote.how.narrowed", { list: narrowed })}` : null))),
    h("ol", { class: "ans__segs" }, rows.map((row) => {
      const state = row.health?.state ?? null;
      const stateWord = state ? plain(sourceStateWord(state, t)) : t("srcstate.unknown");
      const label = t("overview.how.seg", { n: row.number, source: plain(sourceName(row.source, t)), state: stateWord });
      // a partial source by its reason (partial.js): narrowed by a setting, or a problem
      const markName = state === null ? "unknown" : sourceStateMark(state, row.health?.reason ?? null);
      const kind = segClass(markName, state);
      return hint(h("li", { class: ["seg-src", kind], tabindex: "0", "aria-label": label },
        h("span", { class: "seg-src__plate" },
          h("span", { class: "seg-src__n", "aria-hidden": "true" }, String(row.number)),
          h("span", { class: "seg-src__name", "aria-hidden": "true" }, plain(sourceName(row.source, t))),
          mark(markName, { size: 14 }))), label);
    })));
}

function buildSeen(t, openDocs) {
  const item = (iconName, tag, key) => h("li", { class: "remote-seen__item" },
    icon(iconName, { size: 16 }),
    h("div", null, h("span", { class: "kicker remote-seen__tag" }, t(tag)), h("p", null, t(key))));
  // Three statements only: the column must stay readable above the prompt cards that float over its lower part.
  // The caveat about the client's address lives next to the sessions table (remote.sess.note.client).
  return [
    h("header", { class: "srcs__head" },
      h("h2", { class: "kicker", id: "remote-seen-title" }, t("remote.seen.title")),
      h("button", { class: "more", type: "button", dataset: { focusKey: "remote-docs-states" }, on: { click: () => openDocs("properties/observation-states") } },
        t("remote.seen.docs"), icon("arrow", { size: 14 }))),
    h("ul", { class: "remote-seen__list", "aria-labelledby": "remote-seen-title" },
      item("remote", "remote.seen.yes.tag", "remote.seen.yes"),
      item("net", "remote.seen.tools.tag", "remote.seen.tools"),
      item("shield", "remote.seen.agent.tag", "remote.seen.agent")),
  ];
}

// ---------------------------------------------------------------- sessions table

const SESSION_MARK = { active: "fact", connected: "fact", disconnected: "unknown", listening: "live", idle: "unknown", other: "unknown", ended: "unknown" };

function sessionsTable(sessions, t, current) {
  const dash = () => h("span", { class: "remote-sess__none" }, "—");
  return table({
    label: t("remote.sess.title"),
    columns: [
      { key: "session", label: t("remote.sess.col.session"), head: true, render: (row) => [
        h("span", { class: "remote-sess__n" }, String(row.session)),
        row.station ? h("span", { class: "remote-sess__station" }, extText(row.station, { max: 24, t })) : h("span", { class: "remote-sess__station" }, t("remote.sess.no_station")),
      ] },
      { key: "state", label: t("remote.sess.col.state"), render: (row) => h("span", { class: ["remote-sess__state", `s-${current ? SESSION_MARK[row.state] : "unknown"}`] },
        mark(current ? SESSION_MARK[row.state] : "unknown", { size: 14 }),
        h("span", null, h("b", null, t(`remote.sstate.${row.state}`)),
          h("small", null, t(row.state === "listening" ? "remote.sess.kind.listener" : isServicesSession(row) ? "remote.sess.kind.services"
            : row.remote ? "remote.sess.kind.remote" : "remote.sess.kind.local")))) },
      // Who and from where, in one cell: the user, then the client as the client reported itself.
      { key: "who", label: t("remote.sess.col.who"), className: "remote-sess__who", render: (row) => {
        const client = row.clientName || row.clientAddress;
        if (!row.user && !client) return dash();
        return [
          row.user ? h("span", { class: "remote-sess__user" }, extText(row.user, { max: 32, t })) : null,
          client ? h("span", { class: "remote-sess__from" },
            h("span", { class: "remote-sess__k" }, t("remote.sess.from")), " ",
            row.clientAddress ? extText(fmtEndpoint(row.clientAddress, 0), { max: 40, t }) : null,
            row.clientAddress && row.clientName ? " · " : null,
            // A NetBIOS name has at most 15 characters: anything longer is cut in the middle (the full text is in the title).
            row.clientName ? extText(row.clientName, { max: 24, t }) : null) : null,
        ];
      } },
    ],
    rows: sessions,
    rowClass: (row) => (current && isRemoteActive(row) ? "is-hot" : null),
  });
}

// ---------------------------------------------------------------- the hour per session

const TL = { rail: 30, laneH: 20, pitch: 38, coverH: 6, pin: 20, gap: 14 };

/**
 * The hatch of a gap run: red where nothing was observed, a lighter red where the source observed in
 * part for a problem, grey where it did not confirm it works, cobalt where a setting narrowed it or the
 * service was stopped on purpose; a stretch of unknown state (the status is old) is not hatched, and
 * the time before the journal (model v5) is the plain paper.
 */
function gapHatchClass(kind) {
  if (kind === "before") return "c-before";
  return kind === "hard" || kind === "partial" || kind === "soft" || kind === "narrowed" || kind === "stopped" ? `c-gap--${kind}` : "c-cover--unknown";
}

function drawTimeline(host, model, t) {
  const style = getComputedStyle(host);
  const gutter = parseFloat(style.getPropertyValue("--gutter-w")) || 104;
  const width = Math.max(320, Math.floor(host.clientWidth));
  const narrow = width < 760;
  const padRight = narrow ? 12 : 20;
  // Room for the widest label («Сеанс 2 отключён»): Golos 12 px up to ~7.6 px a letter, the state tag
  // in mono condensed 12 px ~6.5 px a letter, estimated generously from the text itself.
  const widest = Math.max(0, ...model.lanes.map((lane) => {
    const last = lane.segments.at(-1);
    return 10 + t("remote.tl.lane", { n: String(lane.session) }).length * 7.6 + (last ? 6 + t(`remote.sstate.${last.state}`).length * 6.5 : 0);
  }), model.lanes.length === 0 ? 10 + t("remote.tl.none.lane").length * 7.6 : 0);
  const labelW = Math.min(Math.max(narrow ? 132 : 168, widest + 4), Math.round(width * 0.4));
  const plotL = gutter;
  const plotR = width - labelW - padRight;
  const { fromUtcMs, nowUtcMs } = model;
  const x = (utc) => plotL + ((Math.max(fromUtcMs, Math.min(nowUtcMs, utc)) - fromUtcMs) / (nowUtcMs - fromUtcMs)) * (plotR - plotL);
  const lanes = model.lanes.length > 0 ? model.lanes : [null];
  const lanesTop = TL.rail + TL.gap;
  const lanesBottom = lanesTop + lanes.length * TL.pitch - (TL.pitch - TL.laneH);
  const coverTop = lanesBottom + 14;
  const axisY = coverTop + TL.coverH + 17;
  const height = axisY + 8;
  const svg = s("svg", { class: "remote-tl__svg", width, height, viewBox: `0 0 ${width} ${height}`, "aria-hidden": "true", focusable: "false" });

  // grid every ten minutes
  const grid = s("g", null);
  const ticks = s("g", null);
  const ten = 10 * 60_000;
  for (let at = Math.ceil(fromUtcMs / ten) * ten; at <= nowUtcMs; at += ten) {
    const tx = Math.round(x(at)) + 0.5;
    grid.append(s("line", { class: "c-grid", x1: tx, x2: tx, y1: lanesTop - 4, y2: coverTop + TL.coverH }));
    if (tx > plotL + 14 && tx < plotR - 14) ticks.append(s("text", { class: "c-tick c-tick--x", x: tx, y: axisY }, fmtClock(at, { seconds: false })));
  }

  const body = s("g", null);
  lanes.forEach((lane, index) => {
    const top = lanesTop + index * TL.pitch;
    const mid = top + TL.laneH / 2;
    body.append(s("rect", { class: "c-lane", x: plotL, y: top, width: plotR - plotL, height: TL.laneH }));
    if (lane === null) {
      body.append(s("text", { class: "c-lanelabel c-lanelabel--off", x: plotR + 10, y: top + TL.laneH - 3 }, t("remote.tl.none.lane")));
      return;
    }
    for (const segment of lane.segments) {
      // An ended session has no line after its end: the change tick marks the moment.
      if (segment.state === "ended") continue;
      const x1 = x(segment.fromUtcMs);
      const x2 = Math.max(x1 + 2, x(segment.toUtcMs));
      const thick = segment.state === "active" || segment.state === "connected";
      body.append(thick
        ? s("rect", { class: ["remote-tl__seg", `remote-tl__seg--${segment.state}`, segment.confirmed ? null : "is-unconfirmed"], x: x1, y: top, width: x2 - x1, height: TL.laneH })
        : s("line", { class: ["remote-tl__rest", segment.confirmed ? null : "is-unconfirmed"], x1, x2, y1: mid, y2: mid }));
    }
    for (const change of lane.changes) {
      const cx = Math.round(x(change.atUtcMs)) + 0.5;
      body.append(s("line", { class: "remote-tl__tick", x1: cx, x2: cx, y1: top - 4, y2: top + TL.laneH + 4 }));
    }
    const last = lane.segments.at(-1);
    body.append(s("text", { class: "c-lanelabel", x: plotR + 10, y: top + TL.laneH - 5 },
      t("remote.tl.lane", { n: String(lane.session) }),
      last ? s("tspan", { class: "c-lanetag", dx: 6 }, t(`remote.sstate.${last.state}`)) : null));
  });

  // hatch over every lane where sessions were not observed
  const gaps = s("g", null);
  for (const run of model.gaps) {
    const x1 = x(run.fromUtcMs);
    const x2 = Math.max(x1 + 1.5, x(run.toUtcMs));
    const cls = gapHatchClass(run.kind);
    // no veil before the journal: nothing was promised there (the track below stays empty too)
    if (run.kind !== "unknown" && run.kind !== "before") gaps.append(s("rect", { class: ["remote-tl__veil", cls], x: x1, y: lanesTop - 4, width: x2 - x1, height: lanesBottom - lanesTop + 8 }));
  }

  // coverage track: observed / not observed
  const cover = s("g", null);
  let cursor = fromUtcMs;
  for (const run of model.gaps) {
    if (run.fromUtcMs > cursor) cover.append(s("rect", { class: "c-cover", x: x(cursor), y: coverTop, width: Math.max(1, x(run.fromUtcMs) - x(cursor)), height: TL.coverH }));
    const cls = gapHatchClass(run.kind);
    if (run.kind !== "before") cover.append(s("rect", { class: cls, x: x(run.fromUtcMs), y: coverTop, width: Math.max(1.5, x(run.toUtcMs) - x(run.fromUtcMs)), height: TL.coverH }));
    cursor = Math.max(cursor, run.toUtcMs);
  }
  if (cursor < nowUtcMs) cover.append(s("rect", { class: "c-cover", x: x(cursor), y: coverTop, width: Math.max(1, x(nowUtcMs) - x(cursor)), height: TL.coverH }));
  cover.append(s("text", { class: "c-lanelabel c-lanelabel--off", x: plotR + 10, y: coverTop + TL.coverH + 1 }, t("remote.tl.cover")));

  // where the journal begins (model v5): a neutral dashed line, no hatch before it
  const before = model.gaps.find((run) => run.kind === "before" && run.toUtcMs < nowUtcMs);
  if (before) {
    const jx = Math.round(x(before.toUtcMs)) + 0.5;
    const left = jx - plotL > (plotR - plotL) / 2;
    cover.append(
      s("line", { class: "c-jstart", x1: jx, x2: jx, y1: lanesTop - 10, y2: coverTop + TL.coverH }),
      s("text", { class: ["c-jstart__label", left ? "c-jstart__label--left" : null], x: left ? jx - 6 : jx + 6, y: lanesTop - 6 },
        t("overview.act.jstart", { time: fmtClock(before.toUtcMs, { seconds: false }) })));
  }

  // pins of the session records, in a rail above the lanes
  const pins = s("g", null);
  const placed = [];
  for (const pin of [...model.pins].sort((a, b) => a.atUtcMs - b.atUtcMs)) {
    let cx = Math.round(x(pin.atUtcMs));
    for (const other of placed) if (Math.abs(cx - other) < TL.pin + 2) cx = other + TL.pin + 2;
    placed.push(cx);
    pins.append(s("g", { class: ["remote-tl__pin", `s-${pin.state}`] },
      s("line", { class: "c-stem", x1: cx + 0.5, x2: Math.round(x(pin.atUtcMs)) + 0.5, y1: TL.rail - 6, y2: lanesTop + pin.lane * TL.pitch }),
      s("rect", { class: "c-pin__box", x: cx - TL.pin / 2 + 0.5, y: 2.5, width: TL.pin, height: TL.pin, rx: 5 }),
      s("text", { class: "c-pin__n", x: cx + 0.5, y: 16.5 }, String(pin.n))));
  }

  // now
  const nowX = Math.round(x(nowUtcMs));
  const now = s("g", null,
    s("line", { class: "c-now-line", x1: nowX + 0.5, x2: nowX + 0.5, y1: lanesTop - 8, y2: coverTop + TL.coverH }),
    s("circle", { class: model.fresh ? "c-now-dot" : "c-now-dot c-now-dot--unknown", cx: nowX + 0.5, cy: lanesTop - 8, r: 5 }),
    s("text", { class: "c-now-label", x: plotR + 10, y: lanesTop - 4 }, `${t("overview.act.now")} ${fmtClock(nowUtcMs, { seconds: false })}`));

  svg.append(grid, body, gaps, cover, ticks, pins, now);
  return svg;
}

/** A sentence per lane for screen readers: the svg itself is hidden from them. */
function timelineText(model, t) {
  // where the journal begins inside the hour (model v5), as the dashed marker shows it
  const before = (model.gaps ?? []).find((run) => run.kind === "before" && run.toUtcMs < model.nowUtcMs);
  const start = before ? `${t("overview.what.jstart", { time: fmtClock(before.toUtcMs, { seconds: false }) })} ` : "";
  if (model.lanes.length === 0) return `${start}${t("remote.tl.none.sr")}`;
  return start + model.lanes.map((lane) => {
    const spans = lane.segments.filter((segment) => segment.toUtcMs > segment.fromUtcMs)
      .map((segment) => t("remote.tl.sr.span", { state: t(`remote.sstate.${segment.state}`), range: `${fmtClock(segment.fromUtcMs, { seconds: false })}–${fmtClock(segment.toUtcMs, { seconds: false })}` }));
    return t("remote.tl.sr.lane", { n: String(lane.session), spans: spans.join(", ") || t("remote.tl.sr.nospan") });
  }).join(" ");
}

// ---------------------------------------------------------------- network

const OUTCOME_STATE = { blocked: "prevented", cut: "fact", allowed: "fact" };

function attemptRow(attempt, ctx) {
  const { t, nowUtcMs } = ctx;
  const state = OUTCOME_STATE[attempt.outcome];
  // A field Windows did not report is said in words, never shown as "?" or as outbound.
  const endpoint = attempt.remoteAddress === null ? t("remote.net.addr.none") : fmtEndpoint(attempt.remoteAddress, attempt.remotePort ?? 0);
  const label = t("remote.net.row.label", {
    time: fmtClock(attempt.atUtcMs), outcome: t(`remote.net.outcome.${attempt.outcome}`), dir: t(`remote.net.dir.${attempt.direction}`),
    proto: attempt.protocol, endpoint,
  });
  return h("li", { class: ["remote-att", `s-${state}`] },
    h("button", {
      class: "remote-att__open sline", type: "button", "aria-haspopup": "dialog", "aria-label": label,
      dataset: { focusKey: `att:${attempt.seq}` }, on: { click: () => ctx.openRecord(attempt.seq, 1) },
    },
    h("time", { class: "remote-att__time" }, fmtMoment(attempt.atUtcMs, nowUtcMs)),
    h("span", { class: "remote-att__out" }, mark(state, { size: 14 }), h("span", { class: "sword" }, t(`remote.net.outcome.${attempt.outcome}`))),
    h("span", { class: "remote-att__dir" }, t(`remote.net.dir.${attempt.direction}`), " · ", h("span", { class: "tok" }, attempt.protocol)),
    h("span", { class: ["remote-att__end", attempt.remoteAddress === null ? "is-none" : null] },
      attempt.remoteAddress === null ? endpoint : extText(endpoint, { max: 46, t })),
    !attempt.processKnown ? h("span", { class: "remote-att__note" }, t("remote.net.row.noprocess")) : null));
}

function appGroup(group, ctx) {
  const { t } = ctx;
  const counts = [
    ["prevented", "remote.net.count.blocked", group.counts.blocked],
    ["fact", "remote.net.count.cut", group.counts.cut],
    ["fact", "remote.net.count.allowed", group.counts.allowed],
  ].filter(([, , n]) => n > 0);
  const identity = group.app
    ? appIdentity(group.app, { t, pathMax: 34, nameMax: 40 })
    : h("div", { class: "ident" },
      h("span", { class: "ident__tile", "aria-hidden": "true" }, "?"),
      h("div", { class: "ident__text" },
        h("div", { class: "ident__name" }, extText(group.name || "?", { max: 40, t })),
        h("div", { class: "ident__line" }, extText(group.image, { path: 34, class: "ident__path", t }))));
  const shown = group.attempts.slice(0, GROUP_ROWS);
  return h("article", { class: "remote-app" },
    h("header", { class: "remote-app__head" },
      identity,
      h("ul", { class: "remote-app__counts" }, counts.map(([state, key, n]) =>
        h("li", { class: ["chip", "chip--tint", `s-${state}`] }, mark(state, { size: 14 }), t(key, { n }))))),
    h("ol", { class: "remote-app__list" }, shown.map((attempt) => attemptRow(attempt, ctx))),
    group.attempts.length > shown.length
      ? h("p", { class: "remote-app__more" }, t("remote.net.group.more", { n: group.attempts.length - shown.length }))
      : null);
}

function modelSteps(t, openDocs) {
  const step = (n, key) => h("li", { class: "remote-steps__step" },
    h("span", { class: "remote-steps__n", "aria-hidden": "true" }, String(n)),
    h("div", null, h("b", null, t(`remote.net.step.${key}.title`)), h("p", null, t(`remote.net.step.${key}.text`))));
  return h("details", { class: "remote-steps compact-details" },
    h("summary", null, icon("net", { size: 16 }), t("remote.net.steps.title")),
    h("div", { class: "remote-steps__box" },
      h("ol", { class: "remote-steps__list" }, step(1, "deny"), step(2, "ask"), step(3, "retry")),
      h("p", { class: "remote-steps__foot" }, t("remote.net.steps.foot"), " ",
        h("button", { class: "more", type: "button", dataset: { focusKey: "remote-docs-0003" }, on: { click: () => openDocs("decisions/0003-no-driver-deny-retry") } },
          t("remote.net.steps.docs"), icon("arrow", { size: 14 })))));
}


function sweepBlock(sweeps, ctx) {
  const { t } = ctx;
  const head = h("h3", { class: "kicker remote-scan__title", id: "remote-scan-title" }, t("remote.scan.title"));
  if (sweeps.length === 0) {
    return h("section", { class: "remote-scan", "aria-labelledby": "remote-scan-title" }, head,
      h("p", { class: "remote-scan__none" }, t("remote.scan.none", { n: SWEEP_DISTINCT_PORTS })));
  }
  return h("section", { class: "remote-scan", "aria-labelledby": "remote-scan-title" }, head,
    h("ul", { class: "remote-scan__list" }, sweeps.map((sweep) => h("li", { class: "remote-scan__item s-attention" },
      h("div", { class: "ev__top" }, mark("attention", { size: 14 }), h("span", { class: "sword" }, t("state.attention.long")),
        h("span", { class: "remote-scan__at" }, fmtClock(sweep.atUtcMs))),
      h("p", { class: "remote-scan__say" }, parts(t.parts("remote.scan.say", {
        addr: { ext: sweep.remote }, n: sweep.ports, dur: fmtDuration(Math.max(1000, sweep.windowMs), t),
      }), { t })),
      h("div", { class: "ev__why" },
        h("div", null, h("h4", null, t("overview.feed.why")),
          h("ul", null,
            h("li", { class: "is-plain" }, t("remote.scan.why.count", { n: sweep.ports, limit: SWEEP_DISTINCT_PORTS })),
            h("li", { class: "is-plain" }, t("remote.scan.why.refused")))),
        h("div", null, h("h4", null, t("overview.feed.alt")),
          h("ul", null, ["discovery", "monitor", "client", "address"].map((key) => h("li", { class: "is-plain" }, t(`remote.scan.alt.${key}`))))),
        h("p", { class: "ev__score" }, t("remote.scan.who")))))));
}

// ---------------------------------------------------------------- inbound drops and port scans (model v4)

const IN = { barsH: 96, coverH: 6, gap: 10 };

/** Drops per minute of the last hour, stacked by scope; gaps hatched; scans marked on their minute. */
function drawInbound(host, model, t) {
  const style = getComputedStyle(host);
  const gutter = parseFloat(style.getPropertyValue("--gutter-w")) || 104;
  const width = Math.max(320, Math.floor(host.clientWidth));
  const padRight = width < 760 ? 12 : 20;
  const plotL = gutter;
  const plotR = width - padRight;
  const count = model.minutes.length;
  const slot = (plotR - plotL) / count;
  const barW = Math.max(2, Math.min(18, Math.floor(slot) - 2));
  const marksH = 20;
  const barsTop = marksH + 6;
  const barsBottom = barsTop + IN.barsH;
  const coverTop = barsBottom + IN.gap;
  const axisY = coverTop + IN.coverH + 17;
  const height = axisY + 8;
  const x = (index) => plotL + index * slot;
  const barX = (index) => Math.round(x(index) + (slot - barW) / 2);
  // a round top whose half is a whole number: 4, 6, 8, 10, then tens
  const yMax = model.max <= 10 ? Math.max(4, Math.ceil(model.max / 2) * 2) : Math.ceil(model.max / 10) * 10;
  const y = (value) => barsBottom - (value / yMax) * IN.barsH;
  const svg = s("svg", { class: "remote-in__svg", width, height, viewBox: `0 0 ${width} ${height}`, "aria-hidden": "true", focusable: "false" });

  // gaps behind the columns and on the coverage track: hatch only where the source did not observe fully
  // (red: not observed; grey: incompletely; cobalt: narrowed by the scan-events setting)
  model.minutes.forEach((minute, index) => {
    // before the journal (model v5): nothing drawn — no hatch, no track
    if (!minute.gap || minute.gap === "before") return;
    if (minute.gap === "unknown") {
      // the state is not known (the status is old): no hatch, the coverage track says "unknown"
      svg.append(s("rect", { class: "c-cover--unknown", x: x(index), y: coverTop, width: slot, height: IN.coverH }));
      return;
    }
    const cls = gapHatchClass(minute.gap);
    svg.append(s("rect", { class: cls, x: x(index), y: barsTop, width: slot, height: IN.barsH }));
    svg.append(s("rect", { class: cls, x: x(index), y: coverTop, width: slot, height: IN.coverH }));
  });
  model.minutes.forEach((minute, index) => {
    if (!minute.gap && minute.known && !minute.current && minute.fromUtcMs < model.nowUtcMs) {
      svg.append(s("rect", { class: "c-cover", x: x(index), y: coverTop, width: slot, height: IN.coverH }));
    }
  });
  for (const value of [yMax, yMax / 2]) {
    // compact above 10 000: a saturated minute (4 294 967 295) must still fit the hanging column
    svg.append(s("line", { class: "c-grid", x1: plotL, x2: plotR, y1: Math.round(y(value)) + 0.5, y2: Math.round(y(value)) + 0.5 }),
      s("text", { class: "c-tick c-tick--y", x: plotL - 10, y: Math.round(y(value)) + 4 }, fmtCompact(value, t.locale)));
  }
  svg.append(s("text", { class: "c-tick c-tick--y", x: plotL - 10, y: barsBottom + 4 }, "0"));
  // columns: internet below, local network on top (the darker violet)
  model.minutes.forEach((minute, index) => {
    if (minute.gap === "before") return;
    if (minute.drops === null) {
      svg.append(s("rect", { class: "c-cell c-cell--unknown", x: barX(index) + 0.5, y: barsBottom - 10.5, width: barW - 1, height: 10 }));
      return;
    }
    if (minute.drops === 0) return;
    const internetTop = Math.min(Math.round(y(minute.internet)), barsBottom - (minute.internet > 0 ? 2 : 0));
    // the light internet violet never stands alone: a 1 px fact-mid edge, inset half a pixel so it stays crisp
    if (minute.internet > 0) svg.append(s("rect", { class: "remote-in__net", x: barX(index) + 0.5, y: internetTop + 0.5, width: Math.max(1, barW - 1), height: Math.max(1, barsBottom - internetTop - 1) }));
    if (minute.lan > 0) {
      const lanTop = Math.min(Math.round(y(minute.internet + minute.lan)), internetTop - 2);
      svg.append(s("rect", { class: "remote-in__lan", x: barX(index), y: lanTop, width: barW, height: internetTop - lanTop }));
    }
  });
  svg.append(s("line", { class: "c-base", x1: plotL, x2: plotR, y1: barsBottom + 0.5, y2: barsBottom + 0.5 }));
  // scans on their minute: the suspicion mark for the local network, the fact mark for the internet
  for (const scan of [...model.scans.internet, ...model.scans.lan]) {
    const index = Math.floor((scan.atUtcMs - model.fromUtcMs) / 60_000);
    if (index < 0 || index >= count) continue;
    const cx = Math.round(x(index) + slot / 2);
    const cy = marksH / 2 + 2;
    const state = scan.scope === "lan" ? "attention" : "fact";
    const glyph = mark(state, { size: 14 });
    glyph.setAttribute("x", String(cx - 7));
    glyph.setAttribute("y", String(cy - 7));
    svg.append(s("line", { class: "c-grid", x1: cx + 0.5, x2: cx + 0.5, y1: cy + 9, y2: barsTop }),
      s("g", { class: ["c-lanemark", `s-${state}`] }, s("circle", { class: "c-lanemark__bg", cx, cy, r: 9 }), glyph));
  }
  // time axis: on the round ten minutes, like the session timeline above
  for (let index = 0; index <= count; index += 1) {
    const at = model.fromUtcMs + index * 60_000;
    if (at % 600_000 !== 0) continue;
    const tx = Math.round(x(index)) + 0.5;
    svg.append(s("line", { class: "c-grid", x1: tx, x2: tx, y1: barsBottom, y2: coverTop + IN.coverH }));
    if (tx > plotL + 14 && tx < plotR - 14) svg.append(s("text", { class: "c-tick c-tick--x", x: tx, y: axisY }, fmtClock(at, { seconds: false })));
  }
  return svg;
}

/** The hour's sum of drops: a lower bound («не меньше») when a minute's counter saturated. */
function inboundSum(model, t) {
  const params = { lan: fmtInt(model.totals.lan, t.locale), internet: fmtInt(model.totals.internet, t.locale) };
  return model.totals.saturated
    ? t("remote.in.sum.atleast", { ...params, n: fmtInt(model.totals.drops, t.locale) })
    : t("remote.in.sum", { ...params, n: model.totals.drops });
}

/**
 * The part of the hour's drops that looked like late replies to this computer's own connections
 * (model v4b): left out of the port-scan search. Null when there were none.
 */
function inboundReplyShaped(model, t) {
  if (!(model.totals.replyShaped > 0)) return null;
  // a minute's counter at u32::MAX saturated: the sum is a lower bound, said as such (like the drops above)
  return t(model.totals.replyShapedSaturated ? "remote.in.reply_shaped.atleast" : "remote.in.reply_shaped", { n: fmtInt(model.totals.replyShaped, t.locale) });
}

function inboundLegend(model, t) {
  // a key for each hatch the chart draws: red where the source did not observe, a lighter red where it
  // observed incompletely for a problem, grey where it did not confirm it works, cobalt where the
  // scan-events setting narrowed it
  const hard = model.minutes.some((minute) => minute.gap === "hard");
  const partial = model.minutes.some((minute) => minute.gap === "partial");
  const soft = model.minutes.some((minute) => minute.gap === "soft");
  const narrowed = model.minutes.some((minute) => minute.gap === "narrowed");
  const stopped = model.minutes.some((minute) => minute.gap === "stopped");
  const reply = inboundReplyShaped(model, t);
  return [
    h("div", { class: "act__legend remote-in__legend" },
      h("span", { class: "act__key" }, h("i", { class: "act__sw remote-in__sw--net" }), t("remote.in.key.internet")),
      h("span", { class: "act__key" }, h("i", { class: "act__sw remote-in__sw--lan" }), t("remote.in.key.lan")),
      hard ? h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--hard" }), t("remote.in.key.hard")) : null,
      partial ? h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--partial" }), t("remote.in.key.partial")) : null,
      soft ? h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--soft" }), t("remote.in.key.gap")) : null,
      narrowed ? h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--narrowed" }), t("remote.in.key.narrowed")) : null,
      stopped ? h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--narrowed" }), t("overview.act.key.stopped")) : null,
      model.totals.saturated ? h("span", { class: "act__key" }, t("remote.in.saturated", { max: fmtInt(U32_MAX, t.locale) })) : null,
      h("span", { class: "act__sum" }, inboundSum(model, t))),
    // the sum's subset, said right under it: these drops did not count towards any scan finding below
    reply ? h("p", { class: "remote-in__reply" }, reply) : null,
  ];
}

/** The chart for screen readers: the svg itself is hidden from them. */
function inboundText(model, t) {
  const gaps = model.minutes.filter((minute) => minute.gap === "hard" || minute.gap === "partial" || minute.gap === "soft" || minute.gap === "narrowed"
    || minute.gap === "stopped").length;
  const unknown = model.minutes.filter((minute) => minute.drops === null).length;
  return [
    t("remote.in.sr", { n: model.totals.drops, lan: fmtInt(model.totals.lan, t.locale), internet: fmtInt(model.totals.internet, t.locale) }),
    model.totals.saturated ? t("remote.in.saturated", { max: fmtInt(U32_MAX, t.locale) }) : "",
    inboundReplyShaped(model, t) ?? "",
    t("remote.in.sr.scans", { lan: fmtInt(model.scans.lan.length, t.locale), internet: fmtInt(model.scans.internet.length, t.locale) }),
    gaps > 0 ? t("remote.in.sr.gaps", { n: gaps }) : "",
    unknown > 0 ? t("remote.in.sr.unknown", { n: unknown }) : "",
  ].filter(Boolean).join(" ");
}

/** The scan-events line: on, off (with the honest explanation and the command), down, unknown. */
function inboundStatus(model, ctx) {
  const { t, status, nowUtcMs } = ctx;
  const { events, setting } = model;
  // `after` is a string of the journal: sanitised and bounded like every external value
  const changed = setting
    ? h("span", { class: "remote-in__changed" }, parts(t.parts("remote.in.changed", {
      time: fmtMoment(setting.at?.utc_ms ?? 0, nowUtcMs, { seconds: false }), seq: String(setting.seq),
      after: { code: typeof setting.body.after === "string" ? safeText(setting.body.after, { max: 24 }) : "?" },
    }), { t }))
    : null;
  if (events.state === "on") {
    return h("div", { class: "remote-in__status s-live" }, mark("live", { size: 16 }),
      h("div", null, h("b", null, t("remote.in.events.on")), " ", t("remote.in.events.on.text"), changed ? [" ", changed] : null));
  }
  if (events.state === "off") {
    // a deliberate limit of the configuration, nothing lost (partial.js: a quiet partial): calm, never the problem look
    return h("div", { class: "remote-in__status s-narrowed" }, mark("narrowed", { size: 16 }),
      h("div", null, h("b", null, t("remote.in.events.off")), " ",
        parts(t.parts("inbound.scan_events.explain", { command: { code: "radar13-service ctl scan-events enable" } }), { t }),
        changed ? [" ", changed] : null));
  }
  if (events.state === "down") {
    return h("div", { class: "remote-in__status s-problem" }, mark("problem", { size: 16 }),
      h("div", null, h("b", null, t("remote.in.events.down", { state: plain(sourceStateWord(events.health.state, ctx.t)) })), " ", reasonNode(events.health.reason, t)));
  }
  if (!events.reported) {
    return h("div", { class: "remote-in__status s-unknown" }, mark("unknown", { size: 16 }), h("div", null, h("b", null, t("remote.in.events.none"))));
  }
  return h("div", { class: "remote-in__status s-unknown" }, mark("unknown", { size: 16 }),
    h("div", null, h("b", null, t("remote.in.events.unknown")), " ",
      agedNote(status, nowUtcMs, t, "remote.in.events.unknown.aged", "remote.in.events.unknown.noage")));
}

function scannerItem(scan, ctx) {
  const { t, nowUtcMs } = ctx;
  const state = scan.scope === "lan" ? "attention" : "fact";
  const what = scan.sweep
    ? t("remote.in.scan.sweep", { n: scan.sweep.ports, duration: fmtDuration(scan.sweep.window_ms, t) })
    : t("remote.in.scan.slow", { n: scan.scanner?.failed ?? 0, duration: fmtDuration(scan.scanner?.span_ms ?? 0, t) });
  return h("li", { class: ["remote-in__scan", `s-${state}`] },
    h("button", { class: "remote-in__open", type: "button", dataset: { focusKey: `scan:${scan.seq}` }, on: { click: () => ctx.openRecord(scan.seq, 1) } },
      mark(state, { size: 14 }),
      h("span", { class: "remote-in__addr" }, extText(scan.address, { t, max: 46 })),
      h("span", { class: "remote-in__what" }, what),
      h("time", { class: "remote-in__at" }, fmtMoment(scan.atUtcMs, nowUtcMs, { seconds: false }))));
}

function scannerLists(model, ctx) {
  const { t } = ctx;
  // "none" is said only as far as the source saw: fully, firewall drops only, not observing now, or not known
  const noneKey = { on: "remote.in.col.none", off: "remote.in.col.none.partial", down: "remote.in.col.down" }[model.events.state]
    ?? "remote.in.col.unknown";
  const seen = model.events.state === "on" || model.events.state === "off";
  const list = (scope) => {
    const items = model.scans[scope];
    // a zero in the head is a claim: without observation the count of an empty list is not known
    const count = items.length === 0 && !seen
      ? h("span", { class: "remote-in__count", title: t("remote.in.col.count.unknown") }, "—", h("span", { class: "sr" }, ` ${t("remote.in.col.count.unknown")}`))
      : h("span", { class: "remote-in__count" }, fmtInt(items.length, t.locale));
    return h("section", { class: ["remote-in__col", `remote-in__col--${scope}`], "aria-labelledby": `remote-in-${scope}` },
      h("h3", { class: "kicker remote-in__coltitle", id: `remote-in-${scope}` }, t(`remote.in.col.${scope}`), count),
      h("p", { class: "remote-in__colnote" }, t(`remote.in.col.${scope}.note`)),
      items.length > 0
        ? h("ul", { class: "remote-in__scans" }, items.slice(0, 6).map((scan) => scannerItem(scan, ctx)))
        : h("p", { class: "remote-in__none" }, t(noneKey)),
      items.length > 6 ? h("p", { class: "remote-in__more" }, t("remote.in.col.more", { n: items.length - 6 })) : null);
  };
  return h("div", { class: "remote-in__cols" }, list("lan"), list("internet"));
}


// ---------------------------------------------------------------- the view

/**
 * @param {HTMLElement} container
 * @param {{ store: object, client: object, openRecord: (seq: number, count: number) => void }} app
 */
export function createRemote(container, app) {
  let built = null;
  let resize = null;
  let lastTimeline = null;
  let lastInbound = null;
  const sessions = { load: "idle", atUtcMs: null, requestedMono: -Infinity, newestSeq: null, epoch: 0 };

  // A reply cached by an earlier visit has no time of its own here: ask again.
  app.store.dispatch({ type: "data/clear", kind: "sessions" });

  const openDocs = (page) => app.client.ui("open_docs", page);

  function requestSessions(force = false) {
    const state = app.store.getState();
    if (state.link.state !== "connected") return;
    const mono = clock.mono();
    if (sessions.load === "loading") return;
    if (!force && mono - sessions.requestedMono < SESSIONS_REFRESH_MS) return;
    sessions.load = "loading";
    sessions.requestedMono = mono;
    const epoch = ++sessions.epoch;
    app.client.request({ type: "get_sessions" }).then(() => {
      if (epoch !== sessions.epoch) return;
      sessions.load = "done";
      sessions.atUtcMs = clock.now();
    }, () => {
      if (epoch !== sessions.epoch) return;
      sessions.load = "failed";
    }).finally(() => { if (last) update(last); });
  }

  function build(t) {
    resize?.disconnect();
    const whatSlot = h("div", { class: "ov__slot" });
    const howSlot = h("div", { class: "ov__slot" });
    const seenSlot = h("section", { class: "srcs remote__seen", "aria-labelledby": "remote-seen-title" });
    const sessHead = h("div", { class: "block__aside remote__aside" });
    const sessBody = h("div", { class: "block__body remote__sess" });
    const tlHost = h("div", { class: "remote-tl" });
    const tlText = h("p", { class: "sr" });
    const feedSlot = h("div", { class: "ov__feed remote__feed" });
    const feedFoot = h("div", { class: "feed__foot" });
    const netAside = h("div", { class: "block__aside remote__aside" });
    const netBody = h("div", { class: "remote__net" });
    const inAside = h("div", { class: "block__aside remote__aside" });
    const inStatus = h("div", { class: "remote-in__head" });
    const inHost = h("div", { class: "remote-in" });
    const inText = h("p", { class: "sr" });
    const inBody = h("div", { class: "remote-in__body" });

    mount(container,
      h("h1", { class: "sr" }, t("remote.title")),
      h("div", { class: "ov__top remote__top" }, whatSlot, howSlot, seenSlot),
      h("div", { class: "remote__main" },
        h("section", { class: "block ov__block", "aria-labelledby": "remote-sess-title" },
          h("header", { class: "block__head" },
            h("span", { class: "kicker block__tag" }, t("remote.sess.tag")),
            h("h2", { class: "block__title", id: "remote-sess-title" }, t("remote.sess.title"),
              h("span", { class: "block__sub" }, t("remote.sess.sub"))),
            sessHead),
          sessBody),
        h("section", { class: "block ov__block", "aria-labelledby": "remote-tl-title" },
          h("header", { class: "block__head" },
            h("span", { class: "kicker block__tag" }, t("remote.tl.tag")),
            h("h2", { class: "block__title", id: "remote-tl-title" }, t("remote.tl.title"),
              h("span", { class: "block__sub" }, t("remote.tl.sub"))),
            h("div", { class: "block__aside" },
              h("a", { class: "more", href: "#/history", dataset: { focusKey: "remote-history" } }, t("remote.tl.all"), icon("arrow", { size: 14 })))),
          tlHost, tlText, feedSlot, feedFoot),
        h("section", { class: "block ov__block", "aria-labelledby": "remote-net-title" },
          h("header", { class: "block__head" },
            h("span", { class: "kicker block__tag" }, t("remote.net.tag")),
            h("h2", { class: "block__title", id: "remote-net-title" }, t("remote.net.title"),
              h("span", { class: "block__sub" }, t("remote.net.sub"))),
            netAside),
          netBody),
        h("section", { class: "block ov__block", "aria-labelledby": "remote-in-title" },
          h("header", { class: "block__head" },
            h("span", { class: "kicker block__tag" }, t("remote.in.tag")),
            h("h2", { class: "block__title", id: "remote-in-title" }, t("remote.in.title"),
              h("span", { class: "block__sub" }, t("remote.in.sub"))),
            inAside),
          inStatus, inHost, inText, inBody)));

    if (typeof ResizeObserver === "function") {
      let width = 0;
      let inWidth = 0;
      resize = new ResizeObserver(() => {
        const next = Math.floor(tlHost.clientWidth);
        if (next !== width && lastTimeline) {
          width = next;
          mount(tlHost, drawTimeline(tlHost, lastTimeline.model, lastTimeline.t));
        }
        const nextIn = Math.floor(inHost.clientWidth);
        if (nextIn !== inWidth && lastInbound) {
          inWidth = nextIn;
          mount(inHost, drawInbound(inHost, lastInbound.model, lastInbound.t), inboundLegend(lastInbound.model, lastInbound.t));
        }
      });
      resize.observe(tlHost);
      resize.observe(inHost);
    }
    built = { locale: t.locale, whatSlot, howSlot, seenSlot, sessHead, sessBody, tlHost, tlText, feedSlot, feedFoot, netAside, netBody, inAside, inStatus, inHost, inText, inBody };
  }

  let last = null;
  let memo = { records: null, locale: null, minute: -1, rows: null };

  function update(props) {
    last = props;
    const { state, status, nowUtcMs, t } = props;
    if (!built || built.locale !== t.locale) build(t);
    const heartbeat = state.heartbeat;

    // ---- keep the sessions reply fresh: periodically, and at once when a new session record arrives
    const newestSession = state.records.find((record) => record.body?.observation?.kind?.type === "session_changed")?.seq ?? null;
    const changed = newestSession !== null && newestSession !== sessions.newestSeq;
    sessions.newestSeq = newestSession;
    if (state.data.sessions === null && sessions.load === "done") {
      // The store forgot the reply (an untrusted answer on the channel resets everything): ask again.
      sessions.load = "idle";
      sessions.atUtcMs = null;
      sessions.requestedMono = -Infinity;
    }
    requestSessions(changed && sessions.load !== "idle");

    // A reply counts once its time is known here (set when the request resolves).
    const reply = sessions.atUtcMs !== null ? state.data.sessions : null;
    const statement = sessionStatement({ status, heartbeat, reply, replyAtUtcMs: sessions.atUtcMs, load: sessions.load, records: state.records });
    const enforcement = { remote: enforcementOf(heartbeat, "remote"), net: enforcementOf(heartbeat, "net") };
    const ctx = { t, status, nowUtcMs, heartbeat, enforcement, openRecord: app.openRecord };
    const ageKey = status.fresh ? "" : typeof status.ageMs === "number" ? fmtAge(status.ageMs, t) : "-";
    const srcKey = REMOTE_SOURCES.map((source) => {
      const health = sourceHealth(heartbeat, source);
      return `${source}:${health?.state}:${health?.since_utc_ms}:${health?.reason}`;
    }).join(",");
    const sessKey = reply ? reply.sessions.map((item) => `${item.session}:${item.state}:${item.remote}`).join(",") : "-";

    // ---- top band
    renderIfChanged(built.whatSlot,
      [t.locale, status.mode, ageKey, statement.kind, statement.replyAtUtcMs, sessKey, srcKey, statement.newerRecordUtcMs, statement.truncated].join("|"),
      () => buildWhat(statement, ctx));
    renderIfChanged(built.howSlot, [t.locale, status.mode, ageKey, srcKey, enforcement.remote, enforcement.net].join("|"), () => buildHow(ctx));
    renderIfChanged(built.seenSlot, t.locale, () => buildSeen(t, openDocs));

    // ---- sessions table
    const current = sessionsAreCurrent(statement);
    renderIfChanged(built.sessHead, [t.locale, sessions.load, statement.replyAtUtcMs, state.link.state].join("|"), () => [
      statement.replyAtUtcMs !== null ? h("span", { class: "remote__stamp" }, t("remote.sess.at", { time: fmtClock(statement.replyAtUtcMs) })) : null,
      h("button", {
        class: "btn btn--quiet btn--sm", type: "button", dataset: { focusKey: "remote-refresh" },
        disabled: state.link.state !== "connected" || sessions.load === "loading",
        on: { click: () => requestSessions(true) },
      }, t(sessions.load === "loading" ? "remote.sess.asking" : "remote.sess.refresh")),
    ]);
    renderIfChanged(built.sessBody, [t.locale, status.mode, ageKey, statement.kind, statement.replyAtUtcMs, sessKey, sessions.load,
      reply ? JSON.stringify(reply.sessions).length : 0, statement.truncated].join("|"), () => {
      if (!statement.sessions) {
        return sessions.load === "failed"
          ? emptyState(t("remote.sess.failed.title"), t("remote.sess.failed.text"))
          : loadingState(t("remote.sess.loading"));
      }
      if (statement.sessions.length === 0) return emptyState(t("remote.sess.empty.title"), t("remote.sess.empty.text"));
      // Each caveat only next to what it is about: a listener in the table, a client the session names.
      const caveats = [
        statement.listening ? t("remote.sess.note.listen") : null,
        statement.sessions.some((session) => session.clientName || session.clientAddress) ? t("remote.sess.note.client") : null,
      ].filter(Boolean);
      return [
        current ? null : h("p", { class: "remote__old s-unknown" }, mark("unknown", { size: 16 }),
          h("span", null, statement.replyAtUtcMs !== null ? t("remote.sess.old", { time: fmtClock(statement.replyAtUtcMs) }) : t("remote.sess.old.notime"))),
        h("div", { class: ["remote__tbl", current ? null : "is-old"] }, sessionsTable(statement.sessions, t, current)),
        // the reply was cut to fit a frame (model v5): how many sessions are missing, the service does not say
        statement.truncated ? h("p", { class: "remote__more s-attention" }, mark("attention", { size: 14 }),
          h("span", null, t("remote.sess.more", { n: statement.sessions.length }))) : null,
        caveats.length > 0 ? h("p", { class: "remote__note" }, caveats.join(" ")) : null,
      ];
    });

    // ---- the hour per remote session
    const fromUtcMs = nowUtcMs - SESSION_WINDOW_MS;
    const minute = Math.floor(nowUtcMs / 60_000);
    if (memo.records !== state.records || memo.locale !== t.locale || memo.minute !== minute) {
      const resolver = processNameResolver(state.records);
      memo = {
        records: state.records, locale: t.locale, minute,
        rows: sessionFeedRows(state.records, t, { nowUtcMs, processName: resolver }, { limit: FEED_LIMIT, windowFromUtcMs: fromUtcMs }),
      };
    }
    const lanes = sessionLanes({ records: state.records, sessions: statement.sessions, fromUtcMs, nowUtcMs });
    const laneIndex = new Map(lanes.map((lane, index) => [lane.session, index]));
    const pins = memo.rows.filter((row) => row.pin !== null && row.record.body.observation.kind.remote === true)
      .map((row) => ({ n: row.pin, atUtcMs: row.span.to, state: row.described.state, lane: laneIndex.get(row.record.body.observation.kind.session) ?? 0 }));
    const gaps = mergeSpans(gapSpans({ activity: state.activity, heartbeat, status, nowUtcMs, fromUtcMs, sources: ["wts", "journal"] }));
    const tlModel = { fromUtcMs, nowUtcMs, lanes, gaps, pins, fresh: status.fresh };
    const tlKey = [t.locale, Math.floor(nowUtcMs / 30_000), status.mode, JSON.stringify(lanes), JSON.stringify(gaps), pins.map((pin) => `${pin.n}:${pin.atUtcMs}`).join(",")].join("|");
    if (built.tlHost.__key !== tlKey) {
      built.tlHost.__key = tlKey;
      lastTimeline = { model: tlModel, t };
      mount(built.tlHost, drawTimeline(built.tlHost, tlModel, t), timelineLegend(t, gaps));
      built.tlText.textContent = timelineText(tlModel, t);
    }
    // the time before the journal (model v5) is no gap: nothing is hatched there and nothing was promised
    const hatched = gaps.filter((run) => run.kind !== "before").length;
    const begins = gaps.find((run) => run.kind === "before" && run.toUtcMs < nowUtcMs)?.toUtcMs ?? null;
    if (memo.rows.length === 0) {
      const say = hatched > 0 ? t("remote.tl.empty.gaps")
        : begins !== null ? t("remote.tl.empty.jstart", { time: fmtClock(begins, { seconds: false }) }) : t("remote.tl.empty.text");
      renderIfChanged(built.feedSlot, `${t.locale}|empty|${say}`, () => h("div", { class: "feed__empty" },
        h("b", null, t("remote.tl.empty.title")), h("p", null, say)));
    } else {
      renderFeed(built.feedSlot, { rows: memo.rows, nowUtcMs, loaded: true, onOpen: (seq, count) => app.openRecord(seq, count) }, t);
    }
    renderIfChanged(built.feedFoot, `${t.locale}|${state.recordsMore}`, () =>
      h("span", null, t(state.recordsMore ? "remote.tl.foot.more" : "remote.tl.foot")));

    // ---- network: the presentation follows the enforcement of "net" in the heartbeat
    const net = networkModel({ records: state.records, heartbeat });
    const wfp = sourceHealth(heartbeat, "wfp");
    renderIfChanged(built.netAside, [t.locale, status.mode, net.enforcement, wfp?.state, wfp?.reason].join("|"), () => {
      if (!status.fresh) {
        return h("span", { class: "remote__enf s-unknown" }, mark("unknown", { size: 14 }),
          h("span", null, t("remote.net.enf.unknown", { last: lowerFirst(t(`enf.${net.enforcement}`), t.locale) })));
      }
      // a partial source by its reason (partial.js): narrowed by a setting (cobalt), or a problem
      const markName = !net.active ? "unknown" : wfp?.state === "working" ? "live"
        : wfp?.state === "partial" ? sourceStateMark(wfp.state, wfp.reason ?? null) : "problem";
      return h("span", { class: ["remote__enf", `s-${markName === "partial" ? "problem" : markName}`] }, mark(markName, { size: 14 }),
        h("span", null, t(`enf.${net.enforcement}`), net.enforcement === "prevent_before" ? h("small", null, t("enf.net_scope")) : null));
    });
    const netKey = [t.locale, net.active, Math.floor(nowUtcMs / 60_000),
      net.groups.map((group) => `${group.key}:${group.attempts.length}:${group.attempts[0]?.seq}`).join(","),
      net.sweeps.map((sweep) => `${sweep.remote}:${sweep.atUtcMs}`).join(","), wfp?.state ?? "-", wfp?.reason ?? "-", status.fresh].join("|");
    renderIfChanged(built.netBody, netKey, () => {
      if (!net.active) {
        return h("div", { class: "remote-off" },
          h("p", { class: "panel__mark s-unknown" }, mark("unknown", { size: 20 }), h("span", { class: "panel__state" }, t("remote.net.off.state"))),
          h("h3", { class: "remote-off__title" }, t("remote.net.off.title")),
          h("p", { class: "remote-off__lead" }, t("remote.net.off.lead")),
          h("p", { class: "remote-off__lead" }, t("remote.net.off.chart")),
          h("p", null, h("button", { class: "more", type: "button", dataset: { focusKey: "remote-docs-0010" }, on: { click: () => openDocs("decisions/0010-network-restriction-honesty") } },
            t("remote.net.off.docs"), icon("arrow", { size: 14 }))));
      }
      const wfpMark = wfp?.state === "partial" ? sourceStateMark(wfp.state, wfp.reason ?? null) : "problem";
      const wfpNote = status.fresh && wfp && wfp.state !== "working"
        ? h("p", { class: ["remote__old", `s-${wfpMark === "narrowed" ? "narrowed" : "problem"}`] }, mark(wfpMark, { size: 16 }),
          h("span", null, t("remote.net.wfp", { state: plain(sourceStateWord(wfp.state, t)), time: fmtClock(wfp.since_utc_ms) }), " ", reasonNode(wfp.reason, t)))
        : null;
      const totals = net.totals;
      // The attempts first, then what they do and do not mean: the 0010 statements and the retry model side by side.
      return [
        wfpNote,
        h("div", { class: "remote-net__sum" },
          h("h3", { class: "kicker" }, t("remote.net.list.title")),
          h("p", null, totals.attempts === 0 ? t("remote.net.list.none")
            : t("remote.net.list.sum", { n: totals.attempts, apps: t("remote.net.apps", { n: totals.apps }), blocked: totals.blocked, cut: totals.cut, allowed: totals.allowed }))),
        totals.attempts === 0
          ? h("p", { class: "remote-net__empty" }, t("remote.net.list.empty"))
          : h("div", { class: "remote-net__groups" }, net.groups.map((group) => appGroup(group, ctx))),
        sweepBlock(net.sweeps, ctx),
        h("div", { class: "remote-net__explain" }, h("div", { class: "remote-net__pair" }, modelSteps(t, openDocs))),
      ];
    });

    // ---- inbound drops and port scans: observation only, whatever the enforcement of "net"
    const oldest = state.records.length > 0 ? state.records[state.records.length - 1].at?.utc_ms ?? 0 : null;
    const complete = !state.recordsMore || (oldest !== null && oldest < nowUtcMs - SESSION_WINDOW_MS);
    const inbound = inboundModel({
      records: state.records, activity: state.activity, heartbeat, status, nowUtcMs,
      recordsFromUtcMs: complete ? null : oldest,
    });
    const inHealth = inbound.events.health;
    const eventsKey = [inbound.events.state, inHealth?.state, inHealth?.reason, inHealth?.since_utc_ms, inbound.setting?.seq ?? "-"].join(":");
    renderIfChanged(built.inAside, [t.locale, eventsKey].join("|"), () => {
      // "off" is the quiet partial (partial.js): narrowed by a setting, calm cobalt, never the problem look
      const chip = { on: ["live", "live"], off: ["narrowed", "narrowed"], down: ["problem", "problem"], unknown: ["unknown", "unknown"] }[inbound.events.state];
      return h("span", { class: ["remote__enf", `s-${chip[1]}`] }, mark(chip[0], { size: 14 }),
        h("span", null, t(`remote.in.chip.${inbound.events.state}`)));
    });
    renderIfChanged(built.inStatus, [t.locale, ageKey, Math.floor(nowUtcMs / 60_000), eventsKey].join("|"), () => inboundStatus(inbound, ctx));
    const inKey = [t.locale, Math.floor(nowUtcMs / 30_000), status.mode,
      inbound.minutes.map((minute) => `${minute.drops ?? "?"}/${minute.lan}/${minute.replyShaped}/${minute.gap ?? ""}`).join(","),
      [...inbound.scans.lan, ...inbound.scans.internet].map((scan) => scan.seq).join(",")].join("|");
    if (built.inHost.__key !== inKey) {
      built.inHost.__key = inKey;
      lastInbound = { model: inbound, t };
      mount(built.inHost, drawInbound(built.inHost, inbound, t), inboundLegend(inbound, t));
      built.inText.textContent = inboundText(inbound, t);
    }
    renderIfChanged(built.inBody, [inKey, eventsKey, ageKey].join("|"), () => [
      scannerLists(inbound, ctx),
    ]);
  }

  return {
    update,
    destroy() {
      resize?.disconnect();
      resize = null;
      sessions.epoch += 1;
      built = null;
      mount(container);
    },
  };
}

/** The legend under the session timeline; `runs` are its merged gap runs (a clean stop gets its own key). */
function timelineLegend(t, runs) {
  const hatched = runs.some((run) => run.kind !== "before");
  const stopped = runs.some((run) => run.kind === "stopped");
  return h("div", { class: "act__legend remote-tl__legend" },
    h("span", { class: "act__key" }, h("i", { class: "remote-tl__sw remote-tl__sw--active", "aria-hidden": "true" }), t("remote.tl.key.active")),
    h("span", { class: "act__key" }, h("i", { class: "remote-tl__sw remote-tl__sw--rest", "aria-hidden": "true" }), t("remote.tl.key.rest")),
    h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--hard", "aria-hidden": "true" }), t("remote.tl.key.hard")),
    h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--partial", "aria-hidden": "true" }), t("remote.tl.key.partial")),
    h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--soft", "aria-hidden": "true" }), t("remote.tl.key.soft")),
    stopped ? h("span", { class: "act__key" }, h("i", { class: "act__sw act__sw--narrowed", "aria-hidden": "true" }), t("overview.act.key.stopped")) : null,
    hatched ? null : h("span", { class: "act__sum" }, t("remote.tl.key.nogaps")));
}

/** The common view factory name used by the router (main.js). */
export const createView = createRemote;
