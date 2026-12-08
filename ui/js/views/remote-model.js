// RADAR-13 · view 04 «Удалённый доступ и сеть»: the pure part. No DOM, no clock.
//
// What this file decides, and the honesty rule behind each decision:
//
//   sessionStatement    the plain statement at the top of the view. «Сейчас к
//                       компьютеру нет удалённых подключений» is allowed ONLY when
//                       the status is fresh, the WTS source reports "working", and a
//                       sessions reply arrived that is not older than the newest
//                       session record. Anything else is "unknown", with the reason
//                       and the moment since when (rules b and c).
//   sessionLanes        the last hour per remote session, from journal records; time
//                       in which the WTS source (or the journal) was not observing is
//                       a gap, never an absence of sessions (rule e).
//   networkModel        network attempts grouped per application. Its presentation
//                       follows the enforcement the heartbeat reports for "net"
//                       (rule f); "none" means nothing is seen and nothing is shown
//                       as clean.
//   portSweeps          a client-side count over the LOADED inbound attempts that
//                       mirrors detector A of crates/r13-analytics/src/scan.rs. It is
//                       a suspicion with reasons and alternatives, never a finding of
//                       the service, and its absence proves nothing.

import { enforcementOf, protocolName, SESSION_STATES, sourcesOf } from "../model.js";
import { gapKindOf, outsideService, serviceSpans, serviceTimeline, startupOf } from "../activity.js";
import { isNarrowed, narrowedSpanResolver } from "../partial.js";
import { describeRecord, inboundSaturated, U32_MAX } from "../sentences.js";
import { fileNameOf } from "../format.js";

/** The computer-wide setting behind the scan events (SystemSettingChanged.setting). */
export const SCAN_EVENTS_SETTING = "wfp.net_event_keywords";

/** Window of the session timeline: the last 60 minutes, like the Overview. */
export const SESSION_WINDOW_MS = 60 * 60 * 1000;

/** Detector A of scan.rs: this many distinct (protocol, port) pairs ... */
export const SWEEP_DISTINCT_PORTS = 15;
/** ... within this window, measured back from the attempt that completes the count. */
export const SWEEP_WINDOW_MS = 60_000;
/** One sweep alert per remote address per this hold-off (scan.rs REALERT_MS). */
export const SWEEP_REALERT_MS = 10 * 60 * 1000;

/** Sources this view depends on, in the global numbering of SOURCES: sessions, the network, the inbound drops of
 * its inbound section, and the journal. */
export const REMOTE_SOURCES = Object.freeze(["wts", "wfp", "wfp_inbound", "journal"]);

// ---------------------------------------------------------------- sessions

/**
 * @typedef {object} Session
 * @property {number} session
 * @property {string} state             one of SESSION_STATES; an unknown value becomes "other"
 * @property {boolean} remote
 * @property {string|null} station      external string
 * @property {string|null} user         external string
 * @property {string|null} clientName   external string, reported by the client
 * @property {string|null} clientAddress external string, reported by the client
 */

const textOrNull = (value) => (typeof value === "string" && value !== "" ? value : null);

/**
 * A session of the sessions reply, checked field by field: the envelope only
 * checks the session number, everything else may be malformed.
 * @returns {Session|null}
 */
export function normalizeSession(raw) {
  if (!raw || typeof raw !== "object" || !Number.isSafeInteger(raw.session) || raw.session < 0) return null;
  return {
    session: raw.session,
    state: SESSION_STATES.includes(raw.state) ? raw.state : "other",
    remote: raw.remote === true,
    station: textOrNull(raw.station),
    user: textOrNull(raw.user),
    clientName: textOrNull(raw.client_name),
    clientAddress: textOrNull(raw.client_address),
  };
}

/** "Someone is connected remotely" needs `remote && state == active` (ipc.rs SessionInfo). */
export function isRemoteActive(session) {
  return session.remote && session.state === "active";
}

/** A remote listener (RDP-Tcp waiting for connections): remote desktop is switched on, nobody is connected. */
export function isListener(session) {
  return session.state === "listening";
}

/**
 * Session 0 is where Windows runs its services: nobody logs on there. It is shown as the services session
 * (not «disconnected, at this computer»), and neither it nor a listener counts as a person's session.
 */
export function isServicesSession(session) {
  return session.session === 0 && !session.remote;
}

/** The sessions a person can be in: the reply without the services session and the listeners. */
export function personSessions(sessions) {
  return (sessions ?? []).filter((session) => !isServicesSession(session) && !isListener(session));
}

/** Service/listener rows fold away, but an active or connected session always stays visible. */
export function groupSessions(sessions) {
  const people = [], system = [];
  for (const session of sessions ?? []) {
    const connected = session.state === "active" || session.state === "connected";
    (connected || !isServicesSession(session) && !isListener(session) ? people : system).push(session);
  }
  return { people, system };
}

/** Order of the sessions table: active remote first, then other remote, then local, listeners last. */
export function sortSessions(sessions) {
  const rank = (session) => (isRemoteActive(session) ? 0 : isListener(session) ? 3 : session.remote ? 1 : 2);
  return [...sessions].sort((a, b) => rank(a) - rank(b) || a.session - b.session);
}

/** Normalised, sorted sessions of a reply message (or null when there is no reply). */
export function sessionsOf(reply) {
  if (!reply || !Array.isArray(reply.sessions)) return null;
  return sortSessions(reply.sessions.map(normalizeSession).filter(Boolean));
}

/** Health of one source in a heartbeat, or null when it is not reported. */
export function sourceHealth(heartbeat, source) {
  return (heartbeat?.sources ?? []).find((entry) => entry.source === source) ?? null;
}

/** Journal records of session changes (observations), newest first. */
export function sessionRecords(records) {
  return records.filter((record) => record.body?.type === "observation" && record.body.observation?.kind?.type === "session_changed");
}

/**
 * @typedef {object} SessionStatement
 * @property {"unknown_status"|"unknown_source"|"outdated"|"loading"|"failed"|"none"|"active"} kind
 * @property {number|null} active          active remote sessions (only for "none"/"active")
 * @property {number|null} lastKnownActive active remote sessions in the last reply, worded as old
 * @property {object|null} wts             the WTS source health of the heartbeat (may be old)
 * @property {Session[]|null} sessions
 * @property {boolean} listening           a remote listener is in the reply
 * @property {number|null} replyAtUtcMs
 * @property {number|null} newerRecordUtcMs a session record newer than the reply
 * @property {boolean} truncated           the reply was cut to fit a frame (model v5, Sessions.more): sessions
 *                                         are missing from it, how many the service does not say — every count
 *                                         from it is a lower bound
 */

/**
 * The statement at the top of the view.
 * @param {{ status: { fresh: boolean }, heartbeat: object|null, reply: object|null, replyAtUtcMs: number|null,
 *           load: "idle"|"loading"|"done"|"failed", records: object[] }} input
 * @returns {SessionStatement}
 */
export function sessionStatement({ status, heartbeat, reply, replyAtUtcMs, load, records }) {
  const sessions = sessionsOf(reply);
  const wts = sourceHealth(heartbeat, "wts");
  const lastKnownActive = sessions ? sessions.filter(isRemoteActive).length : null;
  const listening = sessions ? sessions.some((session) => session.remote && isListener(session)) : false;
  const newest = sessionRecords(records)[0]?.at?.utc_ms ?? null;
  const truncated = sessions !== null && reply?.more === true;
  const base = { active: null, lastKnownActive, wts, sessions, listening, replyAtUtcMs: sessions ? replyAtUtcMs : null, newerRecordUtcMs: null, truncated };

  if (!status.fresh) return { ...base, kind: "unknown_status" };
  if (!wts || wts.state !== "working") return { ...base, kind: "unknown_source" };
  if (!sessions) return { ...base, kind: load === "failed" ? "failed" : "loading" };
  // A session record newer than the reply means the reply no longer describes the present.
  if (typeof newest === "number" && typeof replyAtUtcMs === "number" && newest > replyAtUtcMs) {
    return { ...base, kind: "outdated", newerRecordUtcMs: newest };
  }
  return { ...base, kind: lastKnownActive > 0 ? "active" : "none", active: lastKnownActive };
}

/** Whether the sessions table may be read as the present (otherwise it is the last known answer). */
export function sessionsAreCurrent(statement) {
  return statement.kind === "none" || statement.kind === "active";
}

// ---------------------------------------------------------------- coverage of the hour

/**
 * Intervals in which a set of sources did not observe, inside [from, to]:
 * the activity reply's coverage spans, the current state of each source from
 * the heartbeat (when the status is fresh), and everything after the last
 * confirmation when it is not. A partial span known to lie in a time of a
 * quiet reason (a setting narrows the source, partial.js; told from the
 * loaded `records` and the heartbeat) is "narrowed": hatched in cobalt, not a
 * problem; any other partial span is "partial" (a problem, the lighter red
 * hatch); a source that did not confirm it works is "soft" (grey).
 *
 * The time the service itself explains (model v5, activity.js `serviceSpans`)
 * replaces what the sources say about it: "before" the journal's first record
 * (no hatch), "stopped" after a clean stop (the quiet cobalt hatch), "hard"
 * after an unclean or fatal end; each with the source "service" and the
 * downtime (`stop`). A source that comes up within SOURCE_STARTUP_MS of the
 * start after a clean stop is "stopped" too from that start until it came up
 * (activity.js `startupOf`). Only the unknown of an old status lies over it.
 *
 * @param {{ activity: object|null, heartbeat: object|null, status: { fresh: boolean, ageMs: number|null },
 *           nowUtcMs: number, fromUtcMs: number, sources: string[], records?: object[] }} input
 * @returns {{ fromUtcMs: number, toUtcMs: number, kind: "hard"|"partial"|"soft"|"narrowed"|"stopped"|"before"|"unknown", source: string, state: string,
 *             stop?: object|null }[]}
 */
export function gapSpans({ activity, heartbeat, status, nowUtcMs, fromUtcMs, sources, records = [] }) {
  const out = [];
  const timeline = serviceTimeline(activity);
  const own = serviceSpans(timeline, fromUtcMs, nowUtcMs);
  const add = (source, state, kind, from, to, startup = null) => {
    for (const [a, b] of outsideService(own, Math.max(from, fromUtcMs), Math.min(to, nowUtcMs))) {
      // the source coming up after a deliberate start (activity.js startupOf): the tail of the stop, said as the stop
      if (startup && a >= startup.toUtcMs) out.push({ fromUtcMs: a, toUtcMs: b, kind: "stopped", source: "service", state: "unavailable", stop: startup });
      else out.push({ fromUtcMs: a, toUtcMs: b, kind, source, state });
    }
  };
  for (const span of own) out.push({ fromUtcMs: span.fromUtcMs, toUtcMs: span.toUtcMs, kind: span.kind, source: "service", state: "unavailable", stop: span.stop });
  // integrity not verified is not a gap: the source observed (activity.js gapKindOf)
  const narrowedSpan = narrowedSpanResolver(Array.isArray(records) ? records : [], heartbeat);
  const kindOf = (state, narrowed = false) => gapKindOf(state, narrowed);
  for (const span of activity?.coverage ?? []) {
    if (!sources.includes(span.source)) continue;
    const kind = kindOf(span.state, span.state === "partial" && narrowedSpan(span.source, span.from_utc_ms, span.to_utc_ms));
    if (kind) add(span.source, span.state, kind, span.from_utc_ms, span.to_utc_ms, startupOf(timeline, span));
  }
  if (status.fresh) {
    for (const source of sources) {
      const health = sourceHealth(heartbeat, source);
      const since = typeof health?.since_utc_ms === "number" ? health.since_utc_ms : fromUtcMs;
      if (health && isNarrowed(health.state, health.reason)) {
        // since_utc_ms dates the state, not the reason: quiet only from where the loaded records say so
        // (partial.js, the knowledge horizon); before it the reason is not known, which is a problem
        const quietFrom = Math.max(since, narrowedSpan.openSince(source) ?? Infinity);
        add(source, "partial", kindOf("partial", false), since, Math.min(quietFrom, nowUtcMs));
        add(source, "partial", kindOf("partial", true), quietFrom, nowUtcMs);
        continue;
      }
      const kind = health ? kindOf(health.state, false) : "hard";
      if (!kind) continue;
      add(source, health?.state ?? "unavailable", kind, since, nowUtcMs);
    }
  } else {
    // the unknown of an old status lies over everything, the service's own time included
    const silentSince = typeof status.ageMs === "number" ? nowUtcMs - status.ageMs : fromUtcMs;
    const a = Math.max(silentSince, fromUtcMs);
    if (nowUtcMs > a) out.push({ fromUtcMs: a, toUtcMs: nowUtcMs, kind: "unknown", source: "service", state: "stale" });
  }
  return out.sort((a, b) => a.fromUtcMs - b.fromUtcMs);
}

/** How bad a gap kind is when two overlap: unknown > hard > partial > soft > stopped > narrowed > before. */
export const GAP_KIND_RANK = Object.freeze({ before: 0.25, narrowed: 0.5, stopped: 0.75, soft: 1, partial: 1.5, hard: 2, unknown: 3 });

/** Merges overlapping spans into runs; the worse kind wins (GAP_KIND_RANK). */
export function mergeSpans(spans) {
  const rank = GAP_KIND_RANK;
  const cuts = new Set();
  for (const span of spans) {
    cuts.add(span.fromUtcMs);
    cuts.add(span.toUtcMs);
  }
  const points = [...cuts].sort((a, b) => a - b);
  const runs = [];
  for (let index = 0; index + 1 < points.length; index += 1) {
    const from = points[index];
    const to = points[index + 1];
    let kind = null;
    for (const span of spans) {
      if (span.fromUtcMs < to && span.toUtcMs > from && (kind === null || rank[span.kind] > rank[kind])) kind = span.kind;
    }
    if (kind === null) continue;
    const last = runs[runs.length - 1];
    if (last && last.kind === kind && last.toUtcMs === from) last.toUtcMs = to;
    else runs.push({ fromUtcMs: from, toUtcMs: to, kind });
  }
  return runs;
}

// ---------------------------------------------------------------- the hour per remote session

/**
 * One lane per remote session that the journal or the reply knows about.
 * Segments come from session records only: a lane starts at the first state
 * the journal tells (or at the window start, when a record before the window
 * tells the state then). The last segment runs to "now"; when the reply does
 * not confirm that state it is marked `confirmed: false`.
 *
 * @param {{ records: object[], sessions: Session[]|null, fromUtcMs: number, nowUtcMs: number }} input
 * @returns {{ session: number, segments: { fromUtcMs: number, toUtcMs: number, state: string, confirmed: boolean }[],
 *             changes: { seq: number, atUtcMs: number, state: string }[] }[]}
 */
export function sessionLanes({ records, sessions, fromUtcMs, nowUtcMs }) {
  const bySession = new Map();
  // oldest first
  for (const record of [...sessionRecords(records)].reverse()) {
    const kind = record.body.observation.kind;
    if (kind.remote !== true || !Number.isSafeInteger(kind.session)) continue;
    const at = record.at?.utc_ms;
    if (typeof at !== "number" || at > nowUtcMs) continue;
    const state = SESSION_STATES.includes(kind.state) ? kind.state : "other";
    if (!bySession.has(kind.session)) bySession.set(kind.session, []);
    bySession.get(kind.session).push({ seq: record.seq, atUtcMs: at, state });
  }
  for (const session of sessions ?? []) {
    if (session.remote && !isListener(session) && !bySession.has(session.session)) bySession.set(session.session, []);
  }

  const lanes = [];
  for (const [session, all] of bySession) {
    const before = all.filter((change) => change.atUtcMs < fromUtcMs);
    const inside = all.filter((change) => change.atUtcMs >= fromUtcMs);
    const points = [];
    if (before.length > 0) points.push({ ...before[before.length - 1], atUtcMs: fromUtcMs, carried: true });
    points.push(...inside);
    const replied = sessions?.find((item) => item.session === session) ?? null;
    const segments = points.map((point, index) => {
      const next = points[index + 1];
      const last = !next;
      const confirmed = !last || sessions === null || (replied !== null && replied.state === point.state);
      return { fromUtcMs: point.atUtcMs, toUtcMs: next ? next.atUtcMs : nowUtcMs, state: point.state, confirmed };
    });
    if (segments.length === 0 && inside.length === 0 && before.length === 0 && replied) {
      // Known from the reply only: the state now, without its start.
      segments.push({ fromUtcMs: nowUtcMs, toUtcMs: nowUtcMs, state: replied.state, confirmed: true });
    }
    lanes.push({ session, segments, changes: inside.map(({ seq, atUtcMs, state }) => ({ seq, atUtcMs, state })) });
  }
  // Active sessions first, then by number.
  const activeNow = (lane) => (lane.segments.at(-1)?.state === "active" ? 0 : 1);
  return lanes.sort((a, b) => activeNow(a) - activeNow(b) || a.session - b.session);
}

// ---------------------------------------------------------------- network

/**
 * @typedef {object} Attempt
 * @property {number} seq
 * @property {number} atUtcMs
 * @property {"inbound"|"outbound"|"unknown"} direction   "unknown": Windows did not report it
 * @property {string} protocol           "TCP", "UDP", ... or the number as text
 * @property {number|null} protocolNumber
 * @property {string|null} remoteAddress external string
 * @property {number|null} remotePort
 * @property {number|null} localPort
 * @property {"cut"|"blocked"|"allowed"} outcome
 * @property {boolean} processKnown      the service named exactly one process
 * @property {object} record
 *
 * @typedef {object} AppGroup
 * @property {string} key
 * @property {object|null} app           AppIdentity of the newest record, when the service identified it
 * @property {string} image              file path as Windows reported it
 * @property {string} name               file name for display (not yet sanitised)
 * @property {Attempt[]} attempts        newest first
 * @property {{ blocked: number, cut: number, allowed: number, inbound: number, outbound: number, unknown: number }} counts
 * @property {number} newestUtcMs
 */

/** The direction Windows reported; a missing or unknown one stays unknown (never counted as outbound). */
export const directionOf = (value) => (value === "inbound" || value === "outbound" ? value : "unknown");
const portOrNull = (value) => (Number.isInteger(value) && value >= 0 && value <= 65535 ? value : null);

/** One network attempt of the journal, or null when the record is not one. */
export function attemptOf(record) {
  const body = record?.body;
  if (body?.type !== "observation") return null;
  const kind = body.observation?.kind;
  if (kind?.type !== "network_attempt") return null;
  const protocolNumber = Number.isInteger(kind.protocol) ? kind.protocol : null;
  return {
    seq: record.seq,
    atUtcMs: record.at?.utc_ms ?? 0,
    direction: directionOf(kind.direction),
    protocol: protocolName(protocolNumber) ?? (protocolNumber === null ? "?" : String(protocolNumber)),
    protocolNumber,
    remoteAddress: typeof kind.remote_address === "string" ? kind.remote_address : null,
    remotePort: portOrNull(kind.remote_port),
    localPort: portOrNull(kind.local_port),
    outcome: kind.existing_connection === true ? "cut" : kind.blocked === true ? "blocked" : "allowed",
    processKnown: !!kind.process,
    record,
  };
}

/**
 * Network attempts grouped per application, newest group first.
 * The group key is the application identity the service resolved; without
 * one, the file path Windows reported (case-insensitively: NT paths differ in case).
 * @returns {AppGroup[]}
 */
export function groupAttempts(records) {
  const groups = new Map();
  for (const record of records) {
    const attempt = attemptOf(record);
    if (!attempt) continue;
    const app = record.body.app ?? null;
    const image = typeof record.body.observation.kind.image === "string" ? record.body.observation.kind.image : "";
    const key = typeof app?.key === "string" && app.key !== "" ? `app:${app.key}` : `image:${image.toLowerCase()}`;
    let group = groups.get(key);
    if (!group) {
      group = {
        key, app, image, name: fileNameOf(app?.path || image) || "",
        attempts: [], counts: { blocked: 0, cut: 0, allowed: 0, inbound: 0, outbound: 0, unknown: 0 }, newestUtcMs: attempt.atUtcMs,
      };
      groups.set(key, group);
    }
    group.attempts.push(attempt);
    group.counts[attempt.outcome] += 1;
    group.counts[attempt.direction] += 1;
    group.newestUtcMs = Math.max(group.newestUtcMs, attempt.atUtcMs);
  }
  for (const group of groups.values()) group.attempts.sort((a, b) => b.atUtcMs - a.atUtcMs || b.seq - a.seq);
  return [...groups.values()].sort((a, b) => b.newestUtcMs - a.newestUtcMs);
}

/**
 * Everything the network block needs.
 * @param {{ records: object[], heartbeat: object|null }} input
 */
export function networkModel({ records, heartbeat }) {
  const enforcement = enforcementOf(heartbeat, "net");
  const sources = sourcesOf(heartbeat, "net");
  const groups = groupAttempts(records);
  const totals = { attempts: 0, blocked: 0, cut: 0, allowed: 0, apps: groups.length };
  for (const group of groups) {
    totals.attempts += group.attempts.length;
    totals.blocked += group.counts.blocked;
    totals.cut += group.counts.cut;
    totals.allowed += group.counts.allowed;
  }
  const sweeps = portSweeps(groups.flatMap((group) => group.attempts));
  return { enforcement, active: enforcement !== "none", sources, groups, totals, sweeps };
}

// ---------------------------------------------------------------- port sweeps (a suspicion, computed here)

/**
 * The address an attempt came from in the form detector A compares:
 * an IPv4-mapped IPv6 address becomes the IPv4 address; letters are lower-case.
 * Returns null for addresses the detector ignores (loopback, unspecified,
 * multicast, broadcast) and for anything that is not an address.
 */
export function canonicalRemote(address) {
  if (typeof address !== "string") return null;
  let text = address.trim().toLowerCase();
  if (text.startsWith("[") && text.endsWith("]")) text = text.slice(1, -1);
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(text);
  if (mapped) text = mapped[1];
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text);
  if (v4) {
    const octets = v4.slice(1).map(Number);
    if (octets.some((octet) => octet > 255)) return null;
    if (octets[0] === 127 || octets[0] === 0 || octets[0] >= 224 || octets.every((octet) => octet === 255)) return null;
    return octets.join(".");
  }
  if (!/^[0-9a-f:]+$/.test(text) || !text.includes(":")) return null;
  if (text === "::" || text === "::1" || text.startsWith("ff")) return null;
  return text;
}

/**
 * Detector A of scan.rs over the inbound attempts in `attempts`: for each
 * attempt, the distinct (protocol, local port) pairs of the same remote whose
 * latest attempt is at most SWEEP_WINDOW_MS old, the current one included.
 * At SWEEP_DISTINCT_PORTS or more, a sweep is reported once per remote per
 * SWEEP_REALERT_MS. Attempts without a local port cannot be counted.
 *
 * @param {Attempt[]} attempts any order
 * @returns {{ remote: string, atUtcMs: number, ports: number, windowMs: number, seqs: number[], protocols: string[] }[]} newest first
 */
export function portSweeps(attempts) {
  const inbound = attempts
    .filter((attempt) => attempt.direction === "inbound" && attempt.localPort !== null)
    .map((attempt) => ({ attempt, remote: canonicalRemote(attempt.remoteAddress) }))
    .filter((item) => item.remote !== null)
    .sort((a, b) => a.attempt.atUtcMs - b.attempt.atUtcMs || a.attempt.seq - b.attempt.seq);
  const memory = new Map(); // remote -> Map("proto/port" -> { at, seq, protocol })
  const lastAlert = new Map();
  const out = [];
  for (const { attempt, remote } of inbound) {
    if (!memory.has(remote)) memory.set(remote, new Map());
    const ports = memory.get(remote);
    ports.set(`${attempt.protocolNumber}/${attempt.localPort}`, { at: attempt.atUtcMs, seq: attempt.seq, protocol: attempt.protocol });
    const now = attempt.atUtcMs;
    const inWindow = [...ports.values()].filter((entry) => now - entry.at <= SWEEP_WINDOW_MS);
    if (inWindow.length < SWEEP_DISTINCT_PORTS) continue;
    const previous = lastAlert.get(remote);
    if (typeof previous === "number" && now - previous < SWEEP_REALERT_MS) continue;
    lastAlert.set(remote, now);
    out.push({
      remote, atUtcMs: now, ports: inWindow.length,
      windowMs: now - Math.min(...inWindow.map((entry) => entry.at)),
      seqs: inWindow.map((entry) => entry.seq).sort((a, b) => b - a),
      protocols: [...new Set(inWindow.map((entry) => entry.protocol))].sort(),
    });
  }
  return out.sort((a, b) => b.atUtcMs - a.atUtcMs);
}

// ---------------------------------------------------------------- inbound drops and port scans (model v4)

/**
 * The state of the scan events: whether Windows reports what its port-scanning
 * prevention filter dropped (source wfp_inbound, reason wfp.scan_events_off).
 *   on       the source works: every kind of inbound drop is reported;
 *   off      the computer-wide setting is off: only firewall drops arrive;
 *   down     the source is unavailable for another reason (the reason says which);
 *   unknown  the status is not fresh, or the service does not report the source.
 * @returns {{ state: "on"|"off"|"down"|"unknown", health: object|null, reported: boolean }}
 */
export function scanEventsState(heartbeat, status) {
  const health = sourceHealth(heartbeat, "wfp_inbound");
  if (!health) return { state: "unknown", health: null, reported: false };
  if (!status.fresh) return { state: "unknown", health, reported: true };
  // The state first: a source that does not observe at all is "down", whatever reason it still carries;
  // "off" is only the partial source whose missing part is the scan events.
  if (health.state === "working") return { state: "on", health, reported: true };
  if (health.state === "partial" && health.reason === "wfp.scan_events_off") return { state: "off", health, reported: true };
  return { state: "down", health, reported: true };
}

/**
 * Everything the block «Входящие отказы» needs, from the loaded journal:
 * per-minute drops of the last hour (InboundSummary), the port-scan findings
 * by scope (PortScan), and the newest change of the computer-wide setting
 * (SystemSettingChanged). A minute is `null` (unknown) when the loaded records
 * do not reach back to it; a minute in a wfp_inbound or journal gap carries
 * the gap — its zero is never "nothing arrived". A gap of the source narrowed
 * by the scan-events setting is "narrowed" (cobalt), not a problem.
 * `replyShaped` (model v4b, InboundSummary.reply_shaped_drops, absent = 0)
 * is the part of the drops that looked like late replies to this computer's
 * own connections and was left out of the port-scan search.
 */
export function inboundModel({ records, activity, heartbeat, status, nowUtcMs, recordsFromUtcMs = null }) {
  const fromUtcMs = (Math.floor(nowUtcMs / 60_000) + 1) * 60_000 - SESSION_WINDOW_MS;
  const minutes = Array.from({ length: SESSION_WINDOW_MS / 60_000 }, (unused, index) => {
    const from = fromUtcMs + index * 60_000;
    const known = !(typeof recordsFromUtcMs === "number" && from < recordsFromUtcMs);
    return {
      fromUtcMs: from, toUtcMs: from + 60_000, known, drops: known ? 0 : null, lan: 0, internet: 0, scan: 0, firewall: 0,
      replyShaped: 0, saturated: false, gap: null, current: nowUtcMs >= from && nowUtcMs < from + 60_000,
    };
  });
  const scans = { lan: [], internet: [] };
  let setting = null;
  const totals = { drops: 0, lan: 0, internet: 0, scan: 0, firewall: 0, replyShaped: 0, replyShapedSaturated: false, suppressed: 0, minutes: 0, saturated: false };
  for (const record of records) {
    const body = record?.body;
    // Only the setting this block is about; any other system-wide setting has nothing to say here.
    if (body?.type === "system_setting_changed") {
      if (body.setting === SCAN_EVENTS_SETTING && (!setting || record.seq > setting.seq)) setting = record;
      continue;
    }
    if (body?.type !== "observation") continue;
    const kind = body.observation?.kind;
    if (kind?.type === "inbound_summary") {
      const index = Math.floor((kind.from_utc_ms - fromUtcMs) / 60_000);
      if (index < 0 || index >= minutes.length || !minutes[index].known) continue;
      const minute = minutes[index];
      // A counter at u32::MAX is saturated: the sum stays a lower bound and says so («≥»).
      if (inboundSaturated(kind)) {
        minute.saturated = true;
        totals.saturated = true;
      }
      minute.drops += Number(kind.drops) || 0;
      minute.lan += Number(kind.lan_drops) || 0;
      minute.internet += Number(kind.internet_drops) || 0;
      minute.scan += Number(kind.scan_prevention_drops) || 0;
      minute.firewall += Number(kind.firewall_drops) || 0;
      minute.replyShaped += Number(kind.reply_shaped_drops) || 0;
      totals.replyShaped += Number(kind.reply_shaped_drops) || 0;
      // its own lower bound: the subset can saturate apart from the sum, and is said with «не меньше» then
      if (Number(kind.reply_shaped_drops) >= U32_MAX) totals.replyShapedSaturated = true;
      totals.drops += Number(kind.drops) || 0;
      totals.lan += Number(kind.lan_drops) || 0;
      totals.internet += Number(kind.internet_drops) || 0;
      totals.scan += Number(kind.scan_prevention_drops) || 0;
      totals.firewall += Number(kind.firewall_drops) || 0;
      totals.suppressed += Number(kind.suppressed_alerts) || 0;
      totals.minutes += 1;
    } else if (kind?.type === "port_scan") {
      const scope = kind.scope === "lan" ? "lan" : "internet";
      scans[scope].push({
        seq: record.seq, atUtcMs: record.at?.utc_ms ?? 0, address: kind.remote_address, scope,
        sweep: kind.port_sweep ?? null, scanner: kind.scanner ?? null,
        ports: Array.isArray(kind.local_ports) ? kind.local_ports : [],
        protocols: (Array.isArray(kind.protocols) ? kind.protocols : []).map((p) => protocolName(p) ?? String(p)),
      });
    }
  }
  for (const list of Object.values(scans)) list.sort((a, b) => b.atUtcMs - a.atUtcMs || b.seq - a.seq);
  const gaps = mergeSpans(gapSpans({ activity, heartbeat, status, nowUtcMs, fromUtcMs, sources: ["wfp_inbound", "journal"], records }));
  const rank = GAP_KIND_RANK;
  for (const minute of minutes) {
    for (const gap of gaps) {
      if (gap.toUtcMs <= minute.fromUtcMs || gap.fromUtcMs >= minute.toUtcMs) continue;
      if (minute.gap === null || rank[gap.kind] > rank[minute.gap]) minute.gap = gap.kind;
    }
  }
  const max = Math.max(0, ...minutes.map((minute) => minute.drops ?? 0));
  return { fromUtcMs, nowUtcMs, minutes, max, totals, scans, setting, gaps, events: scanEventsState(heartbeat, status) };
}

// ---------------------------------------------------------------- feed rows

/**
 * Rows in the shape of feed.js FeedRow for the session records of the
 * loaded journal, newest first. A row inside the window gets a pin number
 * (1 = newest) that ties it to its mark on the timeline.
 */
export function sessionFeedRows(records, t, ctx, { limit = 8, windowFromUtcMs }) {
  const rows = [];
  for (const record of sessionRecords(records)) {
    if (rows.length >= limit) break;
    const described = describeRecord(record, t, ctx);
    rows.push({ seq: record.seq, seqs: [record.seq], record, described, span: { ...described.span }, count: 1, pin: null });
  }
  let pin = 0;
  for (const row of rows) {
    if (row.span.to >= windowFromUtcMs) {
      pin += 1;
      row.pin = pin;
    }
  }
  return rows;
}
