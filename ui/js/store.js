// RADAR-13 · interface state and its pure reducers.
//
// No DOM and no clock in here: every reducer and selector is a pure function
// of its arguments, so the freshness rules are tested under Node
// (ui/tests/store.test.mjs).
//
// THE RULE THIS FILE GUARDS (honesty rule c): a stale or missing heartbeat
// never shows last known good state as current. `statusOf` is the single
// place that decides whether the status is fresh; every status surface asks
// it, and when the answer is not "fresh" `sourceRows` presents every source
// as unknown, whatever the last heartbeat said.

import { SOURCES, sourceStateClass, sourceStateMark } from "./model.js";
import { errorKeepsPrompt } from "./sentences.js";

/** The page marks the status stale by itself when nothing confirmed it for longer than this. */
export const WATCHDOG_MS = 3500;

/** Upper bound of journal records kept in memory. */
export const MAX_RECORDS = 3000;

/**
 * @typedef {"fresh"|"stale"|"connecting"|"lost"|"no_service"|"untrusted"|"protocol_mismatch"|"no_transport"} StatusMode
 * @typedef {{ mode: StatusMode, fresh: boolean, reason: string|null, ageMs: number|null, detail: string|null }} Status
 *
 * @typedef {object} PromptEntry
 * @property {import("./model.js").Prompt} prompt
 * @property {"idle"|"sending"|"accepted"|"closed"|"expired"} phase
 * @property {number|null} chosen     index of the offer that was sent
 * @property {string|null} notice     error code of a refusal after which the prompt stays open, or "no_reply"
 * @property {string|null} error      error code that closed the prompt
 * @property {string|null} closed     PromptClosedReason when the service closed the prompt (prompt_closed)
 * @property {number|null} rule       id of the rule created by an accepted answer
 * @property {"machine"|"user"|null} [ruleScope]  whose processes that rule applies to, as the service's
 *                                    decision_result says (model v5); null from an older service
 * @property {number} sinceMono       when the entry entered its phase
 * @property {number} deadlineMono    when the answer time runs out, on the page's MONOTONIC clock: the
 *                                    service's expires_utc_ms measured against the service's own clock
 *                                    (the heartbeat), so a change of the computer's clock moves nothing
 */

export function initialState() {
  return {
    locale: "ru",
    transport: { kind: "pending", scene: null },
    host: null,
    securityMutes: null,
    securityMutesError: null,
    securityMutesRevision: 0,
    link: { state: "connecting", detail: null },
    // Connection epoch: counts the times the link became connected. A heartbeat belongs to the
    // connection it arrived on; one from an earlier connection never makes the status fresh.
    linkEpoch: 0,
    heartbeatEpoch: null,
    verdict: null,
    lastSignalMono: null,
    heartbeat: null,
    heartbeatAtMono: null,
    heartbeatAtUtc: null,
    service: null,
    // What the last status reply said beyond the heartbeat (model v5): incidents waiting in the digest and
    // the service's refusal counters. Kept with the heartbeat time it came with: shown as the present only
    // while the status is fresh (rule c).
    serviceStatus: null,
    policyVersion: null,
    records: [],
    recordsMore: false,
    activity: null,
    activityGroups: {},
    prompts: [],
    data: { apps: null, rules: null, sessions: null },
    // get_rules is paged: the id after which the page in flight starts (null: the first page)
    rulesAfter: null,
    drawerSeq: null,
    dropped: { envelopes: 0, messages: 0 },
  };
}

// ---------------------------------------------------------------- reducers

function dropMessage(state) {
  return { ...state, dropped: { ...state.dropped, messages: state.dropped.messages + 1 } };
}

/**
 * Merges journal records: unique by sequence number, newest first, capped.
 * A record that is already known is kept as it is (the journal is append-only).
 */
export function mergeRecords(existing, incoming) {
  if (!incoming || incoming.length === 0) return existing;
  const bySeq = new Map();
  for (const record of existing) bySeq.set(record.seq, record);
  let changed = false;
  for (const record of incoming) {
    if (!bySeq.has(record.seq)) {
      bySeq.set(record.seq, record);
      changed = true;
    }
  }
  if (!changed) return existing;
  return [...bySeq.values()].sort((a, b) => b.seq - a.seq).slice(0, MAX_RECORDS);
}

/**
 * An open question keeps the record it is about, apart from the bounded list:
 * on a busy journal that record falls out of the newest MAX_RECORDS while the
 * question is still open, and a card without it cannot say what happened.
 */
function keepPromptRecords(prompts, incoming) {
  if (prompts.length === 0 || !incoming || incoming.length === 0) return prompts;
  let changed = false;
  const next = prompts.map((entry) => {
    if (entry.record) return entry;
    const record = incoming.find((item) => item?.seq === entry.prompt.seq);
    if (!record) return entry;
    changed = true;
    return { ...entry, record };
  });
  return changed ? next : prompts;
}

function acceptHeartbeat(state, heartbeat, viaHandshake, mono, utc) {
  const previous = state.heartbeat;
  let prompts = state.prompts;
  let activity = state.activity;
  let activityGroups = state.activityGroups;
  if (previous) {
    const sameService = previous.generation === heartbeat.generation && previous.boot === heartbeat.boot;
    if (!viaHandshake) {
      // A pushed heartbeat may neither introduce a new service generation nor repeat an old beat.
      if (!sameService || heartbeat.beat <= previous.beat) return dropMessage(state);
    } else if (!sameService) {
      // The service restarted: every outstanding nonce is dead, and the chart must be asked for again.
      prompts = [];
      activity = null;
      activityGroups = {};
    } else if (heartbeat.beat < previous.beat) {
      return dropMessage(state);
    }
  } else if (!viaHandshake) {
    // No heartbeat is believed before a welcome or a status reply.
    return dropMessage(state);
  }
  // On a new connection only a welcome or a status reply re-establishes the heartbeat.
  if (!viaHandshake && state.heartbeatEpoch !== state.linkEpoch) return dropMessage(state);
  // A newer heartbeat is a newer reading of the service's clock. The deadline of an open question was
  // measured against the reading the page had then (a page loaded later gets the host's cached
  // welcome, which may be a minute old): the newer reading may only bring the deadline closer, never
  // push it away, so the countdown never promises more time than the service gives.
  if (prompts === state.prompts && prompts.length > 0) {
    prompts = prompts.map((entry) => {
      if (entry.phase !== "idle" && entry.phase !== "sending") return entry;
      const measured = mono + (entry.prompt.expires_utc_ms - heartbeat.utc_ms);
      return measured < entry.deadlineMono ? { ...entry, deadlineMono: measured } : entry;
    });
  }
  return {
    ...state,
    heartbeat,
    heartbeatEpoch: state.linkEpoch,
    heartbeatAtMono: mono,
    heartbeatAtUtc: utc,
    lastSignalMono: mono,
    policyVersion: Math.max(state.policyVersion ?? 0, heartbeat.policy_version),
    prompts,
    activity,
    activityGroups,
  };
}

/**
 * The part of a status reply the heartbeat does not carry (model v5). An older service sends neither
 * field: `digestPending` reads as 0, as the model reads it, and `counters` stays null («не сообщает»).
 * @returns {{ digestPending: number, counters: import("./model.js").ServiceCounters|null, atUtcMs: number }}
 */
export function serviceStatusOf(message) {
  return {
    digestPending: Number.isSafeInteger(message.digest_pending) ? message.digest_pending : 0,
    counters: message.counters ?? null,
    atUtcMs: message.heartbeat.utc_ms,
  };
}

function reduceMessage(state, message, mono, utc) {
  switch (message.type) {
    case "welcome": {
      const next = acceptHeartbeat(state, message.heartbeat, true, mono, utc);
      if (next === state || next.heartbeat !== message.heartbeat) return next;
      // the counters of an earlier run of the service are not this run's: the next status reply brings them
      const sameRun = state.heartbeat?.generation === message.heartbeat.generation && state.heartbeat?.boot === message.heartbeat.boot;
      return {
        ...next, serviceStatus: sameRun ? state.serviceStatus : null,
        service: { version: message.service_version, session: message.session, devMode: message.dev_mode, protocol: message.protocol },
      };
    }
    case "status": {
      const next = acceptHeartbeat(state, message.heartbeat, true, mono, utc);
      if (next === state || next.heartbeat !== message.heartbeat) return next;
      return { ...next, serviceStatus: serviceStatusOf(message) };
    }
    case "heartbeat":
      return acceptHeartbeat(state, message.heartbeat, false, mono, utc);
    case "events":
      return { ...state, records: mergeRecords(state.records, message.records), recordsMore: state.recordsMore || message.more, prompts: keepPromptRecords(state.prompts, message.records) };
    case "event":
      return { ...state, records: mergeRecords(state.records, [message.record]), prompts: keepPromptRecords(state.prompts, [message.record]) };
    case "prompt": {
      const entry = {
        prompt: message.prompt, phase: "idle", chosen: null, notice: null, error: null, closed: null, rule: null, ruleScope: null, sinceMono: mono,
        deadlineMono: mono + (message.prompt.expires_utc_ms - serviceNowUtc(state, mono, utc)),
        record: recordBySeq(state, message.prompt.seq),
      };
      const index = state.prompts.findIndex((item) => item.prompt.seq === message.prompt.seq);
      // One prompt per record: a new prompt for the same record replaces the old one in place
      // (a new nonce; the answer still in flight for the old nonce no longer touches it).
      const prompts = index >= 0
        ? state.prompts.map((item, at) => (at === index ? entry : item))
        : [...state.prompts, entry];
      return { ...state, prompts, policyVersion: Math.max(state.policyVersion ?? 0, message.prompt.policy_version) };
    }
    case "prompt_closed":
      return closePrompt(state, message.seq, message.reason, mono);
    case "activity":
      if (message.category) {
        const previous = state.activityGroups?.[message.category];
        if (previous && previous.request > message.request) return state;
        return { ...state, activityGroups: { ...state.activityGroups, [message.category]: { ...message, receivedAtUtc: utc } } };
      }
      // Minute rollover can start the next chart read before the previous
      // one finishes. Request IDs increase for this page's entire lifetime.
      if (state.activity && state.activity.request > message.request) return state;
      return { ...state, activity: { ...message, receivedAtUtc: utc } };
    case "apps":
      return { ...state, data: { ...state.data, apps: message } };
    case "rules": {
      // A continuation page (rules after an id) of the same policy version is appended; anything else replaces.
      const previous = state.data.rules;
      const continues = state.rulesAfter !== null && previous !== null && previous.policy_version === message.policy_version;
      const rules = continues
        ? { ...message, rules: [...previous.rules, ...message.rules.filter((rule) => !previous.rules.some((known) => known.id === rule.id))] }
        : message;
      return { ...state, rulesAfter: null, data: { ...state.data, rules }, policyVersion: Math.max(state.policyVersion ?? 0, message.policy_version) };
    }
    case "sessions":
      return { ...state, data: { ...state.data, sessions: message } };
    default:
      // decision_result and error are answers to requests; the requester handles them.
      return state;
  }
}

function reduceEnvelope(state, env, mono, utc) {
  switch (env.t) {
    case "security_mutes":
      return { ...state, securityMutes: env.items, securityMutesError: env.error ?? null, securityMutesRevision: state.securityMutesRevision + 1 };
    case "hello":
      return { ...state, host: { version: env.host_version, locale: env.locale, devMode: env.dev_mode, captureExcluded: env.capture_excluded,
        soundEnabled: typeof env.sound_enabled === "boolean" ? env.sound_enabled : null } };
    case "link": {
      const link = { state: env.state, detail: env.detail };
      if (env.state === "untrusted_service") {
        // Something that is not the RADAR-13 service answered. Nothing it said is kept.
        return {
          ...state, link, verdict: null, lastSignalMono: null, heartbeat: null, heartbeatAtMono: null, heartbeatAtUtc: null,
          service: null, serviceStatus: null, records: [], recordsMore: false, activity: null, activityGroups: {}, prompts: [], heartbeatEpoch: null,
          data: { apps: null, rules: null, sessions: null }, rulesAfter: null, drawerSeq: null,
        };
      }
      if (env.state !== "connected") return { ...state, link, verdict: null };
      // A new connection: until its welcome arrives, nothing of the earlier one counts as fresh.
      if (state.link.state !== "connected") return { ...state, link, linkEpoch: state.linkEpoch + 1, verdict: null };
      return { ...state, link };
    }
    case "fresh":
      return {
        ...state,
        verdict: { fresh: env.fresh, reason: env.reason, ageMs: env.age_ms, atMono: mono },
        lastSignalMono: env.fresh ? mono : state.lastSignalMono,
      };
    case "msg":
      // Messages are believed only while the host reports a connected, verified service.
      if (state.link.state !== "connected") return dropMessage(state);
      return reduceMessage(state, env.message, mono, utc);
    default:
      return state;
  }
}

/**
 * The service says a prompt is no longer open (answered in this or another
 * window, expired, withdrawn, evicted at capacity, or closed after a tampered
 * answer). Its buttons go away at once in every window; the card keeps a
 * short closing line and is then removed by the prompt stack.
 *
 * An answer this page sent and the service accepted (phase "accepted") is
 * left as it is: the closing message only confirms it. A prompt this page
 * does not know is ignored.
 */
function closePrompt(state, seq, reason, mono) {
  const entry = state.prompts.find((item) => item.prompt.seq === seq);
  if (!entry || entry.phase === "accepted") return state;
  return updatePrompt(state, seq, { phase: "closed", closed: reason, error: null, notice: null }, mono);
}

/**
 * Changes the entry of one prompt. With a nonce only the prompt issued with that nonce is
 * touched: the answer to a prompt that has since been replaced (same seq, new nonce) must not
 * close the new one.
 */
function updatePrompt(state, seq, change, mono, nonce = null) {
  let touched = false;
  const prompts = state.prompts.map((entry) => {
    if (entry.prompt.seq !== seq || (nonce !== null && entry.prompt.nonce !== nonce)) return entry;
    touched = true;
    return { ...entry, ...change, sinceMono: mono };
  });
  return touched ? { ...state, prompts } : state;
}

/**
 * The reducer. Every action carries the clocks it needs (`mono`, `utc`), so
 * the function itself reads no clock.
 *
 * Actions:
 *   { type: "transport", kind, scene }
 *   { type: "envelope", env, mono, utc }            a VALIDATED host envelope
 *   { type: "envelope/dropped" }
 *   { type: "locale", locale }
 *   { type: "drawer/open", seq } / { type: "drawer/close" }
 *   { type: "prompt/sending", seq, nonce, offer, mono }
 *   { type: "prompt/result", seq, nonce, result, mono }    result: a decision_result message, or { error: { code } }
 *   { type: "prompt/no_reply", seq, nonce, mono }
 *   { type: "prompt/notice", seq, nonce, code, mono }      nothing was sent ("not_connected", "bad_request")
 *   { type: "prompt/expire", seq, nonce, mono }
 *   { type: "rules/expect", after }               a get_rules page is about to be asked for
 *   The prompt actions match by seq AND nonce when a nonce is given.
 *   { type: "prompt/remove", seq, nonce? }
 *   { type: "prompt/front", seq } / { type: "prompt/back", seq }
 */
export function reduce(state, action) {
  switch (action.type) {
    case "transport":
      return {
        ...state,
        transport: { kind: action.kind, scene: action.scene ?? null },
        link: action.kind === "none" ? { state: "no_service", detail: null } : state.link,
      };
    case "envelope":
      return reduceEnvelope(state, action.env, action.mono, action.utc);
    case "envelope/dropped":
      return { ...state, dropped: { ...state.dropped, envelopes: state.dropped.envelopes + 1 } };
    case "locale":
      return state.locale === action.locale ? state : { ...state, locale: action.locale };
    case "drawer/open":
      return state.drawerSeq === action.seq ? state : { ...state, drawerSeq: action.seq };
    case "data/clear":
      // A view asks for fresh data: forget a cached reply of this kind ("apps", "rules", "sessions").
      return state.data[action.kind] === null || !(action.kind in state.data)
        ? state : { ...state, data: { ...state.data, [action.kind]: null } };
    case "drawer/close":
      return state.drawerSeq === null ? state : { ...state, drawerSeq: null };
    case "prompt/sending":
      return updatePrompt(state, action.seq, { phase: "sending", chosen: action.offer, notice: null }, action.mono, action.nonce ?? null);
    case "prompt/result": {
      const result = action.result ?? {};
      const errorCode = result.error ? String(result.error.code) : null;
      let next = state;
      if (Number.isSafeInteger(result.policy_version)) {
        next = { ...next, policyVersion: Math.max(next.policyVersion ?? 0, result.policy_version) };
      }
      const nonce = action.nonce ?? null;
      if (errorCode === null) {
        const ruleScope = result.scope === "user" || result.scope === "machine" ? result.scope : null;
        return updatePrompt(next, action.seq, { phase: "accepted", rule: result.rule ?? null, ruleScope, notice: null }, action.mono, nonce);
      }
      if (errorKeepsPrompt(errorCode)) return updatePrompt(next, action.seq, { phase: "idle", notice: errorCode, chosen: null }, action.mono, nonce);
      return updatePrompt(next, action.seq, { phase: "closed", error: errorCode }, action.mono, nonce);
    }
    case "prompt/no_reply":
      return updatePrompt(state, action.seq, { phase: "idle", notice: "no_reply", chosen: null }, action.mono, action.nonce ?? null);
    case "prompt/notice":
      // A failure on the page's side (no link, request not built): nothing was sent, the prompt stays open.
      return updatePrompt(state, action.seq, { phase: "idle", notice: String(action.code), chosen: null }, action.mono, action.nonce ?? null);
    case "prompt/expire":
      return updatePrompt(state, action.seq, { phase: "expired" }, action.mono, action.nonce ?? null);
    case "rules/expect":
      return { ...state, rulesAfter: action.after ?? null };
    case "prompt/remove": {
      // With a nonce only that question goes: a removal timed for an answered prompt must not take
      // away the prompt that has since replaced it (same seq, new nonce).
      const nonce = action.nonce ?? null;
      const prompts = state.prompts.filter((entry) => entry.prompt.seq !== action.seq || (nonce !== null && entry.prompt.nonce !== nonce));
      return prompts.length === state.prompts.length ? state : { ...state, prompts };
    }
    case "prompt/front": {
      const entry = state.prompts.find((item) => item.prompt.seq === action.seq);
      return entry ? { ...state, prompts: [entry, ...state.prompts.filter((item) => item !== entry)] } : state;
    }
    case "prompt/back": {
      const entry = state.prompts.find((item) => item.prompt.seq === action.seq);
      return entry ? { ...state, prompts: [...state.prompts.filter((item) => item !== entry), entry] } : state;
    }
    default:
      return state;
  }
}

// ---------------------------------------------------------------- selectors

/**
 * Decides, at monotonic time `monoNow`, what the interface may say about the
 * present. Only mode "fresh" allows a source to be shown as working.
 *
 * Fresh needs ALL of: a connected link, an accepted heartbeat, a host verdict
 * that says fresh, and a confirmation (heartbeat or fresh verdict) that is
 * not older than WATCHDOG_MS on the page's own monotonic clock.
 *
 * @param {ReturnType<typeof initialState>} state
 * @param {number} monoNow
 * @returns {Status}
 */
export function statusOf(state, monoNow) {
  const heartbeatAge = state.heartbeatAtMono === null ? null : Math.max(0, monoNow - state.heartbeatAtMono);
  const out = (mode, reason, ageMs) => ({ mode, fresh: mode === "fresh", reason, ageMs, detail: state.link.detail ?? null });

  if (state.transport.kind === "none") return out("no_transport", null, null);
  switch (state.link.state) {
    case "untrusted_service": return out("untrusted", null, null);
    case "protocol_mismatch": return out("protocol_mismatch", null, null);
    case "no_service": return out("no_service", "disconnected", heartbeatAge);
    case "lost": return out("lost", "disconnected", heartbeatAge);
    case "connecting": return out("connecting", null, heartbeatAge);
    default: break;
  }
  if (state.heartbeat === null) return out("connecting", "no_heartbeat", null);
  // Connected again, but the welcome of this connection has not arrived: the old heartbeat is history.
  if (state.heartbeatEpoch !== state.linkEpoch) return out("connecting", "no_heartbeat", heartbeatAge);

  const verdict = state.verdict;
  if (verdict && !verdict.fresh) {
    const base = typeof verdict.ageMs === "number" ? verdict.ageMs + Math.max(0, monoNow - verdict.atMono) : heartbeatAge;
    return out("stale", verdict.reason, base);
  }
  const sinceSignal = state.lastSignalMono === null ? Infinity : monoNow - state.lastSignalMono;
  if (sinceSignal > WATCHDOG_MS) return out("stale", "watchdog", heartbeatAge);
  // The host owns the freshness verdict: until it has said "fresh" the heartbeat alone is not enough.
  if (!verdict) return out("connecting", "no_heartbeat", heartbeatAge);
  return out("fresh", "ok", heartbeatAge);
}

/**
 * One row per source, in the fixed order, for every status surface.
 *
 * When the status is not fresh every row has `present: "unknown"`: the last
 * known state is carried separately in `lastKnown` and must be worded as old.
 * A partial source is "narrowed" when its reason is a quiet one (partial.js),
 * otherwise a problem.
 *
 * @returns {{ source: string, number: number, present: "live"|"narrowed"|"problem"|"unknown", mark: string,
 *             state: string|null, lastKnown: import("./model.js").SourceHealth|null, known: boolean }[]}
 */
export function sourceRows(state, status) {
  const reported = new Map();
  for (const source of state.heartbeat?.sources ?? []) if (!reported.has(source.source)) reported.set(source.source, source);
  const order = [...SOURCES, ...[...reported.keys()].filter((id) => !SOURCES.includes(id))];
  return order.map((source, index) => {
    const health = reported.get(source) ?? null;
    if (!status.fresh || health === null) {
      return { source, number: index + 1, present: "unknown", mark: "unknown", state: null, lastKnown: health, known: false };
    }
    return {
      source, number: index + 1,
      present: health.lost_events > 0 ? "problem" : sourceStateClass(health.state, health.reason, source),
      mark: health.lost_events > 0 ? "problem" : sourceStateMark(health.state, health.reason, source),
      state: health.state, lastKnown: health, known: true,
    };
  });
}

/**
 * The numbers of the "how we observe" answer. `working` is null whenever the
 * status is not fresh: there is no number to show. `narrowed` counts the
 * sources whose observation a setting narrows (partial for a quiet reason):
 * they are not working fully, and not a problem either.
 */
export function coverageSummary(state, status) {
  const rows = sourceRows(state, status);
  const total = rows.length;
  if (!status.fresh) {
    const lastWorking = rows.filter((row) => row.lastKnown?.state === "working").length;
    return { total, working: null, narrowed: null, lastWorking: state.heartbeat ? lastWorking : null, byState: {}, rows };
  }
  const byState = {};
  for (const row of rows) byState[row.state] = (byState[row.state] ?? 0) + 1;
  const narrowed = rows.filter((row) => row.present === "narrowed").length;
  return { total, working: byState.working ?? 0, narrowed, lastWorking: byState.working ?? 0, byState, rows };
}

/**
 * The service's wall clock now, from its last heartbeat and the page's monotonic clock; the
 * page's own wall clock when there is no heartbeat. Deadlines the service sets (prompt expiry)
 * are measured against this, so a change of the computer's clock does not move them.
 */
export function serviceNowUtc(state, monoNow, utcNow) {
  if (!state.heartbeat || state.heartbeatAtMono === null) return utcNow;
  return state.heartbeat.utc_ms + Math.max(0, monoNow - state.heartbeatAtMono);
}

/** The policy version to put into a decision: the newest one the page has seen. */
export function currentPolicyVersion(state) {
  return state.policyVersion ?? state.heartbeat?.policy_version ?? 0;
}

/** Whether a decision can be sent at all. */
export function canDecide(state) {
  return state.link.state === "connected" && state.transport.kind !== "none";
}

/** Finds a record by its journal sequence number: among the loaded records, or the one an open question keeps. */
export function recordBySeq(state, seq) {
  return state.records.find((record) => record.seq === seq)
    ?? state.prompts.find((entry) => entry.prompt.seq === seq)?.record
    ?? null;
}

/**
 * File names of processes known from the loaded records, for wording
 * ("owner: chrome.exe"). An exact key (pid + creation time) wins over a bare
 * pid; a bare pid is only a hint, because Windows reuses process ids.
 * @returns {(key: import("./model.js").ProcessKey) => string|null}
 */
export function processNameResolver(records) {
  const exact = new Map();
  const byPid = new Map();
  const note = (key, path) => {
    if (!key || typeof path !== "string" || path === "") return;
    const cut = Math.max(path.lastIndexOf("\\"), path.lastIndexOf("/"));
    const name = cut >= 0 ? path.slice(cut + 1) : path;
    if (name === "") return;
    if (key.created !== "0" && !exact.has(`${key.pid}:${key.created}`)) exact.set(`${key.pid}:${key.created}`, name);
    if (!byPid.has(key.pid)) byPid.set(key.pid, name);
  };
  // Records are newest first: the first name seen for a pid is the most recent one.
  for (const record of records) {
    const body = record.body;
    if (body?.type !== "observation") continue;
    const kind = body.observation?.kind ?? {};
    if (kind.type === "process_started" || kind.type === "process_seen") note(kind.process, kind.image);
    else if (body.app) note(kind.process ?? kind.caller ?? kind.writer ?? null, body.app.path);
  }
  return (key) => {
    if (!key) return null;
    // An exact key resolves only to the same instance; a weak key (no creation time) resolves by pid as a hint.
    if (key.created !== "0") return exact.get(`${key.pid}:${key.created}`) ?? null;
    return byPid.get(key.pid) ?? null;
  };
}

/** The reason of the source wfp_inbound while the computer-wide setting hides drops by port-scanning prevention. */
export const SCAN_EVENTS_OFF = "wfp.scan_events_off";

/**
 * When Windows did not report drops by its port-scanning prevention (source
 * wfp_inbound with reason `wfp.scan_events_off`), from the loaded
 * source_state_changed records of that source and the last heartbeat: a change
 * whose reason is scan_events_off opens a span, any other change closes it; the
 * heartbeat says whether it is still open (and since when, when no record of
 * the change is loaded). Asked about a span, the resolver answers whether it
 * overlaps such a time. The heartbeat is the service's word as last received:
 * the caller decides whether it is fresh enough to say "now".
 * @returns {(fromUtcMs: number, toUtcMs: number) => boolean}
 */
export function scanEventsOffResolver(records, heartbeat) {
  const changes = records
    .filter((record) => record?.body?.type === "observation"
      && record.body.observation?.kind?.type === "source_state_changed"
      && record.body.observation.kind.source === "wfp_inbound")
    .sort((a, b) => a.seq - b.seq);
  /** @type {[number, number][]} */
  const spans = [];
  let open = null;
  for (const record of changes) {
    const at = record.at?.utc_ms ?? 0;
    const off = record.body.observation.kind.reason === SCAN_EVENTS_OFF;
    if (off && open === null) open = at;
    else if (!off && open !== null) {
      spans.push([open, at]);
      open = null;
    }
  }
  const health = (heartbeat?.sources ?? []).find((entry) => entry.source === "wfp_inbound") ?? null;
  const since = Number.isFinite(health?.since_utc_ms) ? health.since_utc_ms : null;
  if (health?.reason === SCAN_EVENTS_OFF) spans.push([open ?? since ?? -Infinity, Infinity]);
  else if (open !== null) spans.push([open, since !== null && since >= open ? since : Infinity]);
  return (fromUtcMs, toUtcMs) => spans.some(([from, to]) => from < toUtcMs && fromUtcMs < to);
}

// ---------------------------------------------------------------- store

/**
 * A minimal store: state, dispatch, subscribe.
 * @param {typeof reduce} reducer
 * @param {ReturnType<typeof initialState>} state
 */
export function createStore(reducer = reduce, state = initialState()) {
  const listeners = new Set();
  let current = state;
  return {
    getState: () => current,
    dispatch(action) {
      const next = reducer(current, action);
      if (next !== current) {
        current = next;
        for (const listener of [...listeners]) listener(current, action);
      }
      return current;
    },
    /** Subscribes to state changes. Returns the unsubscribe function. */
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
  };
}
