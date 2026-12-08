// RADAR-13 · demo transport. Plays the part of the host AND of the service
// from JSON files under ui/demo/, through exactly the same envelope stream as
// the real bridge (bridge.js), so the page cannot tell the difference except
// by `kind: "demo"` — which is what puts the persistent «ДЕМО · данные
// вымышлены» label on the screen.
//
// It is used only when the page is opened WITHOUT the host and WITH ?demo=1.
//
// DATA FILES. Every file under ui/demo/ is a JSON array of ServerMessage
// objects in the exact wire format of r13-model (a Rust contract test
// deserialises every file as Vec<ServerMessage>): no extra fields, no
// comments. What the transport takes from a scene file:
//   welcome            the first one: the service identity and the heartbeat
//   status             what the host relays after the welcome and every few
//                      seconds (model v5: the digest and the refusal counters)
//   events / event     the journal records the demo service "has"
//   activity           the chart data (60 one-minute buckets ending at T0),
//                      with the journal start and the service's downtime
//   prompt             prompts that are open when the page starts
//   apps, rules, sessions   canned replies for the other views
// The demo client is an administrator when its prompts carry the scope
// "machine" (model v5), otherwise an account without administrator rights: it
// may then remove only the user-scope rules of its own account, as the service
// allows, and its decisions and removals answer with the scope of the rule.
// The `request` field of canned replies is 0 in the files and is replaced by
// the id of the actual request.
//
// ADDING DATA FOR ANOTHER VIEW: put your messages into the file reserved for
// your view (apps.json, history.json, remote.json, health.json — they exist
// and are empty arrays) or add a new file and list it in SHARED_FILES. Scene
// files win over shared files when both contain a reply of the same type.
//
// TIME. Files use absolute times around the fixed epoch T0. On load every
// field named `utc_ms` or `*_utc_ms` is shifted by (now - T0), and process
// creation times by the same amount, so the scene always "just happened".
// With ?freeze=1 nothing is shifted and the page clock is frozen at T0
// (deterministic screenshots).
//
// URL parameters (all optional): scene=<name>, freeze=1,
// decide=<IpcErrorCode> (the first decision or rule revocation is refused with that code).
//
// CAPTURE. When the page was opened with a list at `globalThis.__r13DemoSends`
// (installed by tools/ui before any script runs), every envelope the page posts
// is copied into it: tools/ui/capture-sends.mjs writes ui/tests/page-sends.json
// from what the page really sends, and tools/ui/shots.mjs checks every send of
// every shot against that file. Without the list nothing is recorded.

import { appCategory } from "../app-groups.js";
import * as clock from "../clock.js";
import { capabilityOf, MAX_RULES_PER_REPLY, riskRank } from "../model.js";

/** 2026-12-06T14:13:02Z, the "now" of every demo file. */
export const T0 = 1_796_566_382_000;

export const DEMO_HOST_VERSION = "demo";

/** The status is relayed with every this many heartbeats (one a second), as the host polls it. */
const STATUS_EVERY_BEATS = 4;

/**
 * Scenes. `file` is the scene's own data file; `link` is the link state the
 * demo host reports instead of connecting.
 */
export const SCENES = Object.freeze({
  busy: { file: "busy.json" },
  calm: { file: "calm.json" },
  hostile: { file: "hostile.json" },
  queue: { file: "queue.json" },
  // a question with nothing on offer: the withheld choice, disabled, with its reason (model v3)
  withheld: { file: "withheld.json" },
  stale: { file: "busy.json", prompts: false, staleAgeMs: 47_000 },
  lost: { file: "busy.json", prompts: false, lostAfterMs: 2_500, lostAgeMs: 12_000 },
  offline: { link: "no_service", detail: null },
  untrusted: { link: "untrusted_service", detail: "link.challenge_mismatch" },
  mismatch: { link: "protocol_mismatch", detail: "service 2, interface 1" },
  // the busy scene whose journal chain did not verify (its welcome comes first, busy.json follows in SCENE_FILES)
  tampered: { file: "journal-tampered.json" },
  // model v4: port scans from the local network and the internet, minute summaries, the setting change
  scan: { file: "scan.json" },
  // model v4: the computer-wide setting is off, drops by port-scanning prevention are not reported
  scan_off: { file: "scan-off.json" },
  // over a thousand records that need attention in the hour and a seven-digit journal: the figures must fit
  flood: { file: "flood.json", pushRecords: true },
  // model v5: a fresh installation whose journal begins inside the hour on screen (plain paper before it)
  first: { file: "first.json" },
  // model v5: the service ended without a stop record and started again: a red gap with its reason
  crash: { file: "crash.json" },
  security: { file: "security.json", prompts: false },
  optional_security: { file: "optional-security.json", prompts: false },
});

export const DEFAULT_SCENE = "busy";

/** Files loaded for every scene that has data. Other views append their own here. */
export const SHARED_FILES = Object.freeze(["apps.json", "history.json", "remote.json", "health.json"]);

/**
 * Files loaded for one scene only, between the scene file and the shared
 * files: a canned reply that must agree with that scene (the sessions of the
 * remote-access view; the programs, rules and older journal of the
 * applications and history views). Scenes not listed here use the shared files alone.
 */
const BUSY_VIEWS = ["apps-busy.json", "history-busy.json"];
export const SCENE_FILES = Object.freeze({
  calm: ["remote-calm.json", "apps-calm.json"],
  hostile: ["remote-hostile.json", "apps-hostile.json"],
  busy: BUSY_VIEWS, queue: BUSY_VIEWS, withheld: BUSY_VIEWS, stale: BUSY_VIEWS, lost: BUSY_VIEWS,
  tampered: ["busy.json", ...BUSY_VIEWS],
  scan: ["remote-calm.json", "apps-calm.json"],
  scan_off: ["remote-calm.json", "apps-calm.json"],
  crash: ["remote-calm.json", "apps-calm.json"],
});

const FILETIME_PER_MS = 10_000n;

/**
 * Shifts every wall-clock time in a message by `deltaMs`. Returns a deep copy.
 * Shifted: numeric fields named `utc_ms` or ending in `_utc_ms`; process
 * creation times (`created`, a decimal FILETIME string other than "0").
 */
export function shiftTimes(value, deltaMs) {
  if (Array.isArray(value)) return value.map((item) => shiftTimes(item, deltaMs));
  if (value === null || typeof value !== "object") return value;
  const out = {};
  for (const [key, item] of Object.entries(value)) {
    if (typeof item === "number" && (key === "utc_ms" || key.endsWith("_utc_ms"))) out[key] = item + deltaMs;
    else if (key === "created" && typeof item === "string" && item !== "0" && /^[0-9]{1,20}$/.test(item)) {
      out[key] = (BigInt(item) + BigInt(Math.round(deltaMs)) * FILETIME_PER_MS).toString();
    } else out[key] = shiftTimes(item, deltaMs);
  }
  return out;
}

function sameTerm(a, b) {
  if (!a || !b || a.type !== b.type) return false;
  if (a.type === "until") return a.utc_ms === b.utc_ms;
  if (a.type === "until_reboot") return a.boot === b.boot;
  return true;
}

function sameSubject(a, b) {
  return !!a && !!b && a.app === b.app && a.sha256 === b.sha256 && a.signer === b.signer && a.service === b.service;
}

/**
 * The demo "service": answers requests from the loaded messages the way the
 * real service would, including the checks of a decision
 * (crates/r13-policy/src/prompts.rs, "Validating").
 */
export class DemoService {
  /**
   * @param {object[]} messages ServerMessage objects, already time-shifted
   * @param {{ forcedDecisionError?: string|null }} [options]
   */
  constructor(messages, options = {}) {
    this.welcome = messages.find((message) => message.type === "welcome") ?? null;
    this.records = [];
    for (const message of messages) {
      if (message.type === "events") this.records.push(...message.records);
      else if (message.type === "event") this.records.push(message.record);
    }
    const seen = new Set();
    this.records = this.records
      .filter((record) => (seen.has(record.seq) ? false : seen.add(record.seq)))
      .sort((a, b) => b.seq - a.seq);
    this.activity = messages.find((message) => message.type === "activity") ?? null;
    this.status = messages.find((message) => message.type === "status") ?? null;
    this.prompts = messages.filter((message) => message.type === "prompt").map((message) => message.prompt);
    // Model v5: the scope every prompt of this client carries is the scope its rules get; an
    // administrator's is "machine". A scene without prompts is an account without administrator rights.
    this.scope = this.prompts.some((prompt) => prompt.scope === "machine") ? "machine" : "user";
    this.canned = new Map();
    for (const type of ["apps", "rules", "sessions"]) {
      const found = messages.find((message) => message.type === type);
      if (found) this.canned.set(type, found);
    }
    this.policyVersion = this.welcome?.heartbeat.policy_version ?? 1;
    this.nextRule = 1 + Math.max(0, ...(this.canned.get("rules")?.rules ?? []).map((rule) => rule.id));
    this.forcedDecisionError = options.forcedDecisionError ?? null;
    this.beat = this.welcome?.heartbeat.beat ?? 1;
    /** Messages the service broadcasts after a reply (prompt_closed), drained by the transport. */
    this.outbox = [];
  }

  /** Closes an open prompt and queues the broadcast that says why (ServerMessage prompt_closed). */
  closePrompt(index, reason) {
    const [prompt] = this.prompts.splice(index, 1);
    if (prompt) this.outbox.push({ type: "prompt_closed", seq: prompt.seq, reason });
  }

  /** Prompts whose time ran out: closed with reason "expired". */
  expirePrompts(nowUtcMs) {
    for (let index = this.prompts.length - 1; index >= 0; index -= 1) {
      if (nowUtcMs >= this.prompts[index].expires_utc_ms) this.closePrompt(index, "expired");
    }
  }

  /** Takes the queued broadcasts. */
  drain() {
    const out = this.outbox;
    this.outbox = [];
    return out;
  }

  /** A heartbeat for "now": the next beat, with every time moved along. */
  nextHeartbeat(elapsedMs) {
    this.beat += 1;
    const heartbeat = shiftTimes(this.welcome.heartbeat, elapsedMs);
    heartbeat.beat = this.beat;
    heartbeat.policy_version = this.policyVersion;
    return heartbeat;
  }

  /**
   * The status reply the host relays (model v5) with the given heartbeat, or null when the scene has none.
   * @param {object} heartbeat
   */
  statusWith(heartbeat) {
    return this.status ? { ...this.status, request: 0, heartbeat } : null;
  }

  /** @returns {object} the reply ServerMessage */
  handle(message, nowUtcMs) {
    const request = message.request;
    switch (message.type) {
      case "get_events": return this.getEvents(message);
      case "get_activity": return this.getActivity(message, nowUtcMs);
      case "get_apps": {
        const canned = this.canned.get("apps") ?? { type: "apps", apps: [] };
        return { ...canned, request, total: Number.isSafeInteger(canned.total) ? canned.total : canned.apps.length };
      }
      case "get_rules": return this.getRules(message);
      case "get_sessions": return { ...(this.canned.get("sessions") ?? { type: "sessions", sessions: [] }), request };
      case "decide": return this.decide(message, nowUtcMs);
      case "revoke_rule": return this.revoke(message);
      default:
        return { type: "error", request: request ?? null, error: { code: "bad_frame", message: "unknown message" } };
    }
  }

  getEvents(message) {
    const filter = message.filter ?? {};
    const limit = Math.max(0, Math.min(500, Number(message.limit) || 0));
    const matching = this.records.filter((record) => {
      if (typeof message.before_seq === "number" && record.seq >= message.before_seq) return false;
      const body = record.body;
      const security = body.type === "observation" && body.observation.kind?.type === "security" ? body.observation.kind.event : null;
      if ((filter.security_only || filter.security_family) && !security) return false;
      if (filter.security_family && security.family !== filter.security_family) return false;
      if (filter.capability) {
        if (body.type !== "observation" || capabilityOf(body.observation.kind) !== filter.capability) return false;
      }
      if (filter.app) {
        if (body.type !== "observation" || body.app?.key !== filter.app) return false;
      }
      if (filter.min_level) {
        if (body.type !== "observation" || riskRank(body.risk?.level) < riskRank(filter.min_level)) return false;
      }
      return true;
    });
    return { type: "events", request: message.request, records: matching.slice(0, limit), more: matching.length > limit };
  }

  /**
   * One page of rules, as crates/r13-model ipc.rs GetRules: ascending ids
   * greater than `after`, at most `limit` (1..=500; 0 or more is refused with
   * invalid_request), `more` when rules with greater ids remain.
   */
  getRules(message) {
    const { request, after, limit } = message;
    const validAfter = after === null || (Number.isSafeInteger(after) && after >= 0);
    if (!validAfter || !Number.isSafeInteger(limit) || limit < 1 || limit > MAX_RULES_PER_REPLY) {
      return { type: "error", request: request ?? null, error: { code: "invalid_request", message: "get_rules needs after (null or a rule id) and limit 1..=500" } };
    }
    const canned = this.canned.get("rules") ?? { type: "rules", mode: this.welcome?.heartbeat.mode ?? "ask", rules: [] };
    const sorted = [...canned.rules].sort((a, b) => a.id - b.id).filter((rule) => after === null || rule.id > after);
    return {
      type: "rules", request, policy_version: this.policyVersion, mode: canned.mode,
      rules: sorted.slice(0, limit), more: sorted.length > limit,
    };
  }

  getActivity(message, nowUtcMs) {
    const empty = () => ({ counts: [], attention: 0, suspicious: 0 });
    const stored = this.activity;
    const bucketMs = message.bucket_ms;
    const count = Math.max(0, Math.min(2000, Math.round((message.to_utc_ms - message.from_utc_ms) / bucketMs)));
    const buckets = [];
    for (let index = 0; index < count; index += 1) {
      const from = message.from_utc_ms + index * bucketMs;
      let bucket = empty();
      if (stored && stored.bucket_ms === bucketMs) {
        const at = Math.round((from - stored.from_utc_ms) / bucketMs);
        if (at >= 0 && at < stored.buckets.length) bucket = stored.buckets[at];
      }
      buckets.push(bucket);
    }
    if (message.category) {
      for (let index = 0; index < buckets.length; index += 1) buckets[index] = empty();
      for (const record of this.records) {
        const body = record.body;
        if (body?.type !== "observation" || appCategory(body.app) !== message.category) continue;
        const index = Math.floor((record.at.utc_ms - message.from_utc_ms) / bucketMs);
        if (index < 0 || index >= buckets.length) continue;
        const bucket = buckets[index];
        const cap = capabilityOf(body.observation.kind);
        if (cap) {
          let count = bucket.counts.find((item) => item.capability === cap);
          if (!count) { count = { capability: cap, count: 0 }; bucket.counts.push(count); }
          count.count += 1;
        }
        if (body.risk?.level === "attention") bucket.attention += 1;
        if (body.risk?.level === "suspicious") bucket.suspicious += 1;
      }
    }
    const storedEnd = stored ? stored.from_utc_ms + stored.buckets.length * stored.bucket_ms : 0;
    const coverage = [];
    for (const span of stored?.coverage ?? []) {
      // A span that reached the end of the stored window is still open: it lasts until now.
      const open = span.to_utc_ms >= storedEnd - stored.bucket_ms && span.to_utc_ms >= this.welcome.heartbeat.utc_ms - 1000;
      const from = Math.max(span.from_utc_ms, message.from_utc_ms);
      const to = Math.min(open ? Math.max(nowUtcMs, span.to_utc_ms) : span.to_utc_ms, message.to_utc_ms);
      if (to > from) coverage.push({ source: span.source, from_utc_ms: from, to_utc_ms: to, state: span.state });
    }
    const reply = { type: "activity", request: message.request, from_utc_ms: message.from_utc_ms, bucket_ms: bucketMs, buckets, coverage };
    if (message.category) reply.category = message.category;
    // Model v5: where the journal begins, and the intervals the service did not run that overlap the
    // range, whole (not clipped), oldest first; neither is written when empty.
    if (stored?.journal_start) reply.journal_start = stored.journal_start;
    const downtime = (stored?.downtime ?? []).filter((down) => down.to_utc_ms > message.from_utc_ms && down.from_utc_ms < message.to_utc_ms);
    if (downtime.length > 0) reply.downtime = downtime;
    return reply;
  }

  decide(message, nowUtcMs) {
    const command = message.command ?? {};
    const refuse = (errorCode, text) => ({
      type: "decision_result", request: message.request, policy_version: this.policyVersion, rule: null,
      error: { code: errorCode, message: text },
    });
    const index = this.prompts.findIndex((prompt) => prompt.nonce === command.nonce);
    if (index < 0) return refuse("replay", "unknown or used nonce");
    const prompt = this.prompts[index];
    if (nowUtcMs >= prompt.expires_utc_ms) {
      this.closePrompt(index, "expired");
      return refuse("expired", "the prompt has expired");
    }
    if (command.seq !== prompt.seq || !sameSubject(command.subject, prompt.subject)) {
      this.closePrompt(index, "rejected");
      return refuse("mismatch", "the command does not match the prompt");
    }
    const offered = prompt.offers.some((offer) =>
      offer.capability === command.capability && offer.decision === command.decision && sameTerm(offer.term, command.term));
    if (!offered) {
      this.closePrompt(index, "rejected");
      return refuse("not_offered", "the choice was not offered");
    }
    if (this.forcedDecisionError) {
      const forced = this.forcedDecisionError;
      this.forcedDecisionError = null;
      if (forced === "stale_policy") this.policyVersion += 1;
      if (forced === "expired") this.closePrompt(index, "expired");
      else if (forced === "mismatch" || forced === "not_offered") this.closePrompt(index, "rejected");
      else if (forced === "replay") this.prompts.splice(index, 1);
      // Every other code (policy_refused, store_full, elevation_required, ...) keeps the prompt open.
      return refuse(forced, `forced by the demo parameter decide=${forced}`);
    }
    if (command.policy_version !== this.policyVersion) return refuse("stale_policy", "the policy changed");
    if (this.scope !== "machine" && this.welcome?.heartbeat.mode === "strict" && command.decision === "allow") {
      return refuse("elevation_required", "weakening needs elevated confirmation");
    }
    this.closePrompt(index, "answered");
    this.policyVersion += 1;
    const rule = this.nextRule;
    this.nextRule += 1;
    // model v5: the scope of the rule created, which the prompt announced (absent on an older prompt)
    const scope = prompt.scope === "user" || prompt.scope === "machine" ? { scope: prompt.scope } : {};
    return { type: "decision_result", request: message.request, policy_version: this.policyVersion, rule, error: null, ...scope };
  }

  /**
   * Removes a rule, in the order of crates/r13-service (core/decide.rs, "Revoke"): the
   * policy version first, then the rule, then the authorisation — removing a
   * deny or ask rule weakens the policy and in strict mode needs elevation;
   * a client without administrator rights may remove only the user-scope rules
   * its own account created (model v5: a rule for every user, or one whose
   * creator is "another_user", needs elevation). `decide=` refuses the first
   * revocation too. Success names the scope of the removed rule.
   */
  revoke(message) {
    const result = (rule, errorCode, text, scope = null) => ({
      type: "decision_result", request: message.request, policy_version: this.policyVersion, rule,
      error: errorCode ? { code: errorCode, message: text } : null,
      ...(scope ? { scope } : {}),
    });
    if (this.forcedDecisionError) {
      const forced = this.forcedDecisionError;
      this.forcedDecisionError = null;
      if (forced === "stale_policy") this.policyVersion += 1;
      return result(null, forced, `forced by the demo parameter decide=${forced}`);
    }
    if (message.policy_version !== this.policyVersion) return result(null, "stale_policy", "the policy changed");
    const canned = this.canned.get("rules");
    const rules = canned?.rules ?? [];
    const target = rules.find((rule) => rule.id === message.rule);
    if (!target) return result(null, "unknown_reference", "no such rule");
    const mode = this.welcome?.heartbeat.mode ?? canned.mode;
    const elevated = this.scope === "machine";
    if (!elevated && mode === "strict" && target.decision !== "allow") return result(null, "elevation_required", "weakening needs elevated confirmation");
    const targetScope = target.scope === "user" ? "user" : "machine";
    if (!elevated && (targetScope !== "user" || target.created_by?.sid === "another_user")) {
      return result(null, "elevation_required", "the rule applies to every user or was created by another user");
    }
    this.canned.set("rules", { ...canned, rules: rules.filter((rule) => rule !== target) });
    this.policyVersion += 1;
    return result(target.id, null, "", targetScope);
  }
}

async function fetchJson(name) {
  const response = await fetch(new URL(`../../demo/${name}`, import.meta.url), { cache: "no-store" });
  if (!response.ok) throw new Error(`demo file ${name}: HTTP ${response.status}`);
  const data = await response.json();
  if (!Array.isArray(data)) throw new Error(`demo file ${name}: not an array`);
  return data;
}

/**
 * Creates the demo transport.
 * @param {object} [options]
 * @param {string} [options.scene]
 * @param {boolean} [options.freeze]
 * @param {string|null} [options.forcedDecisionError]
 * @param {(name: string) => Promise<object[]>} [options.loadFile]   injected in tests
 * @param {{ setTimeout: Function, clearTimeout: Function, setInterval: Function, clearInterval: Function }} [options.timers]
 */
export function createDemoTransport(options = {}) {
  const sceneName = Object.hasOwn(SCENES, options.scene ?? "") ? options.scene : DEFAULT_SCENE;
  const scene = SCENES[sceneName];
  const frozen = options.freeze === true;
  const loadFile = options.loadFile ?? fetchJson;
  const timers = options.timers ?? globalThis;

  let deliver = () => {};
  let service = null;
  let stopped = false;
  let started = false;
  let startedAtUtc = 0;
  const handles = [];

  const emit = (envelope) => {
    if (!stopped) deliver(envelope);
  };
  const later = (ms, fn) => {
    if (frozen) queueMicrotask(fn);
    else handles.push(["t", timers.setTimeout(fn, ms)]);
  };
  const every = (ms, fn) => {
    if (!frozen) handles.push(["i", timers.setInterval(fn, ms)]);
  };

  async function boot() {
    if (frozen) clock.freeze(T0);
    emit({ t: "hello", host_version: DEMO_HOST_VERSION, locale: null, dev_mode: true, capture_excluded: false });
    emit({ t: "link", state: "connecting", detail: null });

    if (scene.link) {
      later(180, () => {
        emit({ t: "link", state: scene.link, detail: scene.detail ?? null });
        emit({ t: "fresh", fresh: false, reason: "disconnected", age_ms: null });
      });
      return;
    }

    let messages;
    try {
      const files = [scene.file, ...(SCENE_FILES[sceneName] ?? []), ...SHARED_FILES];
      const loaded = await Promise.all(files.map((name) => loadFile(name)));
      messages = loaded.flat();
    } catch (error) {
      emit({ t: "link", state: "no_service", detail: String(error?.message ?? error).slice(0, 200) });
      return;
    }
    if (stopped) return;

    const now = clock.now();
    startedAtUtc = now;
    const delta = frozen ? 0 : now - T0;
    messages = messages.map((message) => shiftTimes(message, delta));
    if (scene.prompts === false) messages = messages.filter((message) => message.type !== "prompt");

    const staleAge = scene.staleAgeMs ?? 0;
    if (staleAge > 0 && frozen) {
      // The service fell silent `staleAge` ago: its last heartbeat is that old.
      messages = messages.map((message) =>
        message.type === "welcome" ? { ...message, heartbeat: shiftTimes(message.heartbeat, -staleAge) } : message);
    }

    service = new DemoService(messages, { forcedDecisionError: options.forcedDecisionError ?? null });
    if (!service.welcome) {
      emit({ t: "link", state: "no_service", detail: "demo scene has no welcome message" });
      return;
    }

    emit({ t: "link", state: "connected", detail: null });
    emit({ t: "msg", message: service.welcome });
    // the host asks for the status right after the welcome and relays it (model v5: digest and counters)
    const firstStatus = service.statusWith(service.welcome.heartbeat);
    if (firstStatus) emit({ t: "msg", message: firstStatus });

    if (staleAge > 0 && frozen) {
      emit({ t: "fresh", fresh: false, reason: "stale_heartbeat", age_ms: staleAge });
      return;
    }

    emit({ t: "fresh", fresh: true, reason: "ok", age_ms: 0 });
    for (const prompt of service.prompts) emit({ t: "msg", message: { type: "prompt", prompt } });
    if (scene.pushRecords) {
      // A long session: the records came in one by one while the page was open, so the page holds more of
      // them than one get_events reply carries (pushed events accumulate up to store.js MAX_RECORDS).
      for (const record of [...service.records].sort((a, b) => a.seq - b.seq)) emit({ t: "msg", message: { type: "event", record } });
    }

    let beats = 0;
    let lastBeatAt = clock.mono();
    let silent = false;
    every(1000, () => {
      const elapsed = clock.now() - startedAtUtc;
      if (!silent && staleAge > 0 && beats >= 2) silent = true;
      if (silent) {
        const age = clock.mono() - lastBeatAt;
        // The host's guard calls the heartbeat stale after five seconds; the page's own watchdog is faster.
        if (age > 5000) emit({ t: "fresh", fresh: false, reason: "stale_heartbeat", age_ms: Math.round(age) });
        return;
      }
      beats += 1;
      lastBeatAt = clock.mono();
      const heartbeat = service.nextHeartbeat(elapsed);
      emit({ t: "msg", message: { type: "heartbeat", heartbeat } });
      // every few seconds the host's status poll is relayed too, carrying the same heartbeat
      const relayed = beats % STATUS_EVERY_BEATS === 0 ? service.statusWith(heartbeat) : null;
      if (relayed) emit({ t: "msg", message: relayed });
      emit({ t: "fresh", fresh: true, reason: "ok", age_ms: 0 });
      service.expirePrompts(clock.now());
      for (const broadcast of service.drain()) emit({ t: "msg", message: broadcast });
    });

    if (scene.lostAfterMs) {
      later(scene.lostAfterMs, () => {
        silent = true;
        emit({ t: "link", state: "lost", detail: "pipe closed (demo)" });
        emit({ t: "fresh", fresh: false, reason: "disconnected", age_ms: frozen ? scene.lostAgeMs ?? null : 0 });
      });
    }
  }

  function onSend(message) {
    if (!service) {
      // as the host does (crates/r13-ui/src/bridge.rs): no link — no answer can come
      emit({ t: "msg", message: { type: "error", request: message?.request ?? null, error: { code: "unavailable", message: "the service link is not connected" } } });
      return;
    }
    if (message?.type === "hello" || message?.type === "get_status") {
      emit({ t: "msg", message: { type: "error", request: message.request ?? null, error: { code: "bad_frame", message: "host-owned message" } } });
      return;
    }
    const reply = service.handle(message, clock.now());
    const broadcasts = service.drain();
    later(frozen ? 0 : 40, () => {
      emit({ t: "msg", message: reply });
      for (const broadcast of broadcasts) emit({ t: "msg", message: broadcast });
    });
  }

  return {
    kind: "demo",
    scene: sceneName,
    start(onEnvelope) {
      deliver = onEnvelope;
    },
    post(envelope) {
      if (stopped || envelope === null || typeof envelope !== "object") return;
      const capture = globalThis.__r13DemoSends;
      if (Array.isArray(capture)) capture.push(JSON.parse(JSON.stringify(envelope)));
      if (envelope.t === "ready") {
        if (!started) {
          started = true;
          boot();
        }
      } else if (envelope.t === "send") onSend(envelope.message);
      // "ui" actions have no effect in the demo.
    },
    stop() {
      stopped = true;
      for (const [kind, handle] of handles) (kind === "t" ? timers.clearTimeout : timers.clearInterval)(handle);
      if (frozen) clock.unfreeze();
    },
  };
}
