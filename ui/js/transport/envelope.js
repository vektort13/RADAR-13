// RADAR-13 · defensive validation of everything that enters the page.
//
// Pure: no DOM, no I/O. Nothing here throws on bad input: a malformed
// envelope or message is reported as { ok: false, why } and the caller drops
// and counts it. The checks are structural (types, ranges, known enum
// values); they do not make an untrusted sender trusted. Trust in the service
// is established by the host (see bridge.js).

import {
  CAPABILITIES, DECISIONS, ENFORCEMENTS, MAX_ACTIVITY_BUCKETS, MAX_DOWNTIMES, MAX_RULES_PER_REPLY, MIN_ACTIVITY_BUCKET_MS, MODES,
  PATH_CLASSES, PROMPT_CLOSED_REASONS, PROMPT_TIMINGS, RISK_LEVELS, RULE_SCOPES, SERVICE_COUNTERS, SIGNATURE_STATES, SOURCE_STATES,
} from "../model.js";
import { APP_CATEGORIES } from "../app-groups.js";
import { SECURITY_CHECK_STATES, SECURITY_FAMILIES, SECURITY_FLAGS, SECURITY_KINDS, SECURITY_ORIGINS } from "../security.js";
import { isMuteKey } from "../security-mutes.js";

export const LINK_STATES = Object.freeze(["connecting", "connected", "no_service", "untrusted_service", "protocol_mismatch", "lost"]);
export const FRESH_REASONS = Object.freeze(["ok", "no_heartbeat", "stale_heartbeat", "generation_changed", "challenge_failed", "disconnected"]);
export const SERVER_MESSAGE_TYPES = Object.freeze([
  "welcome", "status", "heartbeat", "events", "event", "prompt", "prompt_closed", "apps", "rules", "sessions",
  "decision_result", "activity", "error",
]);
/** Client messages the page may send. `hello` and `get_status` belong to the host. */
export const PAGE_CLIENT_MESSAGE_TYPES = Object.freeze([
  "get_events", "get_apps", "get_rules", "get_sessions", "get_activity", "decide", "revoke_rule",
]);
export const UI_ACTIONS = Object.freeze(["open_docs", "set_locale", "hide_window", "open_website", "set_sound", "preview_sound", "open_windows_security", "mute_security", "unmute_security"]);

const MAX_BUCKETS = MAX_ACTIVITY_BUCKETS;
const MAX_LIST = 5000;
const MAX_OFFERS = 16;
/** Longest link detail kept, in code points (the host cuts it to 256; see bridge.js section 2). */
export const MAX_LINK_DETAIL = 256;

const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const isString = (value, max = 65536) => typeof value === "string" && value.length <= max;
const isStringOrNull = (value, max) => value === null || isString(value, max);
const isBool = (value) => typeof value === "boolean";
const isUint = (value) => Number.isSafeInteger(value) && value >= 0;
const isUintOrNull = (value) => value === null || isUint(value);
const isTime = (value) => typeof value === "number" && Number.isFinite(value) && Math.abs(value) < 8.64e15;
const isTimeOrNull = (value) => value === null || isTime(value);
// serde's u64 decimal: no sign, no leading zeros, at most 2^64 - 1
const isDecimalString = (value) => typeof value === "string" && /^(0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) <= 18446744073709551615n;
const oneOf = (list, value) => typeof value === "string" && list.includes(value);
/** An optional RuleScope (model v5): absent, or one of the two scopes. */
const isScopeOrAbsent = (value) => value === undefined || oneOf(RULE_SCOPES, value);
const isU32 = (value) => isUint(value) && value <= 4_294_967_295;

const fail = (why) => ({ ok: false, why });
const ok = (value) => ({ ok: true, value });

export function isProcessKey(value) {
  return isObject(value) && isUint(value.pid) && isDecimalString(value.created);
}

/**
 * An application identity. `signature` must be one of the four states; a
 * signer must be present exactly when the state is "untrusted" or "trusted"
 * (an identity that claims "unsigned" and names a signer contradicts itself).
 */
export function isAppIdentity(value) {
  if (!isObject(value) || !oneOf(SIGNATURE_STATES, value.signature)) return false;
  const signed = value.signature === "untrusted" || value.signature === "trusted";
  const signerOk = value.signer === null
    ? !signed
    : signed && isObject(value.signer) && isString(value.signer.subject, 1024) && isBool(value.signer.trusted)
      && value.signer.trusted === (value.signature === "trusted");
  return signerOk && isString(value.key, 4096) && isString(value.path, 4096) && oneOf(PATH_CLASSES, value.path_class)
    && isStringOrNull(value.sha256, 128)
    && (value.md5 === undefined || value.md5 === null || (typeof value.md5 === "string" && /^[0-9a-f]{32}$/i.test(value.md5)))
    && (value.run_as === undefined || isStringOrNull(value.run_as, 1024))
    && (value.category === undefined || value.category === null || oneOf(APP_CATEGORIES, value.category))
    && (value.component_running === undefined || value.component_running === null || isBool(value.component_running))
    && isStringOrNull(value.package_family, 512) && isStringOrNull(value.service, 512) && isStringOrNull(value.file_version, 128);
}

export function isRiskSummary(value) {
  return isObject(value) && isUint(value.score) && value.score <= 100 && oneOf(RISK_LEVELS, value.level)
    && Array.isArray(value.reasons) && value.reasons.length <= 64
    && value.reasons.every((reason) => isObject(reason) && isString(reason.code, 96) && Number.isSafeInteger(reason.weight))
    && Array.isArray(value.alternatives) && value.alternatives.length <= 64
    && value.alternatives.every((item) => isString(item, 96));
}

export function isTerm(value) {
  if (!isObject(value)) return false;
  if (value.type === "forever") return true;
  if (value.type === "until_reboot") return isString(value.boot, 128);
  if (value.type === "until") return isTime(value.utc_ms);
  return false;
}

function isSubjectMatch(value) {
  return isObject(value) && isString(value.app, 4096) && isStringOrNull(value.sha256, 128)
    && isStringOrNull(value.signer, 1024) && isStringOrNull(value.service, 512);
}

export function isHeartbeat(value) {
  return isObject(value) && isUint(value.generation) && isUint(value.beat) && value.beat >= 1 && isTime(value.utc_ms)
    && isString(value.boot, 128) && isUint(value.journal_seq) && isString(value.journal_head, 128)
    && isUint(value.policy_version) && oneOf(MODES, value.mode)
    && Array.isArray(value.sources) && value.sources.length <= 64
    && value.sources.every((source) => isObject(source) && isString(source.source, 64) && oneOf(SOURCE_STATES, source.state)
      && isTime(source.since_utc_ms) && isTimeOrNull(source.last_event_utc_ms) && isTimeOrNull(source.last_selftest_utc_ms)
      && isUint(source.lost_events) && isString(source.reason, 128))
    && Array.isArray(value.capabilities) && value.capabilities.length <= 64
    && value.capabilities.every((entry) => isObject(entry) && isString(entry.capability, 32) && oneOf(ENFORCEMENTS, entry.enforcement)
      && Array.isArray(entry.sources) && entry.sources.length <= 16 && entry.sources.every((source) => isString(source, 64)))
    && (value.os_security === undefined || isSecurityStatus(value.os_security));
}

export function isSecurityStatus(value) {
  return isObject(value) && isTime(value.updated_utc_ms) && Array.isArray(value.checks) && value.checks.length <= 64
    && new Set(value.checks.map((check) => check?.id)).size === value.checks.length
    && value.checks.every((check) => isObject(check) && isString(check.id, 96) && check.id.length > 0
      && oneOf(SECURITY_CHECK_STATES, check.state) && isStringOrNull(check.value, 2048) && isStringOrNull(check.reason, 128));
}

export function isSecurityEvent(value) {
  return isObject(value) && Object.hasOwn(SECURITY_KINDS, value.kind) && value.family === SECURITY_KINDS[value.kind]
    && (value.process === null || isProcessKey(value.process) && isU32(value.process.pid)) && isString(value.object, 2048)
    && [value.before, value.after, value.related_image, value.user_sid].every((item) => isStringOrNull(item, 2048))
    && (value.target_user_sid === undefined || isStringOrNull(value.target_user_sid, 2048))
    && oneOf(SECURITY_ORIGINS, value.origin) && (value.event_id === null || isU32(value.event_id))
    && (value.record_id === null || isDecimalString(value.record_id)) && isU32(value.count) && value.count >= 1
    && Array.isArray(value.flags) && value.flags.length <= 32 && value.flags.every((flag) => oneOf(SECURITY_FLAGS, flag))
    && new Set(value.flags).size === value.flags.length
    && (value.incident_id === undefined || isStringOrNull(value.incident_id, 128))
    && (value.incident_count === undefined || isU32(value.incident_count) && value.incident_count >= 1)
    && (value.incident_escalated === undefined || isBool(value.incident_escalated))
    && (value.notify === undefined || isBool(value.notify))
    && (value.reported_utc_ms === undefined || value.reported_utc_ms === null || isTime(value.reported_utc_ms) && Number.isSafeInteger(value.reported_utc_ms));
}

/**
 * A journal record is checked at the envelope level only: a record with a
 * body type this build does not know still passes and is shown as an
 * unknown record instead of making the whole reply disappear.
 */
export function isJournalRecord(value) {
  return isObject(value) && isUint(value.schema) && isUint(value.seq) && value.seq >= 1 && isString(value.boot, 128)
    && isUint(value.generation) && isObject(value.at) && isTime(value.at.utc_ms) && isDecimalString(value.at.mono_ns)
    && isUint(value.policy_version) && isObject(value.body) && isString(value.body.type, 64)
    && isString(value.prev, 128) && isString(value.hash, 128) && isObservationBody(value.body)
    && timesAreDates(value.body, 0);
}

/**
 * Every wall-clock field anywhere in a record body (`utc_ms`, `*_utc_ms`) is
 * null or a time JavaScript can turn into a date. A value the model allows
 * (any i64 up to 2^53) but a Date cannot hold would otherwise reach the
 * formatters of every view and break them.
 */
function timesAreDates(value, depth) {
  if (depth > 8 || value === null || typeof value !== "object") return true;
  if (Array.isArray(value)) return value.length <= MAX_LIST && value.every((item) => timesAreDates(item, depth + 1));
  for (const [key, inner] of Object.entries(value)) {
    if ((key === "utc_ms" || key.endsWith("_utc_ms")) && !isTimeOrNull(inner)) return false;
    if (inner !== null && typeof inner === "object" && !timesAreDates(inner, depth + 1)) return false;
  }
  return true;
}

function isObservationBody(body) {
  if (body.type !== "observation") return true;
  const observation = body.observation;
  return isObject(observation) && isObject(observation.at) && isTime(observation.at.utc_ms)
    && isString(observation.source, 64) && isString(observation.evidence, 32)
    && isObject(observation.kind) && isString(observation.kind.type, 64)
    && (observation.kind.type !== "security" || isSecurityEvent(observation.kind.event))
    && (body.app === null || isAppIdentity(body.app))
    && (body.risk === null || isRiskSummary(body.risk))
    && (body.verdict === null || (isObject(body.verdict) && oneOf(DECISIONS, body.verdict.decision)
      && isUintOrNull(body.verdict.rule) && isString(body.verdict.reason, 32) && oneOf(ENFORCEMENTS, body.verdict.enforcement)));
}

export function isPrompt(value) {
  return isObject(value) && isUint(value.seq) && value.seq >= 1
    && typeof value.nonce === "string" && /^[\x21-\x7E]{16,128}$/.test(value.nonce)
    && isTime(value.expires_utc_ms) && isUint(value.policy_version) && oneOf(PROMPT_TIMINGS, value.timing)
    && oneOf(CAPABILITIES, value.capability)
    && isAppIdentity(value.app) && isSubjectMatch(value.subject)
    && (value.risk === null || isRiskSummary(value.risk))
    // A prompt may offer nothing at all: every choice can be withheld, each with its reason.
    && Array.isArray(value.offers) && value.offers.length <= MAX_OFFERS
    && value.offers.every((offer) => isObject(offer) && oneOf(CAPABILITIES, offer.capability)
      && oneOf(DECISIONS, offer.decision) && isTerm(offer.term))
    && Array.isArray(value.withheld) && value.withheld.length <= MAX_OFFERS
    && value.withheld.every((item) => isObject(item) && oneOf(CAPABILITIES, item.capability)
      && oneOf(DECISIONS, item.decision) && isString(item.reason, 128))
    && (value.offers.length > 0 || value.withheld.length > 0)
    // Silence never grants anything: a prompt that would allow on timeout is malformed.
    && (value.on_timeout === "ask" || value.on_timeout === "deny")
    && isScopeOrAbsent(value.scope);
}

/**
 * Status.counters (model v5): absent from an older service; otherwise every
 * counter is a whole number. An object with a counter missing is malformed
 * (the service always writes all five).
 */
function isCountersOrAbsent(value) {
  return value === undefined || (isObject(value) && SERVICE_COUNTERS.every((name) => isUint(value[name])));
}

function isIpcError(value) {
  return isObject(value) && isString(value.code, 64) && isString(value.message, 4096);
}

/** A whole number of minutes, as the service counts activity (MIN_ACTIVITY_BUCKET_MS). */
const isBucketWidth = (value) => isUint(value) && value >= MIN_ACTIVITY_BUCKET_MS && value % MIN_ACTIVITY_BUCKET_MS === 0;

function isActivity(message) {
  return (message.category === undefined || message.category === null || oneOf(APP_CATEGORIES, message.category))
    && isUint(message.request) && isTime(message.from_utc_ms) && isBucketWidth(message.bucket_ms)
    && Array.isArray(message.buckets) && message.buckets.length <= MAX_BUCKETS
    && message.buckets.every((bucket) => isObject(bucket) && isUint(bucket.attention) && isUint(bucket.suspicious)
      && Array.isArray(bucket.counts) && bucket.counts.length <= 64
      && bucket.counts.every((entry) => isObject(entry) && isString(entry.capability, 32) && isUint(entry.count)))
    && Array.isArray(message.coverage) && message.coverage.length <= MAX_LIST
    && message.coverage.every((span) => isObject(span) && isString(span.source, 64) && isTime(span.from_utc_ms)
      && isTime(span.to_utc_ms) && span.to_utc_ms >= span.from_utc_ms && oneOf(SOURCE_STATES, span.state))
    // model v5: where the journal begins and when the service did not run; both absent from an older service
    && (message.journal_start === undefined
      || (isObject(message.journal_start) && isUint(message.journal_start.seq) && isTime(message.journal_start.utc_ms)))
    && (message.downtime === undefined
      || (Array.isArray(message.downtime) && message.downtime.length <= MAX_DOWNTIMES
        && message.downtime.every((down) => isObject(down) && isTime(down.from_utc_ms) && isTime(down.to_utc_ms)
          && down.to_utc_ms >= down.from_utc_ms && isBool(down.clean) && isStringOrNull(down.reason, 128))));
}

/**
 * Checks one ServerMessage.
 * @param {unknown} message
 * @returns {{ ok: true, value: object } | { ok: false, why: string }}
 */
export function checkServerMessage(message) {
  if (!isObject(message)) return fail("message is not an object");
  if (!oneOf(SERVER_MESSAGE_TYPES, message.type)) return fail("unknown message type");
  switch (message.type) {
    case "welcome":
      return isUint(message.protocol) && isString(message.service_version, 64) && isHeartbeat(message.heartbeat)
        && isUint(message.session) && isBool(message.dev_mode) ? ok(message) : fail("malformed welcome");
    case "status":
      // digest_pending and counters: model v5, absent from an older service (digest_pending reads as 0)
      return isUint(message.request) && isHeartbeat(message.heartbeat)
        && (message.digest_pending === undefined || isU32(message.digest_pending)) && isCountersOrAbsent(message.counters)
        ? ok(message) : fail("malformed status");
    case "heartbeat":
      return isHeartbeat(message.heartbeat) ? ok(message) : fail("malformed heartbeat");
    case "events":
      return isUint(message.request) && isBool(message.more) && Array.isArray(message.records)
        && message.records.length <= MAX_LIST && message.records.every(isJournalRecord) ? ok(message) : fail("malformed events");
    case "event":
      return isJournalRecord(message.record) ? ok(message) : fail("malformed event");
    case "prompt":
      return isPrompt(message.prompt) ? ok(message) : fail("malformed prompt");
    case "prompt_closed":
      return isUint(message.seq) && message.seq >= 1 && oneOf(PROMPT_CLOSED_REASONS, message.reason)
        ? ok(message) : fail("malformed prompt_closed");
    case "apps":
      return isUint(message.request) && Array.isArray(message.apps) && message.apps.length <= MAX_LIST && isUint(message.total)
        && message.apps.every((entry) => isObject(entry) && isAppIdentity(entry.app)
          && (entry.running_users === undefined || (Array.isArray(entry.running_users) && entry.running_users.length <= 32
            && entry.running_users.every((name) => isString(name, 1024))))) ? ok(message) : fail("malformed apps");
    case "rules":
      return isUint(message.request) && isUint(message.policy_version) && oneOf(MODES, message.mode)
        && Array.isArray(message.rules) && message.rules.length <= MAX_LIST && isBool(message.more)
        && message.rules.every((rule) => isObject(rule) && isUint(rule.id) && isSubjectMatch(rule.subject) && isTerm(rule.term)
          && isScopeOrAbsent(rule.scope))
        ? ok(message) : fail("malformed rules");
    case "sessions":
      // more (model v5): absent = false; true when the reply was cut to fit a frame
      return isUint(message.request) && Array.isArray(message.sessions) && message.sessions.length <= MAX_LIST
        && message.sessions.every((session) => isObject(session) && isUint(session.session))
        && (message.more === undefined || isBool(message.more)) ? ok(message) : fail("malformed sessions");
    case "decision_result":
      // scope (model v5): the scope of the rule created or revoked; never with an error
      return isUint(message.request) && isUint(message.policy_version) && isUintOrNull(message.rule)
        && (message.error === null || isIpcError(message.error))
        && isScopeOrAbsent(message.scope) && !(message.error !== null && message.scope !== undefined)
        ? ok(message) : fail("malformed decision_result");
    case "activity":
      return isActivity(message) ? ok(message) : fail("malformed activity");
    case "error":
      return isUintOrNull(message.request) && isIpcError(message.error) ? ok(message) : fail("malformed error");
    default:
      return fail("unknown message type");
  }
}

/**
 * Checks one host-to-page envelope of Host Bridge v1.
 * @param {unknown} raw
 * @returns {{ ok: true, value: object } | { ok: false, why: string }}
 */
export function checkHostEnvelope(raw) {
  if (!isObject(raw)) return fail("envelope is not an object");
  switch (raw.t) {
    case "hello":
      return isString(raw.host_version, 64) && (raw.locale === null || raw.locale === "ru" || raw.locale === "en")
        && isBool(raw.dev_mode) && isBool(raw.capture_excluded)
        && (raw.sound_enabled === undefined || isBool(raw.sound_enabled)) ? ok(raw) : fail("malformed hello");
    case "security_mutes":
      return Array.isArray(raw.items) && raw.items.length <= 256 && raw.items.every((item) => isObject(item)
        && Object.hasOwn(SECURITY_KINDS, item.kind) && typeof item.sha256 === "string" && /^[0-9a-f]{64}$/i.test(item.sha256)
        && isString(item.path, 4096) && item.path.length > 0 && isTime(item.expires_utc_ms) && Number.isSafeInteger(item.expires_utc_ms)
        && (item.key === undefined || isMuteKey(item.key) && item.key.toLowerCase().startsWith(`${item.kind}:${item.sha256.toLowerCase()}:`)))
        && new Set(raw.items.map((item) => `${item.kind}:${item.sha256.toLowerCase()}:${item.path.toLowerCase()}`)).size === raw.items.length
        && (raw.error === undefined || raw.error === null || oneOf(["save_failed", "not_available", "stale", "unverified_record"], raw.error))
        ? ok(raw) : fail("malformed security notification exceptions");
    case "link":
      // The state is what matters; an over-long detail is cut, never a reason to lose «untrusted_service».
      if (!oneOf(LINK_STATES, raw.state) || !(raw.detail === null || typeof raw.detail === "string")) return fail("malformed link");
      return ok(typeof raw.detail === "string" && raw.detail.length > MAX_LINK_DETAIL
        ? { ...raw, detail: [...raw.detail].slice(0, MAX_LINK_DETAIL).join("") }
        : raw);
    case "fresh":
      return isBool(raw.fresh) && oneOf(FRESH_REASONS, raw.reason)
        && (raw.age_ms === null || (typeof raw.age_ms === "number" && Number.isFinite(raw.age_ms) && raw.age_ms >= 0))
        // A verdict "fresh" with a reason other than "ok" contradicts itself.
        && (!raw.fresh || raw.reason === "ok") ? ok(raw) : fail("malformed fresh");
    case "msg": {
      const checked = checkServerMessage(raw.message);
      return checked.ok ? ok(raw) : checked;
    }
    default:
      return fail("unknown envelope");
  }
}

/**
 * Checks a message the page is about to send. `hello` and `get_status` are
 * owned by the host and refused here as well.
 */
export function checkPageClientMessage(message) {
  if (!isObject(message)) return fail("message is not an object");
  if (!oneOf(PAGE_CLIENT_MESSAGE_TYPES, message.type)) return fail("message type is not allowed from the page");
  if (!isUint(message.request)) return fail("request id is missing");
  // ClientMessage, DecisionCommand and EventFilter refuse unknown fields: the page sends exactly the model's fields.
  const fields = CLIENT_FIELDS[message.type];
  const expected = message.type === "get_activity" && message.category !== undefined ? [...fields, "category"] : fields;
  if (!sameKeys(message, expected)) return fail(`${message.type}: fields must be exactly ${expected.join(", ")}`);
  switch (message.type) {
    case "get_events":
      if (!(message.before_seq === null || isUint(message.before_seq)) || !isUint(message.limit)) return fail("get_events: bad values");
      if (!isObject(message.filter) || !sameKeys(message.filter, ["capability", "app", "min_level",
        ...(message.filter.security_family !== undefined ? ["security_family"] : []),
        ...(message.filter.security_only !== undefined ? ["security_only"] : [])])) return fail("get_events: filter fields");
      if (!(message.filter.capability === null || oneOf(CAPABILITIES, message.filter.capability))
        || !isStringOrNull(message.filter.app, 4096)
        || !(message.filter.min_level === null || oneOf(RISK_LEVELS, message.filter.min_level))
        || !(message.filter.security_family === undefined || message.filter.security_family === null || oneOf(SECURITY_FAMILIES, message.filter.security_family))
        || !(message.filter.security_only === undefined || isBool(message.filter.security_only))) return fail("get_events: filter values");
      return ok(message);
    case "get_activity":
      // The service refuses (invalid_request) anything but whole minutes from a minute, at most a day of buckets.
      return (message.category === undefined || oneOf(APP_CATEGORIES, message.category))
        && isTime(message.from_utc_ms) && isTime(message.to_utc_ms) && message.to_utc_ms > message.from_utc_ms
        && message.from_utc_ms % MIN_ACTIVITY_BUCKET_MS === 0 && isBucketWidth(message.bucket_ms)
        && Math.ceil((message.to_utc_ms - message.from_utc_ms) / message.bucket_ms) <= MAX_ACTIVITY_BUCKETS
        ? ok(message) : fail("get_activity: bad values");
    case "get_rules":
      return (message.after === null || isUint(message.after)) && isUint(message.limit)
        && message.limit >= 1 && message.limit <= MAX_RULES_PER_REPLY ? ok(message) : fail("get_rules: bad values");
    case "decide": {
      const command = message.command;
      if (!isObject(command) || !sameKeys(command, DECISION_FIELDS)) return fail("decide: command fields");
      if (!isUint(command.seq) || typeof command.nonce !== "string" || !isUint(command.policy_version)
        || !isSubjectMatch(command.subject) || !sameKeys(command.subject, ["app", "sha256", "signer", "service"])
        || !oneOf(CAPABILITIES, command.capability) || !oneOf(DECISIONS, command.decision) || !isTerm(command.term)) {
        return fail("decide: bad values");
      }
      return ok(message);
    }
    case "revoke_rule":
      return isUint(message.rule) && isUint(message.policy_version) ? ok(message) : fail("revoke_rule: bad values");
    default:
      return ok(message);
  }
}

const CLIENT_FIELDS = Object.freeze({
  get_events: ["type", "request", "before_seq", "limit", "filter"],
  get_activity: ["type", "request", "from_utc_ms", "to_utc_ms", "bucket_ms"],
  get_apps: ["type", "request"],
  get_rules: ["type", "request", "after", "limit"],
  get_sessions: ["type", "request"],
  decide: ["type", "request", "command"],
  revoke_rule: ["type", "request", "rule", "policy_version"],
});
const DECISION_FIELDS = Object.freeze(["seq", "nonce", "policy_version", "subject", "capability", "decision", "term"]);

function sameKeys(object, expected) {
  const keys = Object.keys(object);
  return keys.length === expected.length && expected.every((key) => Object.hasOwn(object, key));
}
