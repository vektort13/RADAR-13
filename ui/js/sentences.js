// RADAR-13 · wording. Pure functions that turn a journal record or a prompt
// into what the interface says: the state class, the sentence, the meta
// fragments, the button labels. No DOM, no clock, no global locale: the
// translator and the context are parameters, so every rule here is tested
// under Node (ui/tests/sentences.test.mjs).
//
// The wording rules (docs/src/properties/design-system.md, «Как интерфейс говорит»):
//   * an observed action is stated as done, in the past tense, and never as
//     "tries to" or "was blocked";
//   * only an action stopped by a restriction installed in advance is
//     "prevented";
//   * a suspicion is labelled as such and always carries reasons and other
//     explanations; the words "keylogger", "spyware", "virus" are not used;
//   * an interval without observation is a gap, never silence;
//   * a button never claims more than the product can do: after the fact
//     there is no "forbid".
//
// Facts from the lab (Windows 11 build 26200.9974) that the wording respects:
//   * a clipboard read event means the data was already delivered; it carries
//     no format and no content; the reported owner is the process of the
//     owner WINDOW and may be absent; reading one's own data is normal;
//   * Windows reports a "write" for a program that was READING and asked for
//     a converted text format (class synthesized_by_read): never worded as a
//     write. The owner supplying promised data (render) is part of the
//     earlier copy, not a new write. A conversion after which the clipboard
//     changed (suspected_rewrite) is a SUSPICION with named alternatives
//     (docs/src/algorithms/clipboard.md);
//   * key-state polling arrives as aggregate counters, per process id
//     without creation time, for background polling only, possibly after the
//     process has exited;
//   * hook installs are reported for EVERY hook type with its number, failed
//     calls included; only WH_KEYBOARD, WH_KEYBOARD_LL, WH_GETMESSAGE and
//     WH_JOURNALRECORD see keystrokes. Any other type is information and is
//     never worded as keyboard interception;
//   * Raw Input registrations include removals;
//   * the filtering platform names the PROGRAM FILE of a refused connection,
//     not the process; a restriction cuts connections that were already open
//     and lifting it does not restore them; only programs restricted in
//     advance are visible at all (docs/src/algorithms/network.md).

import { code, ext } from "./i18n/index.js";
import {
  ellipsizeMiddle, ellipsizePath, fileNameOf, fmtClock, fmtClockRange, fmtDateTime, fmtDuration, fmtEndpoint,
  fmtMoment, safeText, sameDay,
} from "./format.js";
import {
  canRestrict, capabilityOf, familyOf, hookFiltersMessages, hookName, hookSeesKeystrokes, isAnotherUser, isStartupGap, isWeakKey, protocolName, rawInputClass, riskRank,
  ruleScopeOf, samePid, SESSION_STATES, subjectOf,
} from "./model.js";
import { REQUEST_TIMEOUT_MS } from "./transport/timeout.js";
import { isNarrowed, isNarrowedGap } from "./partial.js";
import { SECURITY_ICONS, securityFamilyOf } from "./security.js";

/**
 * @typedef {string | { ext: string } | { code: string }} Part
 *
 * @typedef {object} WordingContext
 * @property {number} nowUtcMs            wall clock, to decide between "14:02" and "05.12 14:02"
 * @property {string} [timeZone]          IANA zone for display; local zone when absent
 * @property {(key: import("./model.js").ProcessKey) => string|null} [processName]
 *           resolves a process key to a file name known from other records, or null
 *
 * @typedef {object} Described
 * @property {"fact"|"prevented"|"attention"|"problem"|"unknown"|"live"} state
 * @property {string} variant             machine name of the wording variant, e.g. "clipboard_read.own"
 * @property {Part[]} sentence
 * @property {Part[][]} meta              fragments of the meta line, shown joined by " · "
 * @property {import("./model.js").Capability|null} capability   the capability a rule would concern (model rule)
 * @property {import("./model.js").Capability|null} family       the lane / category the record is listed under
 * @property {import("./model.js").SourceId|null} source
 * @property {string} icon                category icon name (components/marks.js)
 * @property {boolean} significant        belongs to the feed of significant events
 * @property {boolean} needsAttention     risk level is "attention" or "suspicious", or the record is a hypothesis
 * @property {string[]} alternatives      alternative-explanation codes the wording itself requires
 *                                        (shown together with the service's own alternatives)
 * @property {{ from: number, to: number }} span   time the record is about
 */

const NAME_MAX = 44;

/** Alternatives that every suspected clipboard rewrite is shown with (decision 0009, section 4). */
export const REWRITE_ALTERNATIVES = Object.freeze(["clipboard_cleared_by_another_program", "clipboard_manager", "remote_desktop_client"]);

/** An identifier (process id, record number, session number): printed without digit grouping. */
function num(value) {
  return String(Number.isFinite(value) ? value : 0);
}

/** File name of an application, prepared for a sentence: sanitised and cut in the middle. */
export function appDisplayName(app) {
  const name = safeText(fileNameOf(app?.path ?? ""), { max: 512 });
  return name === "" ? null : ellipsizeMiddle(name, NAME_MAX);
}

/** File name of a raw image path (it may be an NT device path), prepared for a sentence. */
function imageDisplayName(image) {
  const name = safeText(fileNameOf(typeof image === "string" ? image : ""), { max: 512 });
  return name === "" ? null : ellipsizeMiddle(name, NAME_MAX);
}

/** A path prepared for a meta line. */
export function pathForMeta(path, max = 56) {
  return ellipsizePath(safeText(path, { max: 1024 }), max);
}

/** "WH_KEYBOARD_LL (13)" or "type 42" for a value Windows does not name. */
export function hookLabel(hookType, t) {
  const name = hookName(hookType);
  return name ? t("hook.named", { name, n: num(hookType) }) : t("hook.unnamed", { n: num(hookType) });
}

function hex32(value) {
  return "0x" + (value >>> 0).toString(16).toUpperCase().padStart(8, "0");
}

function momentRange(fromUtcMs, toUtcMs, ctx) {
  const options = { timeZone: ctx.timeZone };
  if (sameDay(fromUtcMs, toUtcMs, options) && sameDay(toUtcMs, ctx.nowUtcMs, options)) {
    return fmtClockRange(fromUtcMs, toUtcMs, options);
  }
  return `${fmtMoment(fromUtcMs, ctx.nowUtcMs, options)}–${fmtMoment(toUtcMs, ctx.nowUtcMs, options)}`;
}

/** The two ends of `momentRange`, for a sentence that names them apart («с 14:05 до 14:06»). */
function momentPair(fromUtcMs, toUtcMs, ctx) {
  const options = { timeZone: ctx.timeZone };
  if (sameDay(fromUtcMs, toUtcMs, options) && sameDay(toUtcMs, ctx.nowUtcMs, options)) {
    return [fmtClock(fromUtcMs, { ...options, seconds: false }), fmtClock(toUtcMs, { ...options, seconds: false })];
  }
  return [fmtMoment(fromUtcMs, ctx.nowUtcMs, options), fmtMoment(toUtcMs, ctx.nowUtcMs, options)];
}

/** Every u32 counter of InboundSummary saturates at u32::MAX (observation.rs): such a value is a lower bound. */
export const U32_MAX = 4_294_967_295;
const SUMMARY_COUNTERS = ["drops", "lan_drops", "internet_drops", "scan_prevention_drops", "firewall_drops", "suppressed_alerts", "reply_shaped_drops"];

/** A u32 counter for a sentence: a saturated one reads «≥ 4294967295», never as an exact count. */
function counter(value) {
  const n = Number.isFinite(value) ? value : 0;
  return n >= U32_MAX ? `≥ ${num(n)}` : num(n);
}

/** True when a counter of an InboundSummary reached u32::MAX: the minute no longer satisfies its sums. */
export function inboundSaturated(kind) {
  return SUMMARY_COUNTERS.some((name) => Number(kind?.[name]) >= U32_MAX);
}

/**
 * The facts list «Что RADAR-13 знает о входящих отказах» (view 04 and the record drawer), in order.
 * `reply_shaped` (model v4b): drops shaped like late replies are left out of the scan search, and a
 * scanner that disguises its source port as a well-known one and probes only dynamic ports is missed.
 */

/**
 * True when the computer-wide setting kept Windows from reporting drops by port-scanning
 * prevention during the minute of an InboundSummary (ctx.scanEventsOff, store.js
 * scanEventsOffResolver). A minute that does count such drops was not "off".
 */
export function scanEventsWereOff(kind, ctx) {
  if (typeof ctx?.scanEventsOff !== "function") return false;
  if (Number(kind?.scan_prevention_drops) > 0) return false;
  return ctx.scanEventsOff(kind.from_utc_ms, kind.to_utc_ms) === true;
}

/**
 * The reason.rs code a reason string stands for. Three host codes carry a
 * suffix (reason.rs, «Codes with a suffix»): `pipe.connect_failed (…)` and
 * `pipe.read_failed (…)` an operating-system error after one space,
 * `link.refused.<word>` the IpcErrorCode the service answered with.
 * @returns {{ code: string, extra: string|null }}
 */
export function reasonCodeOf(reason) {
  const text = typeof reason === "string" ? reason : "";
  const space = text.indexOf(" ");
  const head = space >= 0 ? text.slice(0, space) : text;
  const tail = space >= 0 ? text.slice(space + 1).trim() : "";
  if (head.startsWith("link.refused.")) return { code: "link.refused", extra: head.slice("link.refused.".length) || null };
  return { code: head, extra: tail === "" ? null : tail };
}

/** Localised reason code of a source state, or null when the code is not known to this build. */
export function sourceReasonLabel(reason, t) {
  if (typeof reason !== "string") return null;
  if (t.has(`reason.${reason}`)) return t(`reason.${reason}`);
  const { code: base } = reasonCodeOf(reason);
  return base !== reason && t.has(`reason.${base}`) ? t(`reason.${base}`) : null;
}

/**
 * A reason for a sentence: the words when the code is known (with the
 * technical tail of a suffixed code as a token), otherwise a plain statement
 * that this version cannot name it, followed by the code itself.
 * @returns {Part[]}
 */
export function reasonWords(reason, t) {
  const label = sourceReasonLabel(reason, t);
  if (label !== null) {
    const { extra } = reasonCodeOf(reason);
    if (!extra) return [label];
    return [label, " ", code(safeText(extra.startsWith("(") ? extra : `(${extra})`, { max: 96 }))];
  }
  return t.parts("reason.unknown", { code: code(safeText(reason, { max: 96 })) });
}

function reasonParts(reason, t) {
  return t.parts("m.reason", { reason: reasonWords(reason, t) });
}

function termPhrase(term, ctx, t) {
  if (term?.type === "until") return t("term.until", { time: fmtMoment(term.utc_ms, ctx.nowUtcMs, { timeZone: ctx.timeZone, seconds: false }) });
  if (term?.type === "until_reboot") return t("term.until_reboot");
  return t("term.forever");
}

/**
 * Describes one journal record.
 * @param {import("./model.js").JournalRecord} record
 * @param {ReturnType<typeof import("./i18n/index.js").createTranslator>} t
 * @param {WordingContext} ctx
 * @returns {Described}
 */
export function describeRecord(record, t, ctx) {
  const at = record?.at?.utc_ms ?? 0;
  const base = {
    state: "fact", variant: "unknown", sentence: [], meta: [], capability: null, family: null, source: null,
    icon: "journal", significant: false, needsAttention: false, alternatives: [], span: { from: at, to: at },
  };
  const body = record?.body;
  switch (body?.type) {
    case "observation": return describeObservation(record, body, t, ctx, base);
    case "policy": return describePolicy(body.change, t, ctx, base);
    case "service_start": return describeServiceStart(body, at, t, ctx, base);
    case "service_stop": {
      // A contained fault is said plainly in the sentence itself; every other stop names its cause. A stop
      // made on purpose is no protection problem: like the time it leaves unobserved on the charts, it is
      // drawn in the quiet style («Служба остановлена»); only the fault is a problem.
      const fatal = reasonCodeOf(body.reason).code === "service.stop_fatal";
      return {
        ...base, state: fatal ? "problem" : "narrowed", variant: fatal ? "service_stop.fatal" : "service_stop", icon: "shield", significant: true,
        sentence: t.parts(fatal ? "s.service_stop_fatal" : "s.service_stop"),
        meta: [t.parts("m.service_stop_note"), ...(fatal ? [] : [reasonParts(body.reason, t)])],
      };
    }
    case "system_setting_changed": return describeSettingChanged(body, t, base);
    case "net_block_changed": return describeNetBlockChanged(body, t, base);
    case "journal_pruned": return describeJournalPruned(body, t, base);
    case "checkpoint":
      return {
        ...base, variant: "checkpoint", icon: "journal",
        sentence: t.parts("s.checkpoint", { n: Number(body.records) || 0 }),
        meta: [t.parts("m.checkpoint_head", { hash: code(safeText(body.head, { max: 64 }).slice(0, 16) + "…") })],
      };
    default:
      return { ...base, state: "unknown", variant: "unknown", sentence: t.parts("s.unknown_record"), meta: [] };
  }
}

function describeObservation(record, body, t, ctx, base) {
  const observation = body.observation ?? {};
  const kind = observation.kind ?? {};
  const app = body.app ?? null;
  const risk = body.risk ?? null;
  const key = subjectOf(kind);
  const name = app ? appDisplayName(app) : null;
  const who = name ? { app: ext(name) } : { pid: num(key?.pid) };
  const form = name ? "app" : "pid";
  const needsAttention = riskRank(risk?.level) >= 1;
  const out = {
    ...base, capability: capabilityOf(kind), family: familyOf(kind), source: observation.source ?? null, needsAttention,
    significant: needsAttention,
  };
  const weak = key && isWeakKey(key);

  switch (kind.type) {
    case "security": {
      const event = kind.event;
      out.securityFamily = securityFamilyOf(kind);
      out.icon = SECURITY_ICONS[out.securityFamily] ?? "shield";
      out.variant = `security.${event.kind}`;
      let titleKey = `security.kind.${event.kind}`;
      if (event.kind === "recovery_changed" && event.flags.includes("requested")) titleKey += ".requested";
      if (event.kind === "driver_loaded") {
        if (event.origin === "driver_snapshot") titleKey += event.flags.includes("known_vulnerable") ? ".registered_vulnerable" : ".registered";
        else if (event.origin === "event_log") titleKey += ".loaded";
      }
      out.sentence = name && event.process
        ? t.parts("security.action.actor", { action: t(titleKey), app: ext(name) })
        : t.parts(titleKey);
      if (!event.process) out.meta.push(t.parts("security.actor.unknown"));
      if (event.object) out.meta.push([ext(safeText(event.object, { max: 96 }))]);
      if (event.origin === "handle_sample") out.meta.push(t.parts("security.sampled"));
      if (event.incident_count > 1) out.meta.push(t.parts("security.incident", { n: event.incident_count }));
      if (event.incident_escalated === true) out.meta.push(t.parts("security.incident.escalated"));
      break;
    }
    case "clipboard_read": {
      const own = kind.owner && samePid(kind.owner, kind.caller);
      out.icon = "clipboard";
      out.variant = own ? "clipboard_read.own" : "clipboard_read";
      out.sentence = t.parts(own ? `s.clip_read_own.${form}` : `s.clip_read.${form}`, who);
      if (own) out.meta.push(t.parts("m.clip_own"));
      else {
        if (kind.owner) {
          const ownerName = ctx.processName?.(kind.owner) ?? null;
          out.meta.push(ownerName
            ? t.parts("m.clip_owner_app", { owner: ext(ellipsizeMiddle(safeText(ownerName), NAME_MAX)) })
            : t.parts("m.clip_owner_pid", { pid: num(kind.owner.pid) }));
        } else out.meta.push(t.parts("m.clip_owner_none"));
      }
      if (kind.calls > 1) out.meta.push(t.parts("m.read_calls", { n: kind.calls }));
      break;
    }
    case "clipboard_write": {
      out.icon = "clipboard";
      switch (kind.class) {
        case "synthesized_by_read":
          // Not a write: Windows stores the converted copy under the READER's name.
          out.variant = "clipboard_write.synthesized_by_read";
          out.sentence = t.parts(`s.clip_convert.${form}`, who);
          out.meta.push(t.parts("m.clip_convert"), t.parts("m.evidence_derived"));
          break;
        case "render":
          // Not a new write: the owner supplied data it had promised, because another program asked for it.
          out.variant = "clipboard_write.render";
          out.sentence = t.parts(`s.clip_render.${form}`, who);
          out.meta.push(t.parts("m.clip_render"));
          break;
        case "suspected_rewrite":
          out.variant = "clipboard_write.suspected_rewrite";
          out.state = "attention";
          out.significant = true;
          out.needsAttention = true;
          out.alternatives = [...REWRITE_ALTERNATIVES];
          out.sentence = t.parts(`s.clip_rewrite.${form}`, who);
          out.meta.push(...rewriteBasisParts(kind, ctx, t));
          break;
        case "denied":
          // Refused by a Windows job restriction, not by RADAR-13: information, not "prevented".
          out.variant = "clipboard_write.denied";
          out.sentence = t.parts(`s.clip_denied.${form}`, who);
          out.meta.push(t.parts("m.clip_denied"), t.parts("m.clip_denied_not_ours"));
          break;
        case "write":
          out.variant = "clipboard_write.write";
          out.sentence = t.parts(`s.clip_write.${form}`, who);
          if (kind.calls > 1) out.meta.push(t.parts("m.write_calls", { n: kind.calls }));
          break;
        default:
          // A class this build does not know: say what is certain and show the class as a code.
          out.variant = "clipboard_write.unknown_class";
          out.state = "unknown";
          out.sentence = t.parts(`s.clip_unknown_class.${form}`, { ...who, cls: code(safeText(kind.class, { max: 48 })) });
      }
      break;
    }
    case "windows_hook": {
      out.icon = "keyboard";
      const hook = code(hookLabel(kind.hook_type, t));
      const keys = hookSeesKeystrokes(kind.hook_type, kind.module);
      // A message-filtering type (WH_CBT, WH_MSGFILTER, WH_SYSMSGFILTER, WH_DEBUG) sees keystrokes of
      // other programs only through a module outside Windows; without one it is information only.
      const filter = hookFiltersMessages(kind.hook_type);
      if (keys) {
        out.variant = kind.succeeded ? "windows_hook.keyboard" : "windows_hook.keyboard_failed";
        out.sentence = t.parts(kind.succeeded ? `s.hook_kbd.${form}` : `s.hook_kbd_failed.${form}`, { ...who, hook });
        if (!kind.succeeded) out.meta.push(t.parts("m.failed_not_ours"));
        if (kind.hook_type === 3) out.meta.push(t.parts("m.hook_getmessage"));
        if (filter) out.meta.push(t.parts("m.hook_filter"));
        out.meta.push(kind.module
          ? t.parts("m.hook_module", { module: ext(pathForMeta(kind.module, 44)) })
          : t.parts("m.hook_module_none"));
      } else {
        // Information only: this hook type does not see keystrokes. Never worded as keyboard interception.
        const named = hookName(kind.hook_type) !== null;
        out.variant = !named ? "windows_hook.unknown_type" : kind.succeeded ? "windows_hook.other" : "windows_hook.other_failed";
        const other = filter ? "hook_filter_local" : "hook_other";
        out.sentence = t.parts(!named ? `s.hook_unknown.${form}` : kind.succeeded ? `s.${other}.${form}` : `s.${other}_failed.${form}`, { ...who, hook });
        if (!kind.succeeded) out.meta.push(t.parts("m.failed_not_ours"));
        out.meta.push(t.parts("m.hook_info"));
        if (kind.module) out.meta.push(t.parts("m.hook_module", { module: ext(pathForMeta(kind.module, 44)) }));
        // A summary of identical repeats (model v5): the service keeps one record per run of such calls.
        const calls = Number(kind.repeats?.calls);
        if (Number.isInteger(calls) && calls > 0) {
          const spanMs = Math.max(0, (Number(kind.repeats.last_utc_ms) || 0) - (Number(kind.repeats.first_utc_ms) || 0));
          out.meta.push(t.parts("m.hook_repeats", { n: calls, duration: fmtDuration(spanMs, t) }));
        }
      }
      break;
    }
    case "raw_input_registration": {
      out.icon = "keyboard";
      const klass = rawInputClass(kind);
      if (!kind.succeeded) {
        out.variant = "raw_input.failed";
        out.sentence = t.parts(`s.raw_failed.${form}`, who);
        out.meta.push(t.parts("m.failed_not_ours"));
      } else if (klass === "remove") {
        out.variant = "raw_input.remove";
        out.sentence = t.parts(`s.raw_remove.${form}`, who);
      } else if (klass === "other_device") {
        out.variant = "raw_input.other_device";
        out.sentence = t.parts(`s.raw_other.${form}`, { ...who, page: num(kind.usage_page), usage: num(kind.usage) });
      } else if (klass === "keyboard_background") {
        out.variant = "raw_input.keyboard_background";
        out.sentence = t.parts(`s.raw_bg.${form}`, who);
      } else {
        out.variant = "raw_input.keyboard";
        out.sentence = t.parts(`s.raw.${form}`, who);
      }
      out.meta.push(t.parts("m.raw_windows", { w: kind.windows, v: kind.visible_windows }));
      out.meta.push(t.parts("m.raw_flags", { flags: code(hex32(kind.flags)) }));
      break;
    }
    case "key_state_polling": {
      out.icon = "keyboard";
      out.variant = "key_state_polling";
      out.sentence = t.parts(`s.poll.${form}`, who);
      out.meta.push(t.parts("m.poll_calls", { n: kind.background_calls }));
      // Absent (model v5) when Windows did not report it: then nothing is said about the last keystroke.
      if (Number.isInteger(kind.ms_since_last_key)) out.meta.push(t.parts("m.poll_last_key", { ms: kind.ms_since_last_key }));
      out.meta.push(t.parts(weak ? "m.poll_weak" : "m.poll_aggregate"));
      break;
    }
    case "network_attempt": {
      out.icon = "net";
      // Every field the platform did not report is null and is said to be unknown, never guessed:
      // no direction is not "outbound", no protocol is not "protocol 0", no address is not "".
      const hasAddress = typeof kind.remote_address === "string" && kind.remote_address !== "";
      const endpoint = hasAddress ? code(fmtEndpoint(kind.remote_address, kind.remote_port)) : t("m.net_addr_none");
      const direction = kind.direction === "inbound" || kind.direction === "outbound" ? kind.direction : null;
      const dir = direction === "inbound" ? "in" : direction === "outbound" ? "out" : "any";
      const proto = protocolName(kind.protocol);
      // Windows names the program FILE. The process is known only when exactly one instance was running.
      const fileName = name ?? imageDisplayName(kind.image);
      const netWho = fileName ? { app: ext(fileName) } : {};
      const netForm = fileName ? (kind.process ? "app" : "file") : "noname";
      if (kind.existing_connection) {
        // The connection existed before: what it carried has already gone. A fact, not "prevented".
        out.significant = true;
        out.variant = "network_attempt.existing_cut";
        out.sentence = t.parts(`s.net_cut.${netForm}`, { ...netWho, endpoint });
        out.meta.push(t.parts("m.net_cut"));
      } else if (kind.blocked) {
        out.state = "prevented";
        out.significant = true;
        out.variant = direction === null ? "network_attempt.blocked" : `network_attempt.${direction}_blocked`;
        out.sentence = t.parts(`s.net_${dir}_blocked.${netForm}`, { ...netWho, endpoint });
        out.meta.push(t.parts("m.net_blocked"));
      } else {
        out.variant = direction === null ? "network_attempt.passed" : `network_attempt.${direction}`;
        out.sentence = t.parts(`s.net_${dir}.${netForm}`, { ...netWho, endpoint });
        out.meta.push(t.parts("m.net_passed"));
      }
      if (!kind.process) out.meta.push(t.parts("m.net_no_process"));
      out.meta.push(t.parts(direction === "inbound" ? "m.net_inbound" : direction === "outbound" ? "m.net_outbound" : "m.net_dir_none"));
      if (proto) out.meta.push([{ code: proto }]);
      else if (Number.isInteger(kind.protocol)) out.meta.push(t.parts("m.net_proto", { n: num(kind.protocol) }));
      else out.meta.push(t.parts("m.net_proto_none"));
      if (Number.isInteger(kind.local_port)) out.meta.push(t.parts("m.net_local_port", { port: code(num(kind.local_port)) }));
      break;
    }
    case "process_started": {
      out.icon = "process";
      out.variant = "process_started";
      const image = safeText(fileNameOf(kind.image ?? ""), { max: 512 });
      out.sentence = t.parts("s.proc_start", { name: ext(ellipsizeMiddle(image || "?", NAME_MAX)), pid: num(kind.process?.pid) });
      out.meta.push(parentParts(kind.parent, ctx, t));
      if (kind.creator && !samePid(kind.creator, kind.parent)) {
        // The creator declared another process as the parent: worth stating, not an accusation.
        out.variant = "process_started.other_creator";
        const creatorName = ctx.processName?.(kind.creator) ?? null;
        out.meta.push(creatorName
          ? t.parts("m.proc_creator_app", { creator: ext(ellipsizeMiddle(safeText(creatorName), NAME_MAX)), pid: num(kind.creator.pid) })
          : t.parts("m.proc_creator_pid", { pid: num(kind.creator.pid) }));
      }
      out.meta.push(t.parts("m.proc_session", { n: num(kind.session) }));
      out.meta.push([ext(pathForMeta(kind.image ?? ""))]);
      break;
    }
    case "process_seen": {
      out.icon = "process";
      out.variant = "process_seen";
      const image = safeText(fileNameOf(kind.image ?? ""), { max: 512 });
      out.sentence = t.parts("s.proc_seen", { name: ext(ellipsizeMiddle(image || "?", NAME_MAX)), pid: num(kind.process?.pid) });
      out.meta.push(t.parts("m.proc_seen_note"));
      out.meta.push(parentParts(kind.parent, ctx, t));
      out.meta.push(t.parts("m.proc_session", { n: num(kind.session) }));
      out.meta.push([ext(pathForMeta(kind.image ?? ""))]);
      break;
    }
    case "process_exited": {
      out.icon = "process";
      out.variant = "process_exited";
      const known = name ?? (key ? ctx.processName?.(key) ?? null : null);
      out.sentence = known
        ? t.parts("s.proc_exit.app", { app: ext(ellipsizeMiddle(safeText(known), NAME_MAX)), pid: num(key?.pid) })
        : t.parts("s.proc_exit.pid", { pid: num(key?.pid) });
      out.meta.push(kind.exit_code === null || kind.exit_code === undefined
        ? t.parts("m.exit_code_none")
        : t.parts("m.exit_code", { code: code(String(kind.exit_code)) }));
      break;
    }
    case "session_changed": {
      out.icon = "remote";
      const state = SESSION_STATES.includes(kind.state) ? kind.state : "other";
      out.variant = `session_changed.${kind.remote ? "remote" : "local"}.${state}`;
      out.sentence = t.parts(`s.session_${kind.remote ? "remote" : "local"}.${state}`, { n: num(kind.session) });
      if (kind.remote) {
        out.significant = true;
        out.meta.push(kind.client_address
          ? t.parts("m.session_client", { addr: code(fmtEndpoint(kind.client_address, 0)) })
          : t.parts("m.session_client_none"));
        if (kind.client_address) out.meta.push(t.parts("m.session_addr_note"));
      } else out.meta.push(t.parts("m.session_local_note"));
      // Model v5: the first snapshot after a service start is not a new logon, and a change of the
      // user or the client name is recorded without the names.
      if (kind.seen_at_start === true) out.meta.push(t.parts("m.session_seen_at_start"));
      if (kind.user_changed === true) out.meta.push(t.parts("m.session_user_changed"));
      if (kind.client_name_changed === true) out.meta.push(t.parts("m.session_client_name_changed"));
      if (observation.evidence === "derived") out.meta.push(t.parts("m.evidence_derived"));
      break;
    }
    case "source_state_changed": {
      out.icon = "shield";
      const to = ["working", "partial", "stale", "unavailable", "integrity_unverified"].includes(kind.to) ? kind.to : "unavailable";
      // a partial state for a quiet reason (partial.js): narrowed by a setting — calm, not a protection problem
      const narrowed = isNarrowed(to, kind.reason, kind.source);
      out.variant = narrowed ? "source_state_changed.narrowed" : `source_state_changed.${to}`;
      out.state = to === "working" ? "live" : to === "stale" ? "unknown" : narrowed ? "narrowed" : "problem";
      out.source = kind.source ?? out.source;
      out.significant = !narrowed && (to === "unavailable" || to === "integrity_unverified");
      const limitedKey = String(kind.reason).startsWith("security.") ? "security.source.limited" : "s.source_narrowed";
      out.sentence = t.parts(narrowed ? limitedKey : `s.source_${to}`, { source: sourceName(kind.source, t) });
      out.meta.push(t.parts("m.source_was", { from: sourceStateWord(kind.from, t) }));
      if (to !== "working") out.meta.push(reasonParts(kind.reason, t));
      break;
    }
    case "coverage_gap": {
      // The seconds a source took to connect after the service started (isStartupGap) are no protection
      // problem: worded in the quiet style and left out of the feed. Every other gap is a problem.
      const startup = isStartupGap(kind);
      const narrowed = isNarrowedGap(kind);
      out.icon = "shield";
      out.variant = startup ? "coverage_gap.startup" : "coverage_gap";
      out.state = startup || narrowed ? "narrowed" : "problem";
      out.significant = !startup && !narrowed;
      out.source = kind.source ?? out.source;
      out.span = { from: kind.from_utc_ms, to: kind.to_utc_ms };
      out.sentence = t.parts("s.gap", { source: sourceName(kind.source, t), range: code(momentRange(kind.from_utc_ms, kind.to_utc_ms, ctx)) });
      out.meta.push(t.parts("m.gap_length", { duration: fmtDuration(kind.to_utc_ms - kind.from_utc_ms, t) }));
      out.meta.push(kind.lost_events === null || kind.lost_events === undefined
        ? t.parts("m.gap_lost_unknown")
        : t.parts("m.gap_lost", { n: kind.lost_events }));
      out.meta.push(reasonParts(kind.reason, t));
      break;
    }
    case "self_test": {
      out.icon = "shield";
      out.source = kind.source ?? out.source;
      out.variant = kind.passed ? "self_test.passed" : "self_test.failed";
      out.state = kind.passed ? "live" : "problem";
      out.significant = !kind.passed;
      out.sentence = t.parts(kind.passed ? "s.selftest_ok" : "s.selftest_fail", { source: sourceName(kind.source, t) });
      out.meta.push(t.parts("m.selftest_note"));
      break;
    }
    case "port_scan": {
      out.icon = "net";
      out.source = observation.source ?? "wfp_inbound";
      const scope = kind.scope === "lan" || kind.scope === "internet" ? kind.scope : null;
      const sweep = kind.port_sweep ?? null;
      const scanner = kind.scanner ?? null;
      const params = {
        addr: code(safeText(kind.remote_address, { max: 64 })),
        scope: scope ? t(`netscope.${scope}`) : code(safeText(kind.scope, { max: 24 })),
      };
      out.variant = `port_scan.${scope ?? "unknown"}.${sweep ? "sweep" : "slow"}`;
      out.sentence = sweep
        ? t.parts("s.scan_sweep", { ...params, n: Number(sweep.ports) || 0, duration: fmtDuration(Number(sweep.window_ms) || 0, t) })
        : t.parts("s.scan_slow", { ...params, n: Number(scanner?.failed) || 0, duration: fmtDuration(Number(scanner?.span_ms) || 0, t) });
      out.span = sweep ? { from: (record.at?.utc_ms ?? 0) - (Number(sweep.window_ms) || 0), to: record.at?.utc_ms ?? 0 } : out.span;
      // Lan: may be someone on this network; internet: background scanning never stops (risk info, history only).
      out.significant = scope === "lan" || needsAttention;
      out.meta.push(t.parts("m.scan_not_ours"));
      if (sweep && scanner) out.meta.push(t.parts("m.scan_also_slow", { n: Number(scanner.failed) || 0, duration: fmtDuration(Number(scanner.span_ms) || 0, t) }));
      // ScannerFinding.succeeded is zero when the source reports refusals only (WFP drop events):
      // then nothing is known about the ports the address did reach, and the card says so.
      if (scanner && Number(scanner.succeeded) > 0) out.meta.push(t.parts("m.scan_succeeded", { n: Number(scanner.succeeded) }));
      else out.meta.push(t.parts("m.scan_accepted_unseen"));
      const ports = Array.isArray(kind.local_ports) ? kind.local_ports.filter(Number.isInteger) : [];
      if (ports.length > 0) {
        const shown = ports.slice(0, 10).join(", ") + (ports.length > 10 ? ", …" : "");
        out.meta.push(t.parts("m.scan_ports", { ports: code(shown) }));
      }
      const protocols = (Array.isArray(kind.protocols) ? kind.protocols : []).map((p) => protocolName(p) ?? String(p));
      if (protocols.length > 0) out.meta.push([{ code: protocols.join(" · ") }]);
      out.meta.push(t.parts("m.evidence_derived"));
      break;
    }
    case "inbound_summary": {
      out.icon = "net";
      out.source = observation.source ?? "wfp_inbound";
      out.variant = "inbound_summary";
      out.significant = false;
      out.span = { from: kind.from_utc_ms, to: kind.to_utc_ms };
      const [fromText, toText] = momentPair(kind.from_utc_ms, kind.to_utc_ms, ctx);
      out.sentence = t.parts("s.inbound_summary", {
        n: Number(kind.drops) || 0, remotes: counter(kind.remotes), from: code(fromText), to: code(toText),
      });
      out.meta.push(t.parts("m.inbound_scope", { lan: counter(kind.lan_drops), internet: counter(kind.internet_drops) }));
      // While the computer-wide setting is off, Windows reports no drops by port-scanning prevention:
      // its zero is "not reported", never "nothing dropped".
      out.meta.push(scanEventsWereOff(kind, ctx)
        ? t.parts("m.inbound_filter_off", { fw: counter(kind.firewall_drops) })
        : t.parts("m.inbound_filter", { scan: counter(kind.scan_prevention_drops), fw: counter(kind.firewall_drops) }));
      // model v4b: drops that looked like late replies to this computer's own connections; a subset of `drops`,
      // left out of the port-scan search (absent = 0)
      if (Number(kind.reply_shaped_drops) > 0) out.meta.push(t.parts("m.inbound_reply_shaped", { n: counter(Number(kind.reply_shaped_drops)) }));
      if (Number(kind.suppressed_alerts) > 0) out.meta.push(t.parts("m.inbound_suppressed", { n: Number(kind.suppressed_alerts) }));
      if (inboundSaturated(kind)) out.meta.push(t.parts("m.inbound_saturated", { max: num(U32_MAX) }));
      out.meta.push(t.parts("m.inbound_drops_only"));
      break;
    }
    default:
      out.state = "unknown";
      out.variant = "unknown_observation";
      out.sentence = t.parts("s.unknown_observation", { type: code(safeText(kind.type, { max: 64 })) });
  }

  // A hypothesis and a high attention score are both presented as a
  // suspicion; "prevented" and the protection states keep their own class.
  // When the action itself was observed, only its intent is suspected: the
  // state word says so («Подозрение · действие наблюдали»), it never calls an
  // observed action «не факт».
  if (out.state === "fact" && (observation.evidence === "hypothesis" || risk?.level === "suspicious")) {
    out.state = "attention";
    out.needsAttention = true;
    out.significant = true;
    // A port scan is derived from refusals Windows reported: the refusals were observed, the intent is the suspicion.
    out.observedAction = observation.evidence === "observed" || kind.type === "port_scan";
  }
  if (weak && kind.type !== "key_state_polling" && out.meta.length > 0) out.meta.push(t.parts("m.weak_key"));
  return out;
}

/**
 * Why a clipboard write is suspected to be a rewrite (RewriteBasis), in plain
 * words: which process's later read showed that the clipboard had changed,
 * and that this does not prove who changed it. A record without a basis
 * (written before model v3) keeps the general sentence.
 * @returns {Part[][]}
 */
function rewriteBasisParts(kind, ctx, t) {
  const basis = kind.rewrite;
  if (!basis || typeof basis !== "object" || !basis.judged_by) return [t.parts("m.clip_rewrite")];
  const numbers = { before: code(num(basis.sequence_before)), after: code(num(basis.sequence_after)) };
  let judged;
  if (samePid(basis.judged_by, kind.writer)) judged = t.parts("m.clip_rewrite_basis.self", numbers);
  else {
    const judgeName = ctx.processName?.(basis.judged_by) ?? null;
    judged = judgeName
      ? t.parts("m.clip_rewrite_basis.app", { ...numbers, judge: ext(ellipsizeMiddle(safeText(judgeName), NAME_MAX)), pid: num(basis.judged_by.pid) })
      : t.parts("m.clip_rewrite_basis.pid", { ...numbers, pid: num(basis.judged_by.pid) });
  }
  return [judged];
}

/**
 * "администратора, сеанс 1": who asked for a change. A person of another account (model v5,
 * `sid` is ANOTHER_USER) is "another user": the service does not send that account's SID.
 */
function actorPhrase(actor, t) {
  const other = isAnotherUser(actor) ? "other." : "";
  return t(`actor.${other}${actor?.elevated ? "admin" : "user"}`, { session: num(actor?.session) });
}

/** The meta fragment "действие администратора, сеанс 1" of a policy change; another account is named so. */
function byParts(actor, t) {
  const other = isAnotherUser(actor) ? "other_" : "";
  return t.parts(`m.rule_by_${other}${actor?.elevated ? "admin" : "user"}`, { session: num(actor?.session) });
}

/**
 * The network block of a program changed with its file, not with the policy (model v5): an allow
 * exception pinned to the file content stopped applying (the network is blocked again) or applies
 * again. The block is said for the account the process runs as; files are hashed when a process
 * starts, so a file replaced while no process starts is noticed at the next start.
 */
function describeNetBlockChanged(body, t, base) {
  const name = safeText(fileNameOf(typeof body.app === "string" ? body.app : ""), { max: 512 });
  const blocked = body.blocked === true;
  const reason = typeof body.reason === "string" ? body.reason : "";
  const known = blocked ? reason === "content_changed" || reason === "content_unknown" : reason === "rule";
  const tail = known ? (blocked ? reason : "rule") : "other";
  const out = {
    ...base, state: "fact", variant: `net_block_changed.${blocked ? "blocked" : "open"}.${tail}`,
    icon: "net", capability: "net", family: "net", significant: true,
  };
  out.sentence = t.parts(`s.net_block.${blocked ? "blocked" : "open"}.${tail}`, {
    app: ext(ellipsizeMiddle(name || "?", NAME_MAX)), rule: num(body.rule),
  });
  if (!known) out.meta.push(reasonParts(reason, t));
  out.meta.push(t.parts("m.net_block_rule", { rule: num(body.rule) }));
  out.meta.push(typeof body.sha256 === "string"
    ? t.parts("m.net_block_hash", { hash: code(safeText(body.sha256, { max: 64 }).slice(0, 16) + "…") })
    : t.parts("m.net_block_hash_none"));
  out.meta.push(t.parts("m.net_block_account"));
  out.meta.push(t.parts("m.net_block_when"));
  return out;
}

/** Retention removed the oldest records of the journal (model v5): what is gone and where the chain resumes. */
function describeJournalPruned(body, t, base) {
  const out = { ...base, state: "fact", variant: "journal_pruned", icon: "journal", significant: false };
  out.sentence = t.parts("s.journal_pruned", { from: num(body.from_seq), to: num(body.to_seq), n: Number(body.segments) || 0 });
  out.meta.push(t.parts("m.journal_pruned_gone"));
  out.meta.push(Number.isSafeInteger(body.first_kept_seq)
    ? t.parts("m.journal_pruned_from", { seq: num(body.first_kept_seq) })
    : t.parts("m.journal_pruned_from_none"));
  return out;
}

/** Bit 0x20 of the engine option: Windows reports drops by the port-scanning prevention filter. */
const SCAN_EVENTS_BIT = 0x20;

function describeSettingChanged(body, t, base) {
  const out = { ...base, variant: "system_setting_changed", icon: "shield", significant: true, source: "wfp_inbound" };
  const known = t.has(`setting.${body.setting}`);
  const setting = known ? t(`setting.${body.setting}`) : code(safeText(body.setting, { max: 64 }));
  out.sentence = t.parts("s.setting_changed", {
    setting,
    before: code(safeText(body.before, { max: 24 })),
    after: code(safeText(body.after, { max: 24 })),
    actor: actorPhrase(body.by, t),
  });
  out.meta.push(t.parts("m.setting_whole_computer"));
  if (body.setting === "wfp.net_event_keywords" && /^0x[0-9a-f]{8}$/.test(body.after ?? "")) {
    const on = (Number.parseInt(body.after.slice(2), 16) & SCAN_EVENTS_BIT) !== 0;
    out.meta.push(t.parts(on ? "m.setting_scan_events_on" : "m.setting_scan_events_off"));
  }
  return out;
}

function parentParts(parent, ctx, t) {
  if (!parent) return t.parts("m.proc_parent_none");
  const parentName = ctx.processName?.(parent) ?? null;
  return parentName
    ? t.parts("m.proc_parent_app", { parent: ext(ellipsizeMiddle(safeText(parentName), NAME_MAX)), pid: num(parent.pid) })
    : t.parts("m.proc_parent_pid", { pid: num(parent.pid) });
}

function describePolicy(change, t, ctx, base) {
  const out = { ...base, icon: "rule", significant: true };
  switch (change?.type) {
    case "rule_added": {
      const rule = change.rule ?? {};
      const subject = safeText(fileNameOf(rule.subject?.app ?? ""), { max: 512 });
      out.variant = `policy.rule_added.${rule.decision}`;
      out.capability = rule.capability ?? null;
      out.family = rule.capability ?? null;
      out.sentence = t.parts("s.rule_added", {
        id: num(rule.id),
        app: ext(ellipsizeMiddle(subject || "?", NAME_MAX)),
        cap: t.has(`cap.${rule.capability}`) ? t(`cap.${rule.capability}`) : code(safeText(rule.capability, { max: 32 })),
        decision: t.has(`decision.${rule.decision}`) ? t(`decision.${rule.decision}`) : code(safeText(rule.decision, { max: 32 })),
        term: termPhrase(rule.term, ctx, t),
      });
      // whose processes it binds (model v5): a rule of the user scope binds the account that made it
      if (ruleScopeOf(rule) === "user") out.meta.push(t.parts(isAnotherUser(rule.created_by) ? "m.rule_scope.other_user" : "m.rule_scope.user"));
      else out.meta.push(t.parts("m.rule_scope.machine"));
      out.meta.push(byParts(rule.created_by, t));
      if (rule.origin_seq !== null && rule.origin_seq !== undefined) out.meta.push(t.parts("m.rule_origin", { seq: num(rule.origin_seq) }));
      if (rule.subject?.sha256) out.meta.push(t.parts("m.rule_pinned"));
      break;
    }
    case "rule_revoked":
      out.variant = "policy.rule_revoked";
      out.sentence = t.parts("s.rule_revoked", { id: num(change.id) });
      out.meta.push(byParts(change.by, t));
      break;
    case "rule_expired":
      out.variant = "policy.rule_expired";
      out.sentence = t.parts("s.rule_expired", { id: num(change.id) });
      break;
    case "mode_changed":
      out.variant = "policy.mode_changed";
      out.sentence = t.parts("s.mode_changed", { from: t(`mode.${change.from}`), to: t(`mode.${change.to}`) });
      out.meta.push(byParts(change.by, t));
      break;
    default:
      out.state = "unknown";
      out.variant = "policy.unknown";
      out.sentence = t.parts("s.unknown_record");
  }
  return out;
}

function describeServiceStart(body, at, t, ctx, base) {
  const version = code(safeText(body.version, { max: 32 }));
  const out = { ...base, icon: "shield", significant: true };
  if (body.previous_run_closed_cleanly) {
    out.variant = "service_start.clean";
    out.state = "live";
    out.sentence = t.parts("s.service_start", { version });
    out.meta.push(t.parts("m.service_clean"));
  } else if (typeof body.gap_from_utc_ms === "number") {
    out.variant = "service_start.gap";
    out.state = "problem";
    out.span = { from: body.gap_from_utc_ms, to: at };
    out.sentence = t.parts("s.service_start_gap", { version, range: code(momentRange(body.gap_from_utc_ms, at, ctx)) });
    out.meta.push(t.parts("m.gap_length", { duration: fmtDuration(at - body.gap_from_utc_ms, t) }));
    out.meta.push(t.parts("m.service_unclean"));
  } else {
    out.variant = "service_start.unclean";
    out.state = "problem";
    out.sentence = t.parts("s.service_start_unclean", { version });
    out.meta.push(t.parts("m.service_unclean"));
  }
  return out;
}

/**
 * Dictionary key of the long state word of a described record: «Факт · уже
 * произошло», «Подозрение · не факт», and for a suspicion about an action that
 * was itself observed «Подозрение · действие наблюдали», for a stop of the
 * service made on purpose «Служба остановлена» (drawn quiet, like a narrowed source),
 * and for the seconds a source took to connect after a start «Служба запускалась».
 */
export function stateWordKey(described) {
  if (described.state === "attention" && described.observedAction) return "state.attention.observed.long";
  if (described.variant === "service_stop") return "state.stopped.long";
  if (described.variant === "coverage_gap.startup") return "state.startup.long";
  return `state.${described.state}.long`;
}

/** Localised name of a source, or the raw id as a code when this build does not know it. */
export function sourceName(source, t) {
  const key = `source.${source}`;
  return t.has(key) ? t(key) : code(safeText(source, { max: 64 }));
}

/** Localised word of a source state. */
export function sourceStateWord(state, t) {
  const key = `srcstate.${state}`;
  return t.has(key) ? t(key) : code(safeText(state, { max: 64 }));
}

// ---------------------------------------------------------------- identity

/**
 * How the signature of a program is worded. "unknown" means the check was
 * not made or failed: it is "подпись не проверена", never "не подписана".
 * @param {import("./model.js").AppIdentity|null} app
 * @returns {{ state: "trusted"|"untrusted"|"unsigned"|"unknown", key: string, titleKey: string, subject: string|null }}
 */
export function signatureWording(app) {
  const state = ["unknown", "unsigned", "untrusted", "trusted"].includes(app?.signature) ? app.signature : "unknown";
  const subject = (state === "trusted" || state === "untrusted") && typeof app?.signer?.subject === "string" ? app.signer.subject : null;
  return { state, key: `signer.${state}`, titleKey: `signer.${state}.title`, subject };
}

// ---------------------------------------------------------------- risk

/**
 * Reasons of a risk estimate for display: positive contributions first,
 * largest first, then informational (0) and mitigating ones. An unknown code
 * has `label: null` and is shown as the code itself.
 * @returns {{ code: string, label: string|null, weight: number }[]}
 */
export function riskReasons(risk, t) {
  const reasons = Array.isArray(risk?.reasons) ? risk.reasons : [];
  return reasons
    .map((reason, index) => ({
      code: safeText(reason?.code, { max: 96 }),
      label: typeof reason?.code === "string" && t.has(`risk.${reason.code}`) ? t(`risk.${reason.code}`) : null,
      weight: Number.isFinite(reason?.weight) ? reason.weight : 0,
      index,
    }))
    .sort((a, b) => (b.weight - a.weight) || (a.index - b.index))
    .map(({ index, ...rest }) => rest);
}

/**
 * Words for a risk reason (`kind` "reason") or another explanation ("alt")
 * whose code this build does not know: a plain statement that this version
 * has no words for it, with the code itself as a token — never a bare code.
 * @param {"reason"|"alt"} kind
 * @returns {Part[]}
 */
export function unknownCodeParts(kind, codeText, t) {
  return t.parts(kind === "alt" ? "code.unknown.alt" : "code.unknown.reason", { code: code(safeText(codeText, { max: 96 })) });
}

/**
 * Other explanations: the service's own list, followed by the ones the
 * wording itself requires (`extra`, e.g. REWRITE_ALTERNATIVES). Each code
 * once. An unknown code has `label: null`.
 * @returns {{ code: string, label: string|null }[]}
 */
export function riskAlternatives(risk, t, extra = []) {
  const codes = [...(Array.isArray(risk?.alternatives) ? risk.alternatives : []), ...extra];
  const seen = new Set();
  const out = [];
  for (const item of codes) {
    const key = String(item);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      code: safeText(item, { max: 96 }),
      label: typeof item === "string" && t.has(`alt.${item}`) ? t(`alt.${item}`) : null,
    });
  }
  return out;
}

// ---------------------------------------------------------------- prompts

/**
 * State class and band text key of a prompt, by its timing. A prompt "before"
 * the action claims that the action is being held; when the last heartbeat
 * says the capability is not enforced before the fact (`enforcement` given and
 * not "prevent_before") that claim is unconfirmed and the band says so
 * instead of showing a block.
 * @param {import("./model.js").PromptTiming} timing
 * @param {import("./model.js").Enforcement|null} [enforcement]
 */
export function promptBand(timing, enforcement = null) {
  switch (timing) {
    case "before":
      if (enforcement !== null && enforcement !== undefined && enforcement !== "prevent_before") {
        return { state: "unknown", key: "prompt.band.before_unconfirmed" };
      }
      return { state: "prevented", key: "prompt.band.before" };
    case "after": return { state: "fact", key: "prompt.band.after" };
    case "suspicion": return { state: "attention", key: "prompt.band.suspicion" };
    case "protection_problem": return { state: "problem", key: "prompt.band.protection_problem" };
    default: return { state: "unknown", key: "prompt.band.unknown" };
  }
}

function termSuffix(term, ctx, t) {
  if (term?.type === "until") {
    return t("offer.term.until", { time: fmtMoment(term.utc_ms, ctx.nowUtcMs, { timeZone: ctx.timeZone, seconds: false }) });
  }
  if (term?.type === "until_reboot") return t("offer.term.until_reboot");
  return "";
}

/**
 * The label of one offered choice. Generated from (timing, capability,
 * decision, term) and nothing else; there is no label that is not backed by
 * an offer.
 *
 * Honesty rule: only a prompt issued BEFORE the action, about the same
 * capability, may word a denial as keeping a block in place. For "after",
 * "suspicion" and "protection_problem" a denial restricts what the program
 * does from now on and never claims to forbid what already happened.
 *
 * @param {import("./model.js").Offer} offer
 * A denial for a capability the service only observes (last heartbeat: not
 * "prevent_before" nor "restrict_after") cannot restrict anything; such an
 * offer is worded as what it really does: «Всегда предупреждать».
 *
 * @param {import("./model.js").Offer} offer
 * @param {{ timing: import("./model.js").PromptTiming, primary: import("./model.js").Capability|null,
 *           nowUtcMs: number, timeZone?: string,
 *           enforcement?: (capability: string) => (import("./model.js").Enforcement|null) }} ctx
 *        `primary` is the capability the prompt is about (Prompt.capability);
 *        `enforcement` reads the last heartbeat (null when unknown)
 * @param {ReturnType<typeof import("./i18n/index.js").createTranslator>} t
 * @returns {string}
 */
export function offerLabel(offer, ctx, t) {
  const sameCapability = ctx.primary === null || ctx.primary === undefined || offer.capability === ctx.primary;
  const capKey = `cap.acc.${offer.capability}`;
  const capability = t.has(capKey) ? t(capKey) : safeText(offer.capability, { max: 32 });
  const suffix = termSuffix(offer.term, ctx, t);
  const withSuffix = (text) => (suffix ? `${text} ${suffix}` : text);
  const forever = offer.term?.type === "forever";
  const enforcement = typeof ctx.enforcement === "function" ? ctx.enforcement(offer.capability) : null;

  if (offer.decision === "deny" && enforcement !== null && enforcement !== undefined && !canRestrict(enforcement)) {
    return withSuffix(t("offer.warn_always", { cap: capability }));
  }

  if (offer.decision === "allow") {
    if (ctx.timing === "before") {
      if (forever) return sameCapability ? t("offer.allow.before.forever") : t("offer.allow.before.forever_cap", { cap: capability });
      return sameCapability ? withSuffix(t("offer.allow.before")) : withSuffix(t("offer.allow.before_cap", { cap: capability }));
    }
    if (forever) return sameCapability ? t("offer.trust.forever") : t("offer.trust.forever_cap", { cap: capability });
    return sameCapability ? withSuffix(t("offer.trust")) : withSuffix(t("offer.trust_cap", { cap: capability }));
  }
  if (offer.decision === "deny") {
    if (ctx.timing === "before" && sameCapability) {
      return forever ? t("offer.keep_block.forever") : withSuffix(t("offer.keep_block"));
    }
    // Everything else restricts what happens from now on; it never claims to forbid what already happened.
    if (offer.capability === "net") return withSuffix(t("offer.restrict_net"));
    return withSuffix(t("offer.restrict", { cap: capability }));
  }
  return withSuffix(t("offer.ask"));
}

/**
 * Notes that must stand next to the buttons of a prompt (decision 0010):
 * a network restriction cuts connections that are already open; after an
 * allow the program has to reconnect by itself.
 * @returns {string[]} dictionary keys
 */
export function offerNotes(prompt) {
  const offers = Array.isArray(prompt?.offers) ? prompt.offers : [];
  const notes = [];
  if (offers.some((offer) => offer.capability === "net" && offer.decision === "deny")) notes.push("prompt.net.cut");
  if (offers.some((offer) => offer.capability === "net" && offer.decision === "allow")) notes.push("prompt.net.reconnect");
  return notes;
}

/**
 * Which of the offers gets the primary (filled) button: the one that keeps or tightens protection
 * — but only where tightening is what the question is about: a «before» question (the action waits),
 * a suspicion, or a risk of at least «attention». On a quiet «after» question a filled «cut the
 * network» would recommend breaking a normal program: no button is primary then (-1).
 * @param {{ offers?: object[], timing?: string, risk?: { level?: string }|null }} prompt
 */
export function primaryOfferIndex(prompt) {
  const list = Array.isArray(prompt?.offers) ? prompt.offers : [];
  const deny = list.findIndex((offer) => offer.decision === "deny");
  if (deny < 0) return -1;
  const pressing = prompt.timing === "before" || prompt.timing === "suspicion"
    || riskRank(prompt.risk?.level) >= riskRank("attention");
  return pressing ? deny : -1;
}

/**
 * A prompt without a single offer (every choice withheld, or none sent): a message for the
 * record, not a question. Its card has no "нужно ваше решение", no invitation to decide and
 * no line about what a decision would be recorded for.
 */
export function isInfoPrompt(prompt) {
  return Array.isArray(prompt?.offers) && prompt.offers.length === 0;
}

/** What stays in force when nobody answers. `on_timeout` is never "allow". */
export function timeoutPhrase(prompt, t) {
  if (prompt?.on_timeout === "deny") return t(prompt.timing === "before" ? "prompt.timeout.deny_before" : "prompt.timeout.deny");
  return t("prompt.timeout.ask");
}

/**
 * The fixed statement under the title of a prompt, by timing and capability.
 * `enforcement` is the last heartbeat's enforcement of the capability (null
 * when unknown); see promptBand for the unconfirmed "before" case.
 */
export function promptStatement(prompt, capability, t, enforcement = null) {
  // Without a single offer there is nothing to decide: the statement keeps its facts and drops
  // the invitation («Решите…», «Можно решить…»); the card says why nothing can be chosen.
  const info = isInfoPrompt(prompt) ? ".info" : "";
  switch (prompt?.timing) {
    case "before":
      if (promptBand("before", enforcement).key === "prompt.band.before_unconfirmed") return t.parts("prompt.say.before_unconfirmed");
      return capability === "net" || capability === null || capability === undefined
        ? t.parts(`prompt.say.before.net${info}`) : t.parts(`prompt.say.before${info}`);
    case "after":
      if (capability === "clip.read" || capability === "clip.write") return t.parts(`prompt.say.after.clip${info}`);
      if (capability === "kbd.hook" || capability === "kbd.raw" || capability === "kbd.poll") return t.parts(`prompt.say.after.kbd${info}`);
      return t.parts(`prompt.say.after${info}`);
    case "suspicion": return t.parts("prompt.say.suspicion");
    case "protection_problem": return t.parts("prompt.say.protection_problem");
    default: return t.parts("prompt.say.unknown");
  }
}

/**
 * Errors after which the prompt stays open and may be answered again
 * (crates/r13-policy/src/prompts.rs, "Validating": a stale policy and every
 * refusal by the gate — authorization, elevation, the policy store's dry run;
 * and "unavailable": the host is not connected, a retry may succeed).
 * "invalid_request" is refused before the prompt book is consulted: the question
 * is still open at the service until it expires, so the card stays and says the
 * decision was not applied — closing it would hide a question that still waits.
 */
export function errorKeepsPrompt(errorCode) {
  return errorCode === "stale_policy" || errorCode === "elevation_required" || errorCode === "unauthorized"
    || errorCode === "policy_refused" || errorCode === "store_full" || errorCode === "invalid_request"
    || errorCode === "rate_limited" || errorCode === "internal" || errorCode === "unavailable";
}

/** Localised text of a refusal. An unknown code is reported as such, with the code. */
export function ipcErrorText(errorCode, t, params = {}) {
  const key = `ipc.${errorCode}`;
  // "no reply" names the page's own wait, from the one constant the request uses
  if (typeof errorCode === "string" && t.has(key)) return t(key, { s: String(REQUEST_TIMEOUT_MS / 1000), ...params });
  return t("ipc.unknown", { code: safeText(errorCode, { max: 64 }) });
}

/** Localised text of why the service closed a prompt (ServerMessage prompt_closed). */
export function promptClosedText(reason, prompt, t) {
  const key = `prompt.closed.${reason}`;
  const base = typeof reason === "string" && t.has(key) ? t(key) : t("prompt.closed.unknown", { code: safeText(reason, { max: 32 }) });
  return reason === "expired" || reason === "evicted" || reason === "rejected" ? `${base} ${timeoutPhrase(prompt, t)}` : base;
}

/** Date and time of a record for the detail view. */
export function recordMoment(record, ctx) {
  return fmtDateTime(record?.at?.utc_ms, { timeZone: ctx.timeZone });
}

/** Clock time or interval of a described record for the hanging column. */
export function recordTimeLabel(described, ctx) {
  const options = { timeZone: ctx.timeZone };
  if (described.span.to - described.span.from >= 60_000) return momentRange(described.span.from, described.span.to, ctx);
  return fmtMoment(described.span.to, ctx.nowUtcMs, options);
}

export { fmtClock };
