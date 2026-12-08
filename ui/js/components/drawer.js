// RADAR-13 · the record detail drawer: everything the journal knows about
// one record, opened from a feed row.
//
// Sections: the program (path, location class with the user-writable warning,
// SHA-256, signature, version), the process (pid, start time; for a network
// record without a process, the statement that Windows named only the file),
// the observation (time, action, source, evidence level), for a network
// record what RADAR-13 knows about the network (decision 0010), for an
// inbound summary its counts (with the reply-shaped drops of model v4b, a
// subset left out of the scan search) and what RADAR-13 knows about inbound
// drops, the attention score with its reasons, weights and other explanations, the
// policy verdict, the journal position (sequence number and hashes), and
// «Скопировать как JSON». A change of a program's network block with its file
// (model v5, net_block_changed) gets its own section: the program, blocked or
// open, why, the allow rule, the file hash at that start, the session. A
// person of another account (model v5) is named "another user", never by SID.
//
// Risk reason codes are localised; a code this build does not know is shown
// as the code itself, in monospace.
//
// Focus: opening moves the focus to the drawer title and remembers where it
// came from; Escape, the close button and a click on the veil close it and
// give the focus back. While it is open the content behind is `inert`; the
// prompt cards stay reachable (a question must never be hidden by a drawer).
//
//   const drawer = createDrawer(container, { store });
//   drawer.update(state, status, nowUtcMs, t);

import { extText, focusable, h, mount, parts, setVar } from "../dom.js";
import { fmtDateTime, fmtDuration, fmtEndpoint, fmtHash, fmtWeight, safeText } from "../format.js";
import { capabilityOf, filetimeToUtcMs, isAnotherUser, isWeakKey, pathClassUserWritable, protocolName, subjectOf } from "../model.js";
import {
  describeRecord, riskAlternatives, riskReasons, scanEventsWereOff, signatureWording, sourceName, stateWordKey, U32_MAX,
  unknownCodeParts,
} from "../sentences.js";
import { processNameResolver, recordBySeq, scanEventsOffResolver } from "../store.js";
import { signerMark } from "./identity.js";
import { identityParts } from "./identity-tip.js";
import { appCategory } from "../app-groups.js";
import { categoryBadge, executionUser, fingerprint, trustBadge } from "./app-groups.js";
import { icon, mark } from "./marks.js";
import { toast } from "./toast.js";
import { cancelMotion, enterMotion, leaveMotion } from "../motion.js";
import { activeMutes, createMuteRequests, muteIdentity, sameMuteFile } from "../security-mutes.js";

// Everything behind the drawer except the prompt cards: the content, the masthead and the skip link
// (a skip link that jumps into an inert region would lose the focus).
const INERT_IDS = ["main", "masthead", "skip"];

function row(label, value) {
  return [h("dt", null, label), h("dd", null, value)];
}

function section(title, tag, ...children) {
  return h("section", { class: "dsec" },
    h("div", { class: "dsec__head" }, h("h3", { class: "dsec__title" }, title), tag ? h("span", { class: "kicker dsec__tag" }, tag) : null),
    children);
}

function namePart(part) {
  return typeof part === "string" ? part : h("span", { class: "tok" }, part.code ?? part.ext ?? "");
}

function buildApp(app, t) {
  const signature = signatureWording(app);
  const writable = pathClassUserWritable(app.path_class);
  return section(t("drawer.sec.app"), null,
    h("dl", { class: "kv" },
      row(t("drawer.path"), extText(app.path, { t, title: false })),
      row(t("drawer.pathclass"), [
        t.has(`pathclass.${app.path_class}`) ? t(`pathclass.${app.path_class}`) : h("span", { class: "tok" }, safeText(app.path_class, { max: 32 })),
        writable ? h("span", { class: "kv__warn s-attention" }, mark("attention", { size: 14 }), h("span", null, t("drawer.path.writable"))) : null,
      ]),
      row(t("drawer.signer"), [
        signerMark(app, t, { max: 48 }),
        h("span", { class: "kv__note" }, t(`drawer.signer.${signature.state}`)),
      ]),
      row(t("group.filter"), categoryBadge(appCategory(app), t)),
      row(t("identity.run_as"), executionUser(app, t)),
      row(t("identity.md5"), fingerprint(app, t) ?? t("drawer.sha.none")),
      row(t("trust.label"), trustBadge(app, t)),
      row(t("drawer.sha256"), app.sha256 ? h("span", { class: "hashline" }, fmtHash(app.sha256)) : t("drawer.sha.none")),
      row(t("drawer.version"), app.file_version ? extText(app.file_version, { t, max: 64 }) : t("drawer.version.none")),
      app.package_family ? row(t("drawer.package"), extText(app.package_family, { t, max: 96 })) : null,
      app.service ? row(t("drawer.service"), extText(app.service, { t, max: 96 })) : null));
}

function buildProcess(key, t) {
  const weak = isWeakKey(key);
  const started = weak ? null : filetimeToUtcMs(key.created);
  return section(t("drawer.sec.process"), null,
    h("dl", { class: "kv" },
      row(t("drawer.pid"), h("span", { class: "tok" }, String(key.pid))),
      row(t("drawer.started"), [
        started !== null ? h("time", null, fmtDateTime(started)) : t("drawer.started.unknown"),
        weak ? h("span", { class: "kv__warn s-attention" }, mark("attention", { size: 14 }), h("span", null, t("drawer.pid.weak"))) : null,
      ])));
}

/** A network record without a process: Windows named the program file only. */
function buildNoProcess(t) {
  return section(t("drawer.sec.process"), null,
    h("p", { class: "dsec__note" }, t("drawer.process.net_unknown")));
}

/** Network specifics and the three statements of decision 0010. */
function buildNetwork(kind, t) {
  const proto = protocolName(kind.protocol);
  return section(t("net.honest.title"), null,
    h("dl", { class: "kv" },
      row(t("drawer.net.image"), kind.image ? extText(kind.image, { t, title: false }) : t("drawer.net.image.none")),
      // A field the platform did not report is said to be unknown, never shown as 0 or an empty address.
      row(t("drawer.net.remote"), typeof kind.remote_address === "string" && kind.remote_address !== ""
        ? h("span", { class: "tok" }, fmtEndpoint(kind.remote_address, kind.remote_port))
        : t("m.net_addr_none")),
      row(t("drawer.net.direction"), kind.direction === "inbound" ? t("m.net_inbound") : kind.direction === "outbound" ? t("m.net_outbound") : t("m.net_dir_none")),
      row(t("drawer.net.local_port"), Number.isInteger(kind.local_port) ? h("span", { class: "tok" }, String(kind.local_port)) : t("drawer.net.local_port.none")),
      row(t("drawer.net.protocol"), proto ? h("span", { class: "tok" }, proto)
        : Number.isInteger(kind.protocol) ? t("m.net_proto", { n: String(kind.protocol) }) : t("m.net_proto_none")),
      row(t("drawer.net.kind"), kind.existing_connection ? t("drawer.net.kind.cut") : kind.blocked ? t("drawer.net.kind.blocked") : t("drawer.net.kind.passed"))));
}

/** A u32 counter of the record: a saturated one is a lower bound («≥ 4294967295»). */
function counterText(value) {
  const n = Number.isFinite(value) ? value : 0;
  return n >= U32_MAX ? `≥ ${n}` : String(n);
}

/** Inbound drops by Windows' own filters (model v4): the facts of the record and what they do not say. */
function buildInbound(kind, t, ctx) {
  const tok = (text) => h("span", { class: "tok" }, text);
  // ScannerFinding.succeeded is zero when the source reports refusals only: "прошло 0" would be a claim
  const slow = kind.scanner
    ? Number(kind.scanner.succeeded) > 0
      ? t("drawer.scan.slow.value", { failed: String(kind.scanner.failed), succeeded: String(kind.scanner.succeeded), duration: fmtDuration(kind.scanner.span_ms, t) })
      : t("drawer.scan.slow.value.refused", { failed: String(kind.scanner.failed), duration: fmtDuration(kind.scanner.span_ms, t) })
    : null;
  const rows = kind.type === "port_scan"
    ? [
      row(t("drawer.scan.address"), [tok(safeText(kind.remote_address, { max: 64 })),
        h("span", { class: "kv__note" }, t.has(`netscope.${kind.scope}`) ? t(`netscope.${kind.scope}`) : safeText(kind.scope, { max: 24 }))]),
      kind.port_sweep ? row(t("drawer.scan.sweep"), t("drawer.scan.sweep.value", { n: Number(kind.port_sweep.ports) || 0, duration: fmtDuration(kind.port_sweep.window_ms, t) })) : null,
      slow ? row(t("drawer.scan.slow"), slow) : null,
      row(t("drawer.scan.ports"), (kind.local_ports ?? []).length > 0
        ? h("span", { class: "tok tok--wrap" }, (kind.local_ports ?? []).join(", ")) : t("drawer.scan.ports.none")),
      row(t("drawer.scan.protocols"), tok((kind.protocols ?? []).map((p) => protocolName(p) ?? String(p)).join(" · ") || "—")),
    ]
    : [
      row(t("drawer.inbound.drops"), tok(counterText(kind.drops))),
      row(t("drawer.inbound.remotes"), tok(String(kind.remotes))),
      row(t("drawer.inbound.scope"), t("m.inbound_scope", { lan: counterText(kind.lan_drops), internet: counterText(kind.internet_drops) })),
      // while the setting is off, the zero of port-scanning prevention is "not reported", not "nothing"
      row(t("drawer.inbound.filter"), scanEventsWereOff(kind, ctx)
        ? t("m.inbound_filter_off", { fw: counterText(kind.firewall_drops) })
        : t("m.inbound_filter", { scan: counterText(kind.scan_prevention_drops), fw: counterText(kind.firewall_drops) })),
      // model v4b: a subset of the drops, left out of the port-scan search (absent = 0, then not shown)
      Number(kind.reply_shaped_drops) > 0
        ? row(t("drawer.inbound.reply_shaped"), [tok(counterText(Number(kind.reply_shaped_drops))),
          h("span", { class: "kv__note" }, t("drawer.inbound.reply_shaped.note"))])
        : null,
      kind.suppressed_alerts > 0 ? row(t("drawer.inbound.suppressed"), tok(counterText(kind.suppressed_alerts))) : null,
    ];
  return section(t("inbound.honest.title"), null,
    h("dl", { class: "kv" }, rows));
}

function buildSecurity(event, t, muteControl = null) {
  const text = (value) => extText(value, { t, title: false });
  const maybe = (key, value) => value === null || value === undefined ? null : row(t(key), text(String(value)));
  return section(t(`security.family.${event.family}`), null,
    muteControl,
    h("dl", { class: "kv" },
      row(t("security.object"), text(event.object)),
      maybe("security.before", event.before), maybe("security.after", event.after),
      maybe("security.image", event.related_image), maybe("security.account", event.user_sid),
      maybe("security.target_account", event.target_user_sid),
      row(t("security.origin"), t(`security.origin.${event.origin}`)),
      Number.isFinite(event.reported_utc_ms) ? row(t("security.reported"), h("time", null, fmtDateTime(event.reported_utc_ms))) : null,
      maybe("security.event_id", event.event_id), maybe("security.record_id", event.record_id),
      row(t("security.count"), counterText(event.count)),
      event.flags.length ? row(t("security.flags"), event.flags.map((flag) => t(event.kind === "recovery_changed"
        && event.flags.includes("requested") && ["disabled", "delete"].includes(flag) ? `security.recovery.${flag}` : `security.flag.${flag}`)).join(" · ")) : null));
}

function buildObservation(record, described, t) {
  const observation = record.body.observation;
  const capability = capabilityOf(observation.kind);
  const evidence = observation.evidence;
  return section(t("drawer.sec.observation"), null,
    h("dl", { class: "kv" },
      row(t("drawer.time"), h("time", null, fmtDateTime(record.at.utc_ms))),
      capability ? row(t("drawer.capability"), t(`cap.${capability}`)) : null,
      row(t("drawer.source"), namePart(sourceName(described.source ?? observation.source, t))),
      // The record's `session` (model v3): the session of the subject process when the service wrote it.
      // A record about an address (port_scan, inbound_summary) has no process, so it has no such row at all.
      Number.isInteger(record.body.session)
        ? row(t("drawer.session"), [h("span", { class: "tok" }, String(record.body.session)), h("span", { class: "kv__note" }, t("drawer.session.note"))])
        : observation.kind?.type === "port_scan" || observation.kind?.type === "inbound_summary"
          ? null
          : row(t("drawer.session"), t("drawer.session.none")),
      row(t("drawer.evidence"), t.has(`evidence.${evidence}`)
        ? [t(`evidence.${evidence}`), h("span", { class: "kv__note" }, t(`evidence.${evidence}.note`))]
        : h("span", { class: "tok" }, safeText(evidence, { max: 32 })))));
}

/**
 * A computer-wide Windows setting changed by RADAR-13 (SystemSettingChanged, model v4):
 * which setting, the value before and after, and at whose request. The values are
 * strings of the journal: sanitised and bounded; the requester's SID is not shown
 * (it is in the record's JSON).
 */
function buildChange(record, t) {
  const body = record.body;
  const known = t.has(`setting.${body.setting}`);
  const raw = h("span", { class: "tok" }, safeText(body.setting, { max: 64 }));
  const by = body.by && typeof body.by === "object" ? body.by : null;
  return section(t("drawer.sec.change"), null,
    h("dl", { class: "kv" },
      row(t("drawer.time"), h("time", null, fmtDateTime(record.at.utc_ms))),
      row(t("drawer.change.setting"), known ? [t(`setting.${body.setting}`), h("span", { class: "kv__note" }, raw)] : raw),
      row(t("drawer.change.before"), h("span", { class: "tok" }, safeText(body.before, { max: 24 }))),
      row(t("drawer.change.after"), h("span", { class: "tok" }, safeText(body.after, { max: 24 }))),
      row(t("drawer.change.by"), by
        ? t(`drawer.change.by.${isAnotherUser(by) ? "other." : ""}${by.elevated ? "admin" : "user"}`, { session: Number.isInteger(by.session) ? String(by.session) : "?" })
        : t("drawer.change.by.none"))));
}

/**
 * The network block of a program changed with its file, not with the policy (NetBlockChanged,
 * model v5): the program, whether its network is blocked now, why, the allow rule whose content
 * pin decided it, the file hash at that start and the session of the process.
 */
function buildNetBlock(record, t) {
  const body = record.body;
  const reason = typeof body.reason === "string" ? body.reason : "";
  const rule = Number.isSafeInteger(body.rule) ? String(body.rule) : "?";
  return section(t("drawer.sec.netblock"), null,
    h("dl", { class: "kv" },
      row(t("drawer.time"), h("time", null, fmtDateTime(record.at.utc_ms))),
      row(t("drawer.path"), extText(typeof body.app === "string" ? body.app : "", { t, title: false })),
      row(t("drawer.netblock.now"), h("b", null, t(body.blocked === true ? "drawer.netblock.blocked" : "drawer.netblock.open"))),
      row(t("drawer.netblock.why"), t.has(`verdict.reason.${reason}`) ? t(`verdict.reason.${reason}`) : h("span", { class: "tok" }, safeText(reason, { max: 48 }))),
      row(t("drawer.netblock.rule"), t("verdict.rule", { n: rule })),
      row(t("drawer.netblock.hash"), typeof body.sha256 === "string"
        ? h("span", { class: "hashline" }, fmtHash(body.sha256))
        : h("span", { class: "kv__note" }, t("drawer.netblock.hash.none"))),
      row(t("drawer.session"), Number.isInteger(body.session) ? String(body.session) : t("drawer.session.none"))),
    h("p", { class: "dsec__note" }, t("drawer.netblock.note", { rule })));
}

function buildRisk(risk, t, extraAlternatives = []) {
  if (!risk) {
    return section(t("drawer.sec.risk"), null, h("p", { class: "dsec__note" }, t("drawer.risk.none")),
      extraAlternatives.length > 0 ? h("p", { class: "kicker dsec__tag dsec__sub" }, t("drawer.risk.alts")) : null,
      extraAlternatives.length > 0
        ? h("ul", { class: "alts" }, riskAlternatives(null, t, extraAlternatives).map((item) => h("li", null, item.label ?? parts(unknownCodeParts("alt", item.code, t), { t }))))
        : null);
  }
  const reasons = riskReasons(risk, t);
  const alternatives = riskAlternatives(risk, t, extraAlternatives);
  const largest = Math.max(1, ...reasons.map((reason) => Math.abs(reason.weight)));
  const score = Math.max(0, Math.min(100, Number(risk.score) || 0));
  const sum = reasons.reduce((total, reason) => total + reason.weight, 0);
  const scale = h("div", { class: "scale", "aria-hidden": "true" },
    h("span", { class: "scale__track" }), h("span", { class: "scale__fill" }),
    [30, 60].map((at) => {
      const tick = setVar(h("span", { class: "scale__tick" }), "--at", `${at}%`);
      const label = setVar(h("span", { class: "scale__label" }, t(`drawer.risk.t${at}`)), "--at", `${at}%`);
      return [tick, label];
    }));
  setVar(scale, "--score", `${score}%`);
  return section(t("drawer.sec.risk"), null,
    h("div", { class: "score" },
      h("p", { class: "score__num" }, String(score), h("small", null, t("drawer.risk.of"))),
      h("div", null,
        h("p", { class: "score__word" }, t.has(`level.${risk.level}`) ? t(`level.${risk.level}`) : h("span", { class: "tok" }, safeText(risk.level, { max: 32 }))),
        h("p", { class: "score__sub" }, t("drawer.risk.note")))),
    scale,
    reasons.length > 0
      ? h("table", { class: "weights", "aria-label": t("drawer.risk.reasons") },
        h("tbody", null, reasons.map((reason) => {
          const bar = setVar(h("i", null), "--w", `${Math.round((Math.abs(reason.weight) / largest) * 100)}%`);
          return h("tr", { class: reason.weight < 0 ? "is-minus" : reason.weight === 0 ? "is-zero" : null },
            h("td", { class: "weights__w" }, fmtWeight(reason.weight)),
            h("td", { class: "weights__bar", "aria-hidden": "true" }, reason.weight === 0 ? null : bar),
            h("td", null, reason.label ?? [h("span", { class: "tok tok--wrap" }, reason.code), h("span", { class: "kv__note" }, t("drawer.risk.unknown_code"))]));
        })))
      : null,
    reasons.length > 0 ? h("p", { class: "dsec__note" }, t("drawer.risk.sum", { sum: fmtWeight(sum) })) : null,
    h("p", { class: "kicker dsec__tag dsec__sub" }, t("drawer.risk.alts")),
    alternatives.length > 0
      ? h("ul", { class: "alts" }, alternatives.map((item) => h("li", null, item.label ?? parts(unknownCodeParts("alt", item.code, t), { t }))))
      : h("p", { class: "dsec__note" }, t("drawer.risk.alts.none")));
}

function buildVerdict(verdict, t) {
  if (!verdict) return section(t("drawer.sec.verdict"), null, h("p", { class: "dsec__note" }, t("drawer.verdict.none")));
  return section(t("drawer.sec.verdict"), null,
    h("dl", { class: "kv" },
      row(t("drawer.verdict.decision"), [
        t.has(`decision.${verdict.decision}`) ? t(`decision.${verdict.decision}`) : h("span", { class: "tok" }, safeText(verdict.decision, { max: 32 })),
        h("span", { class: "kv__note" }, t.has(`verdict.reason.${verdict.reason}`) ? t(`verdict.reason.${verdict.reason}`) : h("span", { class: "tok" }, safeText(verdict.reason, { max: 48 }))),
      ]),
      verdict.rule !== null && verdict.rule !== undefined ? row(t("drawer.verdict.rule"), t("verdict.rule", { n: String(verdict.rule) })) : null,
      row(t("drawer.verdict.enforcement"), t.has(`enf.long.${verdict.enforcement}`) ? t(`enf.long.${verdict.enforcement}`) : h("span", { class: "tok" }, safeText(verdict.enforcement, { max: 32 }))),
      // Model v5: why no question was put to the user about an act that would have been asked about.
      typeof verdict.not_asked === "string"
        ? row(t("drawer.verdict.not_asked"), t.has(`reason.${verdict.not_asked}`) ? t(`reason.${verdict.not_asked}`) : t("reason.unknown", { code: safeText(verdict.not_asked, { max: 48 }) }))
        : null));
}

function buildJournal(record, t) {
  return section(t("drawer.sec.journal"), null,
    h("dl", { class: "kv" },
      row(t("drawer.journal.seq"), h("span", { class: "tok" }, String(record.seq))),
      row(t("drawer.journal.hash"), h("span", { class: "hashline" }, fmtHash(record.hash))),
      row(t("drawer.journal.prev"), h("span", { class: "hashline" }, fmtHash(record.prev))),
      row(t("drawer.journal.boot"), extText(record.boot, { t, max: 48 })),
      row(t("drawer.journal.policy"), h("span", { class: "tok" }, String(record.policy_version))),
      row(t("drawer.journal.schema"), h("span", { class: "tok" }, String(record.schema)))),
    h("p", { class: "dsec__note" }, t("drawer.journal.note")));
}

async function copyJson(record, t) {
  const text = JSON.stringify(record, null, 2);
  try {
    if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(text);
    else {
      const area = h("textarea", { class: "sr", readonly: true, "aria-hidden": "true", tabindex: "-1" });
      area.value = text;
      document.body.appendChild(area);
      area.select();
      const ok = document.execCommand("copy");
      area.remove();
      if (!ok) throw new Error("copy command refused");
    }
    toast(t("drawer.copied"), { state: "live" });
  } catch {
    toast(t("drawer.copy_failed"), { state: "problem" });
  }
}

/**
 * @param {HTMLElement} container
 * @param {{ store: object, onToggle?: (open: boolean) => void }} app
 */
export function createDrawer(container, app) {
  const { store } = app;
  let signature = "";
  let opener = null;
  let openSeq = null;
  let folded = 1;
  let muteT = null;
  const muteRequests = createMuteRequests({ client: app.client, onResult: (result) => {
    if (muteT) toast(muteT(`security.mute.${result}`), { state: ["saved", "removed"].includes(result) ? "live" : result === "unconfirmed" ? "unknown" : "problem" });
  } });

  const close = () => store.dispatch({ type: "drawer/close" });

  function setInert(on) {
    for (const id of INERT_IDS) {
      const element = document.getElementById(id);
      if (element) element.inert = on;
    }
    const spine = document.querySelector(".spine");
    if (spine) spine.inert = on;
    document.body.classList.toggle("has-drawer", on);
  }

  function build(record, state, nowUtcMs, t, status) {
    const ctx = { nowUtcMs, processName: processNameResolver(state.records), scanEventsOff: scanEventsOffResolver(state.records, state.heartbeat) };
    const described = describeRecord(record, t, ctx);
    const body = record.body ?? {};
    const isObservation = body.type === "observation";
    const kind = isObservation ? body.observation?.kind ?? {} : {};
    const key = isObservation ? subjectOf(kind) : null;
    const markName = described.state === "live" ? "live" : described.state;
    const titleId = "drawer-title";
    const network = kind.type === "network_attempt";
    // Inbound drops (model v4) are about an address, not a program: no application, no process, no verdict.
    const inbound = kind.type === "port_scan" || kind.type === "inbound_summary";

    const dialog = h("aside", {
      class: "drawer", role: "dialog", "aria-modal": "false", "aria-labelledby": titleId,
      "aria-label": null,
    },
      h("header", { class: ["drawer__band", `s-${described.state}`] },
        mark(markName, { size: 16 }),
        h("span", { class: "sword" }, t(stateWordKey(described))),
        h("span", { class: "tok" }, `${t("drawer.kicker")} ${t("drawer.seq", { seq: String(record.seq) })}`),
        h("button", { class: "iconbtn", type: "button", "aria-label": t("drawer.close"), on: { click: close } }, icon("close", { size: 18 }))),
      h("div", { class: "drawer__head" },
        h("h2", { class: "drawer__title", id: titleId, tabindex: "-1" }, identityParts(described.sentence, { record, t })),
        described.meta.length > 0
          ? h("p", { class: "drawer__meta" }, described.meta.map((fragment, index) => [index > 0 ? " · " : "", parts(fragment, { t })]))
          : null,
        folded > 1 ? h("p", { class: "drawer__meta" }, t("drawer.folded", { n: folded })) : null),
      h("div", { class: "drawer__body", tabindex: "0", role: "group", "aria-label": t("drawer.label", { seq: String(record.seq) }) },
        isObservation && body.app ? buildApp(body.app, t) : null,
        isObservation && !body.app && (key || network) ? section(t("drawer.sec.app"), null, h("p", { class: "dsec__note" }, t("drawer.app.none"))) : null,
        key ? buildProcess(key, t) : network ? buildNoProcess(t) : null,
        isObservation ? buildObservation(record, described, t)
          : body.type === "system_setting_changed" ? buildChange(record, t)
            : body.type === "net_block_changed" ? buildNetBlock(record, t)
            : section(t("drawer.sec.observation"), null,
              h("dl", { class: "kv" }, row(t("drawer.time"), h("time", null, fmtDateTime(record.at.utc_ms))))),
        network ? buildNetwork(kind, t) : null,
        inbound ? buildInbound(kind, t, ctx) : null,
        kind.type === "security" ? buildSecurity(kind.event, t, (() => {
          const identity = muteIdentity(record);
          if (!identity || !app.client || !Array.isArray(state.securityMutes) || state.securityMutesError === "not_available") return null;
          const muted = activeMutes(state, nowUtcMs).some((item) => sameMuteFile(item, identity));
          return h("button", { type: "button", class: "btn btn--quiet btn--sm security-mute-control", title: t("security.mute.note"),
            disabled: muted || !status.fresh || !!muteRequests.pending, dataset: { focusKey: `security-mute:${record.seq}` },
            on: { click: (event) => { if (muteRequests.add(record, state, status)) event.currentTarget.disabled = true; } } },
          icon("clock", { size: 14 }), t(muted ? "security.mute.active" : "security.mute.action"));
        })()) : null,
        isObservation && (body.risk || key || described.alternatives.length > 0) ? buildRisk(body.risk ?? null, t, described.alternatives) : null,
        isObservation && (body.verdict || (capabilityOf(kind) && !inbound)) ? buildVerdict(body.verdict ?? null, t) : null,
        buildJournal(record, t)),
      h("footer", { class: "drawer__foot" },
        h("button", { class: "btn", type: "button", on: { click: () => copyJson(record, t) } }, icon("copy", { size: 16 }), t("drawer.copy")),
        h("span", { class: "drawer__footnote" }, t("drawer.copy.note"))));

    dialog.addEventListener("keydown", (event) => onDialogKey(event, dialog));
    return [h("div", { class: "veil", on: { click: close } }), dialog];
  }

  /**
   * Escape closes. Tab stays inside the drawer and the prompt cards: the page
   * behind is inert, and Tab from the last control of the drawer goes to the
   * prompt cards (when there are any) and from there back to the drawer, never
   * out to the browser's toolbar while the veil is up.
   */
  function onDialogKey(event, dialog) {
    if (event.key === "Escape") {
      event.stopPropagation();
      close();
      return;
    }
    if (event.key !== "Tab") return;
    const inside = focusable(dialog);
    if (inside.length === 0) return;
    const prompts = document.getElementById("prompts");
    const cards = prompts ? focusable(prompts) : [];
    const first = inside[0];
    const lastOne = inside[inside.length - 1];
    if (!event.shiftKey && document.activeElement === lastOne) {
      event.preventDefault();
      (cards[0] ?? first).focus();
    } else if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      (cards[cards.length - 1] ?? lastOne).focus();
    }
  }

  return {
    /** Remembers how many feed rows were folded into the record that is about to open. */
    setFolded(count) {
      folded = Math.max(1, count | 0);
    },
    update(state, status, nowUtcMs, t) {
      muteT = t;
      muteRequests.update(state, nowUtcMs);
      const seq = state.drawerSeq;
      const record = seq === null ? null : recordBySeq(state, seq);
      const next = seq === null ? "" : `${t.locale}|${seq}|${record ? record.hash : "missing"}|${folded}|${state.securityMutesRevision}|${status.fresh}|${!!muteRequests.pending}`;
      if (next === signature) return;
      signature = next;

      if (seq === null) {
        setInert(false);
        if (openSeq !== null) {
          const back = opener && opener.isConnected ? opener : document.querySelector(`[data-focus-key="ev:${openSeq}"]`);
          (back ?? document.getElementById("main"))?.focus({ preventScroll: true });
          app.onToggle?.(false);
          // Closing is functional immediately; only the noninteractive visual remains.
          for (const node of [...container.children]) {
            node.inert = true;
            node.setAttribute("aria-hidden", "true");
            node.classList.add("motion-leaving");
            leaveMotion(node, node.classList.contains("veil") ? "veil" : "drawer", () => node.remove());
          }
        } else {
          mount(container);
        }
        openSeq = null;
        opener = null;
        folded = 1;
        return;
      }

      if (openSeq === null) {
        opener = document.activeElement instanceof HTMLElement && document.activeElement !== document.body ? document.activeElement : null;
        app.onToggle?.(true);
      }
      const opening = openSeq !== seq;
      for (const node of [...container.children]) cancelMotion(node);
      openSeq = seq;
      if (!record) {
        mount(container,
          h("div", { class: "veil", on: { click: close } }),
          h("aside", { class: "drawer", role: "dialog", "aria-modal": "false", "aria-label": t("drawer.label", { seq: String(seq) }) },
            h("header", { class: "drawer__band s-unknown" }, mark("unknown", { size: 16 }), h("span", { class: "sword" }, t("state.unknown")),
              h("span", { class: "tok" }, t("drawer.seq", { seq: String(seq) })),
              h("button", { class: "iconbtn", type: "button", "aria-label": t("drawer.close"), on: { click: close } }, icon("close", { size: 18 }))),
            h("div", { class: "drawer__head" }, h("h2", { class: "drawer__title", id: "drawer-title", tabindex: "-1" }, t("drawer.missing", { seq: String(seq) })))));
        const dialog = container.querySelector(".drawer");
        dialog?.addEventListener("keydown", (event) => onDialogKey(event, dialog));
      } else {
        mount(container, build(record, state, nowUtcMs, t, status));
      }
      setInert(true);
      container.querySelector(".drawer__title")?.focus({ preventScroll: true });
      if (opening) {
        for (const node of [...container.children]) enterMotion(node, node.classList.contains("veil") ? "veil" : "drawer");
      }
    },
    isOpen: () => openSeq !== null,
    /** Moves keyboard focus into the open drawer. Returns false when it is closed. */
    focus() {
      if (openSeq === null) return false;
      const target = container.querySelector(".drawer__title");
      if (!target) return false;
      target.focus();
      return true;
    },
  };
}
