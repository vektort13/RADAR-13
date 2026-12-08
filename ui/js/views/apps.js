// RADAR-13 · view 02 «Приложения и правила».
//
// Top band, the Overview's skeleton (.ov__top): two answers that are never
// merged — citron, how many programs need attention; cobalt, the policy mode
// with the rules counted by decision — and, in the paper column, what a deny
// can actually do per capability (the heartbeat's enforcement).
// Below, in the column the prompt cards never cover:
//   Программы   the get_apps reply: name, signature, location, a compact
//               matrix of what each program did (count and last use per
//               capability), running instances and the highest recent risk.
//               A row opens its dossier in place: identity, activity, its
//               rules and the recent records (get_events, filter.app).
//   Правила     the get_rules reply: decision and capability, what the rule
//               can actually do (from the heartbeat's enforcement: a deny on a
//               capability that cannot be stopped is "always warn", never
//               "blocked"), how firmly it is bound to the program, its term,
//               whose processes it binds (model v5: this account, another
//               account, every user), who made it ("another user" without a
//               SID for another account) and from which record, and removal
//               (revoke_rule with the policy version the person saw).
//
// The selected program lives in the location hash (#/apps?app=<key>), so a
// link from another view opens it. The pure decisions are in apps-model.js
// (tested in ui/tests/apps.test.mjs).

import * as clock from "../clock.js";
import { enterMotion } from "../motion.js";
import { APP_CATEGORIES, CATEGORY_ICON, appCategory, categoryCounts, grouped, ruleIdentity } from "../app-groups.js";
import { categoryBadge, categoryFilter, executionUser, fingerprint, trustBadge } from "../components/app-groups.js";
import { announce, extText, figure, h, mount, parts, renderIfChanged, setVar } from "../dom.js";
import { ext } from "../i18n/index.js";
import {
  fileNameOf, fmtAge, fmtClock, fmtCountdown, fmtDateTime, fmtHash, fmtInt, fmtMoment, safeText, sameDay, shortHash,
} from "../format.js";
import { CAPABILITIES, enforcementOf, isAnotherUser, MAX_RULES_PER_REPLY, pathClassUserWritable, riskRank } from "../model.js";
import { describeRecord, signatureWording } from "../sentences.js";
import { currentPolicyVersion, processNameResolver, recordBySeq } from "../store.js";
import { signerMark } from "../components/identity.js";
import { identityHint, identityParts } from "../components/identity-tip.js";
import { CAPABILITY_ICON, icon, mark } from "../components/marks.js";
import { segmented } from "../components/segmented.js";
import { pageWindow, pager } from "../components/pager.js";
import { emptyState, loadingState } from "../components/states.js";
import { table } from "../components/table.js";
import { hint } from "../components/tooltip.js";
import { toast } from "../components/toast.js";
import {
  activityByCapability, activityLevel, appOfRule, appRows, appsHash, bindingOf, compactCount, matrixColumns, matrixFamilies,
  parseAppsHash, revokedReach, revokeGate, revokeNeedsAdmin, revokeOutcome, ruleCounts, ruleEffect, ruleReach, rulesComplete, sortRules,
  termState,
} from "./apps-model.js";
import { historyHash } from "./history-model.js";

const APPS_REFRESH_MS = 60_000;
const DOSSIER_LIMIT = 12;
// get_rules pages read at most in one go (500 rules each; the policy store holds far fewer)
const MAX_RULE_PAGES = 64;
const DECISIONS = Object.freeze(["allow", "ask", "deny"]);

// ---------------------------------------------------------------- words

const capitalize = (text, locale) => (text.length > 0 ? text[0].toLocaleUpperCase(locale) + text.slice(1) : text);

function capLabel(capability, t) {
  return t.has(`cap.${capability}`) ? t(`cap.${capability}`) : safeText(String(capability), { max: 32 });
}

function decisionWord(decision, t) {
  return t.has(`decision.${decision}`) ? t(`decision.${decision}`) : safeText(String(decision), { max: 32 });
}

function modeWord(mode, t) {
  return t.has(`mode.${mode}`) ? t(`mode.${mode}`) : safeText(String(mode ?? "?"), { max: 32 });
}

function enfWord(enforcement, t) {
  return t.has(`enf.${enforcement}`) ? t(`enf.${enforcement}`) : safeText(String(enforcement), { max: 32 });
}

function pathClassWord(pathClass, t) {
  return t.has(`pathclass.${pathClass}`) ? t(`pathclass.${pathClass}`) : t("pathclass.unknown");
}

/** "14:05" today, "05.12" on another day: what fits a matrix cell. */
function cellTime(utcMs, nowUtcMs) {
  if (typeof utcMs !== "number") return "";
  if (sameDay(utcMs, nowUtcMs)) return fmtClock(utcMs, { seconds: false });
  return fmtMoment(utcMs, nowUtcMs).split(" ")[0];
}

/** "47 с назад, в 14:12:15" for the unknown presentation. */
function agedText(status, nowUtcMs, t) {
  return typeof status.ageMs === "number" ? t("apps.aged", { age: fmtAge(status.ageMs, t), time: fmtClock(nowUtcMs - status.ageMs) }) : t("apps.aged.none");
}

// ---------------------------------------------------------------- top band

/**
 * The citron field: how many programs need attention (a suspicion in what was
 * observed, or a question still open). Never merged with the policy field.
 */
function buildWhat(ctx) {
  const { t, status, nowUtcMs, appsReply, counts, prompts, load } = ctx;
  const chips = [];
  if (appsReply) chips.push(h("li", { class: ["chip", counts.all === 0 ? "is-zero" : null] }, icon("process", { size: 14 }), t("apps.sum.apps", { n: counts.all })));
  if ((appsReply && status.fresh) || prompts > 0) {
    chips.push(h("li", { class: ["chip", prompts === 0 ? "is-zero" : null] }, icon("clock", { size: 14 }), t("apps.sum.prompts", { n: prompts })));
  }
  if (!status.fresh || !appsReply) {
    const say = !appsReply && load.apps === "failed" ? t("apps.what.failed.say")
      : !appsReply && status.fresh ? t("apps.what.loading.say") : t("apps.what.unknown.say");
    const note = !appsReply && status.fresh ? t(load.apps === "failed" ? "apps.what.failed.note" : "apps.what.loading.note")
      : [appsReply && load.appsAt !== null ? t("apps.what.unknown.last", { n: counts.attention, time: fmtClock(load.appsAt) }) : null, agedText(status, nowUtcMs, t)]
        .filter(Boolean).join(" ");
    return h("article", { class: "ans ans--unknown s-unknown apps-what", "aria-label": t("apps.what.label") },
      h("header", { class: "ans__head" }, h("span", { class: "kicker" }, t("apps.what.kicker")), h("span", { class: "ans__win" }, t("state.unknown"))),
      h("div", { class: "ans__main" },
        h("p", { class: "ans__num", "aria-hidden": "true" }, "?"),
        h("div", { class: "ans__text" },
          h("h2", { class: "ans__say" }, say),
          h("p", { class: "ans__note" }, note))),
      h("ul", { class: "ans__chips" }, chips));
  }
  const n = counts.attention;
  return h("article", { class: "ans ans--what apps-what", "aria-label": t("apps.what.label") },
    h("header", { class: "ans__head" },
      h("span", { class: "kicker" }, t("apps.what.kicker")),
      load.appsAt !== null ? h("span", { class: "ans__win" }, t("apps.what.at", { time: fmtClock(load.appsAt) })) : null),
    h("div", { class: "ans__main" },
      h("p", { class: "ans__num", "aria-hidden": "true" }, figure(fmtInt(n, t.locale))),
      h("div", { class: "ans__text" },
        h("h2", { class: "ans__say" }, n > 0 ? [h("span", { class: "sr" }, `${n} `), t("apps.what.say", { n })] : t("apps.what.none")),
        h("p", { class: "ans__note" }, t("apps.what.note")))),
    h("ul", { class: "ans__chips" }, chips));
}

// Capabilities that share one enforcement are named by their family when the whole family is there.
const CAN_FAMILIES = Object.freeze([["clip", ["clip.read", "clip.write"]], ["kbd", ["kbd.hook", "kbd.raw", "kbd.poll"]]]);
const CAN_ORDER = Object.freeze(["prevent_before", "restrict_after", "warn", "observe", "none"]);

/** The paper column: what a deny can actually do, per capability, from the heartbeat. */
function buildCan(ctx) {
  const { t, status, heartbeat, nowUtcMs } = ctx;
  const head = h("header", { class: "srcs__head" },
    h("h2", { class: "kicker", id: "apps-can-title" }, t("apps.can.title")),
    h("a", { class: "more", href: "#/health", dataset: { focusKey: "apps-can-health" } }, t("apps.can.link"), icon("arrow", { size: 14 })));
  if (!status.fresh || !heartbeat) {
    return [head, h("p", { class: "apps-can__unknown s-unknown" }, mark("unknown", { size: 16 }),
      h("span", null, t("apps.can.unknown"), " ", agedText(status, nowUtcMs, t)))];
  }
  const groups = new Map();
  for (const capability of CAPABILITIES) {
    const enforcement = enforcementOf(heartbeat, capability);
    const key = CAN_ORDER.includes(enforcement) ? enforcement : "none";
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(capability);
  }
  const items = CAN_ORDER.filter((key) => key !== "none" && groups.has(key)).map((key) => {
    let names = groups.get(key).slice();
    const words = [];
    for (const [family, members] of CAN_FAMILIES) {
      if (members.every((member) => names.includes(member))) {
        words.push({ at: CAPABILITIES.indexOf(members[0]), text: t(`apps.can.fam.${family}`) });
        names = names.filter((name) => !members.includes(name));
      }
    }
    for (const name of names) words.push({ at: CAPABILITIES.indexOf(name), text: capLabel(name, t) });
    const list = capitalize(words.sort((a, b) => a.at - b.at).map((word) => word.text).join(", "), t.locale);
    const stops = key === "prevent_before" || key === "restrict_after";
    return h("li", { class: ["apps-can__item", key === "none" ? "is-none" : null] },
      key === "none" ? mark("unknown", { size: 16 }) : icon(stops ? "shield" : "info", { size: 16 }),
      h("div", null,
        h("span", { class: "kicker apps-can__tag" }, t(`enf.${key}`)),
        h("p", null, h("b", null, list), " — ", t(`apps.can.deny.${key}`))));
  });
  return [head, h("ul", { class: "apps-can__list", "aria-labelledby": "apps-can-title" }, items)];
}

function ruleSegs(rules, t) {
  // a list whose later page did not arrive gives lower bounds, written «≥»
  const counts = rules ? ruleCounts(rules.rules, rulesComplete(rules)) : null;
  return h("ol", { class: "ans__segs apps-mode__segs", "aria-label": t("apps.mode.segs") },
    DECISIONS.map((decision) => h("li", { class: "apps-mode__seg" },
      h("b", null, counts ? `${counts.atLeast ? "≥ " : ""}${fmtInt(counts[decision], t.locale)}` : "—"),
      h("span", null, t(`apps.mode.seg.${decision}`, { n: counts ? counts[decision] : 0 })))));
}

function buildMode(ctx) {
  const { t, status, heartbeat, rules, nowUtcMs } = ctx;
  if (!status.fresh || !heartbeat) {
    const lastMode = heartbeat?.mode ?? rules?.mode ?? null;
    return h("article", { class: "ans ans--unknown s-unknown apps-mode", "aria-label": t("apps.mode.label") },
      h("header", { class: "ans__head" }, h("span", { class: "kicker" }, t("apps.mode.kicker")), h("span", { class: "ans__win" }, t("state.unknown"))),
      h("div", { class: "ans__main" },
        h("p", { class: "ans__num", "aria-hidden": "true" }, "?"),
        h("div", { class: "ans__text" },
          h("h2", { class: "ans__say" }, t("apps.mode.unknown.say")),
          h("p", { class: "ans__note" },
            lastMode ? t("apps.mode.unknown.last", { mode: modeWord(lastMode, t) }) : t("apps.mode.unknown.none"), " ",
            agedText(status, nowUtcMs, t)))),
      ruleSegs(rules, t));
  }
  const mode = heartbeat.mode;
  const known = t.has(`apps.mode.word.${mode}`);
  return h("article", { class: "ans ans--how on-cobalt apps-mode", "aria-label": t("apps.mode.label") },
    h("header", { class: "ans__head" },
      h("span", { class: "kicker" }, t("apps.mode.kicker")),
      // the policy version is an internal counter: it is named with the rules list's reply and in view 05's identifiers
      h("span", { class: "ans__win" }, t("overview.how.now"))),
    h("div", { class: "ans__main" },
      h("p", { class: "apps-mode__word" }, known ? t(`apps.mode.word.${mode}`) : h("span", { class: "tok" }, safeText(String(mode), { max: 32 }))),
      h("div", { class: "ans__text" },
        h("h2", { class: "ans__say" }, known ? t(`apps.mode.say.${mode}`) : t("apps.mode.say.unknown")),
        h("p", { class: "ans__note" }, known ? t(`apps.mode.note.${mode}`) : t("apps.mode.note.unknown")))),
    ruleSegs(rules, t));
}

// ---------------------------------------------------------------- program list

function riskNode(risk, t) {
  if (!risk || !Number.isFinite(risk.score)) return h("span", { class: "apps-risk is-none" }, t("apps.risk.none"));
  const rank = riskRank(risk.level);
  const word = t.has(`level.${risk.level}`) ? t(`level.${risk.level}`) : safeText(String(risk.level), { max: 24 });
  return h("span", { class: ["apps-risk", rank >= 1 ? "s-attention" : null, rank >= 2 ? "is-high" : null] },
    rank >= 1 ? mark("attention", { size: 14 }) : null,
    h("span", { class: "apps-risk__word" }, capitalize(word, t.locale)),
    h("span", { class: "apps-risk__score" }, t("apps.risk.score", { score: String(risk.score) })));
}

function familyLabel(family, t) {
  if (t.has(`apps.mx.fam.${family}`)) return t(`apps.mx.fam.${family}`);
  return t.has(`cap.short.${family}`) ? t(`cap.short.${family}`) : safeText(String(family), { max: 16 });
}

function matrixHead(families, t) {
  return h("div", { class: "apps-mx apps-mx--head" }, families.map((family) => {
    const group = h("div", { class: "apps-mx__fam" },
      h("span", { class: "apps-mx__famname" }, familyLabel(family.family, t)),
      family.columns.length > 1
        ? family.columns.map((column) => h("span", { class: "apps-mx__sub" },
          t.has(`apps.mx.col.${column.capability}`) ? t(`apps.mx.col.${column.capability}`) : ""))
        : null);
    setVar(group, "--n", family.columns.length);
    return group;
  }));
}

function matrixRow(row, families, ctx) {
  const { t, nowUtcMs } = ctx;
  const byCap = activityByCapability(row.summary);
  const labels = [];
  const groups = families.map((family) => {
    const group = h("div", { class: "apps-mx__fam" }, family.columns.map((column) => {
      const entry = byCap.get(column.capability) ?? null;
      const count = entry?.count ?? 0;
      const cap = capLabel(column.capability, t);
      let label = count > 0
        ? t("apps.mx.cell", { cap, n: count, time: fmtMoment(entry.last_utc_ms, nowUtcMs) })
        : t("apps.mx.cell.none", { cap });
      const here = row.rules.filter((rule) => rule.capability === column.capability);
      if (here.length > 0) label += ` ${here.map((rule) => t("apps.mx.cell.rule", { id: String(rule.id), decision: decisionWord(rule.decision, t) })).join(" ")}`;
      labels.push(label);
      const cell = h("span", { class: ["apps-cell", `apps-cell--${activityLevel(count)}`, here.length > 0 ? "has-rule" : null] },
        count > 0
          ? [h("b", null, compactCount(count, t.locale)), h("small", null, cellTime(entry.last_utc_ms, nowUtcMs))]
          : h("i", { class: "apps-cell__none" }, "·"));
      return hint(cell, label);
    }));
    setVar(group, "--n", family.columns.length);
    return group;
  });
  return h("div", { class: "apps-mx", role: "img", "aria-label": `${t("apps.mx.label")}: ${labels.join("; ")}` }, groups);
}

function appRow(row, ctx, index) {
  const { t, nowUtcMs, families, ui } = ctx;
  const summary = row.summary;
  const app = summary.app;
  const open = ui.open === row.key;
  const dosId = `apps-dos-${index}`;
  const running = Number.isSafeInteger(summary.running_instances) ? summary.running_instances : 0;
  const attentionLine = row.riskRank >= 2 || row.prompt;
  return h("li", { class: ["apps-row", `cat--${row.category}`, open ? "is-open" : null, attentionLine ? "s-attention" : null], dataset: { key: row.key } },
    h("div", { class: "apps-row__head" },
      h("time", { class: "apps-row__last" }, fmtMoment(summary.last_seen_utc_ms, nowUtcMs)),
      h("div", { class: "apps-row__id" },
        h("div", { class: "ident" },
          h("span", { class: "ident__tile", "aria-hidden": "true" }, icon(CATEGORY_ICON[row.category], { size: 20 })),
          h("div", { class: "ident__text" },
            h("div", { class: "ident__name" },
              identityHint(h("button", {
                class: "apps-row__name", type: "button", "aria-expanded": open ? "true" : "false", "aria-controls": open ? dosId : null,
                dataset: { focusKey: `app:${row.key}` }, on: { click: () => ctx.toggle(row.key) },
              }, extText(fileNameOf(app.path ?? row.key) || "?", { max: 40, t }), icon("chevron", { size: 14, class: "apps-row__chev" })), app, { t, users: summary.running_users })),
            h("div", { class: "ident__line" },
              signerMark(app, t),
              rowPath(app.path, t)),
            h("div", { class: "apps-row__where" },
              fingerprint(app, t), executionUser(app, t, summary.running_users))))),
      matrixRow(row, ctx.families, ctx),
      h("div", { class: "apps-row__side" },
        trustBadge(app, t),
        riskNode(summary.risk, t),
        h("span", { class: ["apps-row__inst", running > 0 ? "is-on" : null] }, icon("process", { size: 14 }),
          row.category === "driver"
            ? t(typeof app.component_running === "boolean" ? app.component_running ? "identity.driver.running" : "identity.driver.stopped" : "identity.driver.unknown")
            : running > 0 ? t("apps.row.running", { n: running }) : t("apps.row.stopped")),
        row.rules.length > 0 ? h("span", { class: "apps-row__rules" }, icon("rule", { size: 14 }), t("apps.row.rules", { n: row.rules.length })) : null,
        row.prompt ? h("span", { class: "apps-row__ask" }, t("apps.row.prompt")) : null)),
    open ? dossier(row, ctx, dosId) : null);
}

/**
 * The path, cut by the script (design-system «Чужие строки»): the start of the
 * path and the file name stay, the folders in between give way, and a name that
 * is too long itself is cut in its middle so the extension stays. Nothing is cut
 * by CSS: what does not fit wraps. The full path is the title.
 */
const ROW_PATH_MAX = 44;
function rowPath(path, t) {
  return extText(String(path ?? ""), { path: ROW_PATH_MAX, class: "ident__path", t, title: true });
}

function dossier(row, ctx, id) {
  const { t, nowUtcMs, heartbeat, status, dos } = ctx;
  const summary = row.summary;
  const app = summary.app;
  const signature = signatureWording(app);
  const kv = (label, ...value) => [h("dt", null, label), h("dd", null, ...value)];
  const note = (text) => h("span", { class: "kv__note" }, text);

  const who = h("section", { class: "apps-dos__part", "aria-labelledby": `${id}-who` },
    h("h3", { class: "kicker apps-dos__h", id: `${id}-who` }, t("apps.dos.who")),
    h("dl", { class: "kv apps-dos__kv" },
      kv(t("drawer.path"), extText(app.path ?? "", { t, class: "apps-dos__path" })),
      kv(t("drawer.pathclass"), pathClassWord(app.path_class, t),
        row.writable ? h("span", { class: "kv__warn" }, mark("attention", { size: 14 }), h("span", null, t("drawer.path.writable"))) : null),
      kv(t("drawer.signer"), signerMark(app, t, { max: 40 }), note(t(`drawer.signer.${signature.state}`))),
      kv(t("group.filter"), categoryBadge(appCategory(app), t)),
      kv(t("identity.run_as"), executionUser(app, t, summary.running_users)),
      kv(t("identity.md5"), fingerprint(app, t) ?? note(t("drawer.sha.none"))),
      kv(t("trust.label"), trustBadge(app, t)),
      kv(t("drawer.sha256"), app.sha256 ? h("span", { class: "tok tok--wrap apps-dos__sha" }, fmtHash(app.sha256)) : note(t("drawer.sha.none"))),
      kv(t("drawer.version"), app.file_version ? extText(app.file_version, { max: 40, t }) : note(t("drawer.version.none"))),
      app.package_family ? kv(t("drawer.package"), extText(app.package_family, { max: 80, t })) : null,
      app.service ? kv(t("drawer.service"), extText(app.service, { max: 80, t })) : null,
      kv(t("apps.dos.first"), fmtDateTime(summary.first_seen_utc_ms)),
      kv(t("apps.dos.last"), fmtDateTime(summary.last_seen_utc_ms))));

  const entries = [...activityByCapability(summary).values()].filter((entry) => entry.count > 0)
    .sort((a, b) => {
      const ia = CAPABILITIES.indexOf(a.capability);
      const ib = CAPABILITIES.indexOf(b.capability);
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib);
    });
  const did = h("section", { class: "apps-dos__part", "aria-labelledby": `${id}-did` },
    h("h3", { class: "kicker apps-dos__h", id: `${id}-did` }, t("apps.dos.did")),
    entries.length === 0
      ? h("p", { class: "apps-dos__text" }, t("apps.dos.did.none"))
      : h("div", { class: "apps-dos__tbl" }, table({
        label: t("apps.dos.did"), tight: true, rows: entries,
        columns: [
          { key: "cap", label: t("apps.dos.col.cap"), head: true, render: (entry) => h("span", { class: "apps-dos__cap" }, icon(CAPABILITY_ICON[entry.capability] ?? "info", { size: 14 }), capLabel(entry.capability, t)) },
          { key: "count", label: t("apps.dos.col.count"), num: true, render: (entry) => fmtInt(entry.count, t.locale) },
          { key: "last", label: t("apps.dos.col.last"), num: true, render: (entry) => fmtMoment(entry.last_utc_ms, nowUtcMs) },
          { key: "enf", label: t("apps.dos.col.enf"), className: "apps-dos__enf",
            render: (entry) => (status.fresh && heartbeat ? enfWord(enforcementOf(heartbeat, entry.capability), t) : h("span", { class: "apps-dos__unknown" }, t("apps.dos.enf.unknown"))) },
        ],
      })),
    h("p", { class: "apps-dos__text" }, t("apps.dos.did.note")));

  const rules = sortRules(row.rules);
  const ruleList = h("section", { class: "apps-dos__part", "aria-labelledby": `${id}-rules` },
    h("h3", { class: "kicker apps-dos__h", id: `${id}-rules` }, t("apps.dos.rules")),
    rules.length === 0
      ? h("p", { class: "apps-dos__text" }, t("apps.dos.rules.none", { mode: modeWord(ctx.rulesReply?.mode ?? heartbeat?.mode, t) }))
      : h("ul", { class: "apps-dos__rules" }, rules.map((rule) => h("li", null,
        h("button", { class: "more", type: "button", dataset: { focusKey: `dos-rule:${rule.id}` }, on: { click: () => ctx.goRule(rule.id) } },
          t("apps.dos.rule", { id: String(rule.id), cap: capLabel(rule.capability, t), decision: decisionWord(rule.decision, t) }), icon("arrow", { size: 14 }))))));

  let recent;
  if (dos.key !== row.key || dos.load === "idle" || dos.load === "loading") recent = h("p", { class: "apps-dos__text", role: "status" }, t("apps.dos.recent.loading"));
  else if (dos.load === "failed") recent = h("p", { class: "apps-dos__text" }, t("apps.dos.recent.failed"));
  else if (dos.records.length === 0) recent = h("p", { class: "apps-dos__text" }, t("apps.dos.recent.none"));
  else {
    recent = h("ol", { class: "apps-recs" }, dos.records.map((record) => {
      const described = ctx.describe(record);
      const say = h("button", {
        class: "apps-rec__say", type: "button", "aria-haspopup": "dialog",
        dataset: { focusKey: `rec:${record.seq}` }, on: { click: () => ctx.openRecord(record.seq) },
      });
      say.append(identityParts(described.sentence, { record, t, focusTarget: say }));
      return h("li", { class: ["apps-rec", `s-${described.state}`] },
        h("time", { class: "apps-rec__time" }, fmtMoment(record.at?.utc_ms, nowUtcMs)),
        mark(described.state, { size: 14 }),
        say);
    }));
  }
  const records = h("section", { class: "apps-dos__part apps-dos__part--wide", "aria-labelledby": `${id}-recs` },
    h("h3", { class: "kicker apps-dos__h", id: `${id}-recs` }, t("apps.dos.recent")),
    recent,
    h("p", { class: "apps-dos__foot" },
      h("a", { class: "more", href: historyHash({ app: row.key }), dataset: { focusKey: `dos-history:${row.key}` } }, t("apps.dos.history"), icon("arrow", { size: 14 }))));

  return h("div", { class: "apps-dos", id, role: "region", "aria-label": t("apps.dos.label", { name: row.name }) },
    h("div", { class: "apps-dos__grid" }, who, h("div", { class: "apps-dos__col" }, did, ruleList)),
    records);
}

// ---------------------------------------------------------------- rules

function bindingNode(rule, binding, appOf, t) {
  const writable = appOf ? pathClassUserWritable(appOf.path_class) : false;
  // What each kind of binding means is said once, in the key above the list (rulesLegend);
  // a card shows only what is particular to its rule: the hash, the signer, a warning.
  const notes = [];
  if (binding.kind === "path_sha") {
    notes.push(h("span", { class: "kv__note" },
      hint(h("span", { class: "tok apps-rule__sha", tabindex: "0" }, shortHash(binding.sha256)), fmtHash(binding.sha256))));
  } else if (binding.kind === "path_signer") {
    notes.push(h("span", { class: "kv__note" }, parts(t.parts("apps.bind.path_signer.note", { signer: ext(binding.signer) }), { t })));
  } else if (writable && rule.decision !== "deny") {
    // A path-only permission in a folder any program can write to: the replaced file inherits it.
    notes.push(h("span", { class: "kv__warn" }, mark("attention", { size: 14 }), h("span", null, t("apps.bind.path.writable"))));
  }
  if (binding.alsoSigner) notes.push(h("span", { class: "kv__note" }, parts(t.parts("apps.bind.also_signer", { signer: ext(binding.signer) }), { t })));
  if (binding.service) notes.push(h("span", { class: "kv__note" }, parts(t.parts("apps.bind.service", { service: ext(binding.service) }), { t })));
  return [
    h("span", { class: "apps-bind" },
      h("span", { class: ["apps-bind__meter", `is-${binding.strength}`], role: "img", "aria-label": t("apps.bind.meter", { n: binding.strength }) },
        [1, 2, 3].map((step) => h("i", { class: step <= binding.strength ? "is-on" : null }))),
      h("b", null, t(`apps.bind.${binding.kind}`))),
    notes,
  ];
}

function termNode(rule, term, t, nowUtcMs) {
  if (term.kind === "until") {
    return [
      h("b", null, t("apps.term.until", { time: fmtMoment(term.untilUtcMs, nowUtcMs) })),
      term.over
        ? h("span", { class: "kv__note apps-rule__over" }, t("apps.term.over"))
        : h("span", { class: "kv__note apps-rule__left", dataset: { until: term.untilUtcMs } }, t("apps.term.left", { left: fmtCountdown(term.leftMs) })),
    ];
  }
  if (term.kind === "until_reboot") {
    return [h("b", null, t("apps.term.until_reboot")), term.over ? h("span", { class: "kv__note apps-rule__over" }, t("apps.term.over")) : null];
  }
  return [h("b", null, t("apps.term.forever"))];
}

/**
 * The key above the rules: what a binding, a term, an author and an origin
 * mean, said once instead of under every rule.
 */
function rulesLegend(t) {
  const entry = (term, text) => h("div", { class: "apps-key__item" }, h("dt", null, term), h("dd", null, text));
  const group = (label, ...entries) => h("div", { class: "apps-key__group" }, h("h3", { class: "kicker apps-key__h" }, label), h("dl", null, ...entries));
  return h("details", { class: "apps-key compact-details" },
    h("summary", null, icon("rule", { size: 16 }), t("apps.key.label")),
    group(t("apps.bind.label"),
      entry(h("span", { class: "apps-bind" }, h("span", { class: "apps-bind__meter is-3", "aria-hidden": "true" }, [1, 2, 3].map(() => h("i", { class: "is-on" }))), t("apps.bind.path_sha")), t("apps.bind.path_sha.note")),
      entry(h("span", { class: "apps-bind" }, h("span", { class: "apps-bind__meter is-2", "aria-hidden": "true" }, [1, 2, 3].map((step) => h("i", { class: step <= 2 ? "is-on" : null }))), t("apps.bind.path_signer")), t("apps.key.path_signer")),
      entry(h("span", { class: "apps-bind" }, h("span", { class: "apps-bind__meter is-1", "aria-hidden": "true" }, [1, 2, 3].map((step) => h("i", { class: step <= 1 ? "is-on" : null }))), t("apps.bind.path")), t("apps.bind.path.note"))),
    group(t("apps.key.more"),
      entry(t("apps.term.until_reboot"), t("apps.term.until_reboot.note")),
      entry(t("apps.term.forever"), t("apps.term.forever.note")),
      entry(t("apps.key.reach"), t("apps.key.reach.note")),
      entry(t("apps.key.by"), t("apps.key.by.note")),
      entry(t("apps.key.origin"), t("apps.key.origin.note"))));
}

function ruleCard(rule, ctx) {
  const { t, nowUtcMs, heartbeat, status, rulesReply, ui } = ctx;
  const enforcement = status.fresh && heartbeat ? enforcementOf(heartbeat, rule.capability) : null;
  const effect = ruleEffect(rule, enforcement);
  const binding = bindingOf(rule);
  const term = termState(rule.term, nowUtcMs, heartbeat?.boot ?? null);
  const gate = revokeGate(rule, rulesReply.mode);
  const appOf = appOfRule(rule, ctx.appsReply?.apps);
  const rawName = fileNameOf(appOf?.path ?? rule.subject?.app ?? "");
  const name = safeText(rawName, { max: 512 });
  const by = rule.created_by ?? {};
  // whose processes the rule binds (model v5); another account is never named by its SID
  const reach = ruleReach(rule);
  const byOther = isAnotherUser(by);
  const byWord = t(`apps.by.${byOther ? "other." : ""}${by.elevated ? "admin" : "user"}`, { session: String(by.session ?? "?") });
  const decision = DECISIONS.includes(rule.decision) ? rule.decision : "unknown";
  const fact = (label, ...value) => h("div", { class: "apps-fact" }, h("dt", null, label), h("dd", null, ...value));

  const effectMark = effect.state === "prevented" ? mark("prevented", { size: 16 })
    : effect.state === "unknown" ? mark("unknown", { size: 16 }) : icon("info", { size: 16 });

  // what the person can do with the rule
  let act;
  const notice = ui.notice?.rule === rule.id ? h("p", { class: "apps-rule__notice", role: "status" }, icon("info", { size: 16 }), h("span", null, ui.notice.text)) : null;
  if (!gate.offered) {
    act = h("p", { class: "apps-rule__gate" }, icon("shield", { size: 16 }), h("span", null, t("apps.revoke.strict")));
  } else if (ui.confirm === rule.id) {
    const busy = ui.busy === rule.id;
    act = h("div", { class: "apps-confirm", role: "group", "aria-labelledby": `apps-confirm-${rule.id}` },
      h("p", { class: "apps-confirm__title", id: `apps-confirm-${rule.id}` }, t("apps.revoke.confirm.title", { id: String(rule.id) })),
      h("p", { class: "apps-confirm__text" }, t(`apps.revoke.confirm.${decision === "unknown" ? "ask" : decision}`, { mode: modeWord(rulesReply.mode, t) })),
      h("div", { class: "apps-confirm__btns" },
        h("button", {
          class: "btn btn--primary btn--sm", type: "button", disabled: busy || !ctx.canRevoke,
          dataset: { focusKey: `revoke-yes:${rule.id}` }, on: { click: () => ctx.revoke(rule) },
        }, busy ? t("apps.revoke.sending") : t("apps.revoke.yes")),
        h("button", {
          class: "btn btn--sm", type: "button", disabled: busy,
          dataset: { focusKey: `revoke-no:${rule.id}` }, on: { click: () => ctx.cancel(rule.id) },
        }, t("apps.revoke.no"))));
    act.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !busy) {
        event.stopPropagation();
        ctx.cancel(rule.id);
      }
    });
  } else {
    act = h("div", { class: "apps-rule__btns" },
      h("button", {
        class: "btn btn--sm apps-rule__revoke", type: "button", disabled: !ctx.canRevoke,
        "aria-describedby": ctx.canRevoke ? null : "apps-rules-offline",
        dataset: { focusKey: `revoke:${rule.id}` }, on: { click: () => ctx.ask(rule.id) },
      }, t("apps.revoke")),
      h("span", { class: "apps-rule__future" }, t(gate.weakening ? "apps.revoke.note.weakening" : "apps.revoke.note.tightening")),
      revokeNeedsAdmin(rule) ? h("span", { class: "apps-rule__future apps-rule__admin" }, icon("shield", { size: 14 }), t("apps.revoke.note.admin")) : null);
  }

  return h("li", { class: ["apps-rule", `apps-rule--${decision}`, `cat--${appCategory(ruleIdentity(rule, ctx.appsReply?.apps))}`], id: `apps-rule-${rule.id}`, tabindex: "-1", "aria-labelledby": `apps-rule-${rule.id}-t` },
    h("div", { class: "apps-rule__n" }, h("span", { class: "kicker" }, t("apps.rule.kind")), h("b", null, String(rule.id))),
    h("div", { class: "apps-rule__body" },
      h("header", { class: "apps-rule__head" },
        h("h3", { class: "apps-rule__title", id: `apps-rule-${rule.id}-t` },
          h("span", { class: ["apps-dec", `apps-dec--${decision}`] }, t(`apps.rule.decision.${decision}`)),
          h("span", { class: "apps-rule__cap" }, icon(CAPABILITY_ICON[rule.capability] ?? "info", { size: 16 }), capLabel(rule.capability, t)),
          h("span", { class: "sr" }, t("apps.rule.sr", { id: String(rule.id) }))),
        h("span", { class: "apps-rule__at" }, fmtDateTime(rule.created_utc_ms))),
      h("div", { class: "apps-rule__who" },
        h("span", { class: "ident__tile", "aria-hidden": "true" }, icon(CATEGORY_ICON[appCategory(ruleIdentity(rule, ctx.appsReply?.apps))], { size: 20 })),
        h("div", { class: "apps-rule__app" },
          identityHint(h("span", { class: "apps-rule__name" }, extText(rawName || "?", { max: 48, t })), appOf ?? { path: rule.subject?.app }, { t }),
          appOf ? signerMark(appOf, t) : null,
          appOf ? h("div", { class: "ident__meta" }, fingerprint(appOf, t), executionUser(appOf, t)) : null,
          extText(appOf?.path ?? rule.subject?.app ?? "", { path: 64, class: "apps-rule__path", t }))),
      h("p", { class: ["apps-rule__effect", effect.state ? `s-${effect.state}` : null, effect.blocks ? "is-blocks" : null] },
        effectMark, h("span", null, t(`apps.effect.${effect.key}`))),
      h("div", { class: "apps-rule__summary" },
        h("span", null, icon("clock", { size: 14 }), termNode(rule, term, t, nowUtcMs)),
        h("span", null, icon("user", { size: 14 }), t(`scope.${reach}`))),
      h("details", { class: "compact-details apps-rule__details" },
        h("summary", null, icon("rule", { size: 14 }), t("details")),
        h("dl", { class: "apps-rule__facts" },
        fact(t("apps.bind.label"), bindingNode(rule, binding, appOf, t)),
        fact(t("apps.term.label"), termNode(rule, term, t, nowUtcMs)),
        fact(t("apps.reach.label"), h("b", { class: ["apps-rule__reach", `is-${reach}`] }, icon("user", { size: 14 }), t(`scope.${reach}`))),
        fact(t("apps.by.label"),
          byOther
            ? h("b", { class: "apps-rule__by" }, byWord)
            : hint(h("b", { class: "apps-rule__by", tabindex: "0" }, byWord),
              t("apps.by.sid", { sid: safeText(String(by.sid ?? "?"), { max: 200 }) }))),
        fact(t("apps.origin.label"),
          Number.isSafeInteger(rule.origin_seq)
            ? h("button", {
              class: "more apps-rule__origin", type: "button", "aria-haspopup": "dialog",
              dataset: { focusKey: `origin:${rule.id}` }, on: { click: () => ctx.openOrigin(rule.origin_seq) },
            }, t("apps.origin.seq", { seq: String(rule.origin_seq) }), icon("arrow", { size: 14 }))
            : h("b", null, t("apps.origin.none"))))),
      typeof rule.note === "string" && rule.note !== ""
        ? h("p", { class: "apps-rule__note" }, h("span", { class: "kicker" }, t("apps.note.label")), extText(rule.note, { max: 300, t }))
        : null,
      h("div", { class: "apps-rule__act" }, act, notice)));
}

// ---------------------------------------------------------------- the view

/**
 * @param {HTMLElement} container
 * @param {{ store: object, client: object, openRecord: (seq: number, count: number) => void }} app
 */
export function createApps(container, app) {
  const ui = {
    tab: new URLSearchParams(location.hash.split("?")[1] ?? "").get("tab") === "rules" ? "rules" : "programs", page: 0,
    query: "", scope: "all", category: "all", ruleCategory: "all", sort: "attention", open: parseAppsHash(location.hash).app,
    confirm: null, busy: null, notice: null, scrollPending: true, focusAfter: null,
  };
  const load = { apps: "idle", appsAt: null, appsMono: -Infinity, rules: "idle", rulesAt: null, rulesFor: null, rulesMissing: null, epoch: 0 };
  const dos = { key: null, load: "idle", records: [], epoch: 0 };
  const ids = new WeakMap();
  let nextId = 1;
  const idOf = (object) => {
    if (!object) return 0;
    if (!ids.has(object)) ids.set(object, nextId++);
    return ids.get(object);
  };
  let built = null;
  let last = null;
  let alive = true;
  let memo = { key: null, rows: null };
  let described = { locale: null, records: null, map: new Map(), resolver: null };

  function rerender() {
    if (alive && last) update({ ...last, state: app.store.getState(), nowUtcMs: clock.now() });
  }

  // A link inside this view (#/apps?app=…) does not change the route: the router leaves it to the view.
  function onHash() {
    if (!/^#\/apps(\?|$)/.test(location.hash)) return;
    const next = parseAppsHash(location.hash).app;
    const tab = new URLSearchParams(location.hash.split("?")[1] ?? "").get("tab") === "rules" ? "rules" : "programs";
    if (next === ui.open && tab === ui.tab) return;
    ui.tab = tab;
    if (next !== null && next !== ui.open) {
      ui.query = "";
      ui.scope = "all";
      ui.category = "all";
      if (built) built.tools.__signature = null;
      const index = memo.model?.rows.findIndex((row) => row.summary.app.key === next) ?? -1;
      if (index >= 0) ui.page = Math.floor(index / 50);
    }
    ui.open = next;
    ui.scrollPending = true;
    rerender();
  }
  window.addEventListener("hashchange", onHash);

  function requestApps(force) {
    const state = app.store.getState();
    if (state.link.state !== "connected" || load.apps === "loading") return;
    const mono = clock.mono();
    if (!force && load.apps !== "idle" && mono - load.appsMono < APPS_REFRESH_MS) return;
    load.apps = "loading";
    load.appsMono = mono;
    const epoch = load.epoch;
    app.client.request({ type: "get_apps" }).then(() => {
      if (epoch !== load.epoch) return;
      load.apps = "done";
      load.appsAt = clock.now();
    }, () => {
      if (epoch === load.epoch) load.apps = "failed";
    }).finally(rerender);
  }

  /**
   * Reads every rule: get_rules is paged (ipc.rs GetRules: ascending ids after
   * `after`, at most 500 per reply, `more` while rules remain). The store
   * appends a continuation page of the same policy version; when the policy
   * changes between pages the reading starts over, so the list is never a mix
   * of two versions.
   */
  async function requestRules() {
    const state = app.store.getState();
    if (state.link.state !== "connected" || load.rules === "loading") return;
    load.rules = "loading";
    const epoch = load.epoch;
    // pages of the current reading that arrived: when a later one fails, the view names the missing page
    let pages = 0;
    try {
      let after = null;
      let version = null;
      let complete = false;
      for (let page = 0; page < MAX_RULE_PAGES && !complete; page += 1) {
        app.store.dispatch({ type: "rules/expect", after });
        const reply = await app.client.request({ type: "get_rules", after, limit: MAX_RULES_PER_REPLY });
        if (epoch !== load.epoch) return;
        if (version !== null && reply.policy_version !== version) {
          after = null;
          version = null;
          pages = 0;
          continue;
        }
        version = reply.policy_version;
        pages += 1;
        if (!reply.more || reply.rules.length === 0) complete = true;
        else after = reply.rules[reply.rules.length - 1].id;
      }
      if (!complete) throw new Error("too many rule pages");
      load.rules = "done";
      load.rulesAt = clock.now();
      load.rulesMissing = null;
    } catch {
      if (epoch === load.epoch) {
        load.rules = "failed";
        load.rulesMissing = pages + 1;
      }
    } finally {
      rerender();
    }
  }

  function requestDossier(key) {
    dos.key = key;
    dos.records = [];
    const state = app.store.getState();
    if (state.link.state !== "connected") {
      // No link: what the page already holds about the program, newest first.
      dos.records = state.records.filter((record) => record.body?.type === "observation" && record.body.app?.key === key).slice(0, DOSSIER_LIMIT);
      dos.load = "done";
      return;
    }
    dos.load = "loading";
    const epoch = ++dos.epoch;
    app.client.request({ type: "get_events", before_seq: null, limit: DOSSIER_LIMIT, filter: { capability: null, app: key, min_level: null } })
      .then((reply) => {
        if (epoch !== dos.epoch) return;
        dos.records = Array.isArray(reply.records) ? reply.records : [];
        dos.load = "done";
      }, () => {
        if (epoch === dos.epoch) dos.load = "failed";
      }).finally(rerender);
  }

  function toggle(key) {
    ui.open = ui.open === key ? null : key;
    history.replaceState(null, "", appsHash(ui.open));
    if (ui.open !== null) requestDossier(ui.open);
    rerender();
  }

  function goRule(id) {
    ui.tab = "rules";
    ui.ruleCategory = "all";
    history.replaceState(null, "", "#/apps?tab=rules");
    rerender();
    const card = container.querySelector(`#apps-rule-${CSS.escape(String(id))}`);
    if (!card) return;
    card.scrollIntoView({ block: "start", behavior: "auto" });
    card.focus({ preventScroll: true });
  }

  function openOrigin(seq) {
    const state = app.store.getState();
    if (recordBySeq(state, seq)) {
      app.openRecord(seq, 1);
      return;
    }
    // Not among the loaded records: ask the journal for exactly that one.
    app.client.request({ type: "get_events", before_seq: seq + 1, limit: 1, filter: { capability: null, app: null, min_level: null } })
      .then((reply) => {
        if (reply.records?.[0]?.seq === seq) app.openRecord(seq, 1);
        else toast(last.t("apps.origin.missing", { seq: String(seq) }), { state: "unknown" });
      }, () => toast(last.t("apps.origin.failed", { seq: String(seq) }), { state: "unknown" }));
  }

  function ask(id) {
    ui.confirm = id;
    ui.notice = null;
    ui.focusAfter = `revoke-no:${id}`;
    rerender();
    enterMotion(container.querySelector(".apps-confirm"), "dialog");
  }

  function cancel(id) {
    if (ui.confirm === id) ui.confirm = null;
    ui.focusAfter = `revoke:${id}`;
    rerender();
  }

  function refused(rule, code) {
    const t = last.t;
    const outcome = revokeOutcome(code, rule);
    const text = t(outcome.key, { code: safeText(String(code), { max: 48 }) });
    ui.notice = { rule: rule.id, text };
    // stale_policy: the rules are asked for again and the person is asked again.
    // The buttons were disabled while the request ran, so focus is placed explicitly.
    if (code !== "stale_policy") ui.confirm = null;
    ui.focusAfter = code === "stale_policy" ? `revoke-no:${rule.id}` : `revoke:${rule.id}`;
    announce(text);
    if (outcome.reload) requestRules();
  }

  function revoke(rule) {
    const t = last.t;
    const rules = app.store.getState().data.rules;
    if (!rules || ui.busy !== null) return;
    ui.busy = rule.id;
    ui.notice = null;
    rerender();
    app.client.request({ type: "revoke_rule", rule: rule.id, policy_version: rules.policy_version }).then((result) => {
      if (result.error) {
        refused(rule, String(result.error.code));
        return;
      }
      ui.confirm = null;
      ui.focusAfter = "apps-rules-title";
      // DecisionResult.scope (model v5): whose processes the removed rule bound
      const reach = revokedReach(result.scope, rule);
      toast(reach ? t("apps.revoke.done.scope", { id: String(rule.id), scope: t(`scope.${reach}`) }) : t("apps.revoke.done", { id: String(rule.id) }), { state: "live" });
      requestRules();
      requestApps(true);
    }, (error) => refused(rule, error?.code ?? "unknown")).finally(() => {
      ui.busy = null;
      rerender();
    });
  }

  function build(t) {
    const whatSlot = h("div", { class: "ov__slot" });
    const modeSlot = h("div", { class: "ov__slot" });
    const canSlot = h("section", { class: "srcs apps__can", "aria-labelledby": "apps-can-title" });
    const listAside = h("div", { class: "block__aside apps__aside" });
    const tools = h("div", { class: "apps-tools" });
    const groups = h("div");
    const countLive = h("p", { class: "sr", role: "status" });
    const listBody = h("div", { class: "apps-wrap" });
    const listNote = h("div", { class: "apps-note" });
    const rulesAside = h("div", { class: "block__aside apps__aside" });
    const rulesBody = h("div", { class: "apps-rules" });
    const tabs = h("div", { class: "apps-tabs" });
    mount(container,
      h("h1", { class: "sr" }, t("apps.title")),
      h("div", { class: "ov__top apps__top" }, whatSlot, modeSlot, canSlot),
      tabs,
      h("div", { class: "apps__main" },
        h("section", { class: "block ov__block", "aria-labelledby": "apps-list-title" },
          h("header", { class: "block__head" },
            h("span", { class: "kicker block__tag" }, t("apps.list.tag")),
            h("h2", { class: "block__title", id: "apps-list-title" }, t("apps.list.title"),
              h("span", { class: "block__sub" }, t("apps.list.sub"))),
            listAside),
          tools, groups, countLive, listBody, listNote),
        h("section", { class: "block ov__block", "aria-labelledby": "apps-rules-title" },
          h("header", { class: "block__head" },
            h("span", { class: "kicker block__tag" }, t("apps.rules.tag")),
            h("h2", { class: "block__title", id: "apps-rules-title", tabindex: "-1", dataset: { focusKey: "apps-rules-title" } }, t("apps.rules.title"),
              h("span", { class: "block__sub" }, t("apps.rules.sub"))),
            rulesAside),
          rulesBody)));
    built = { locale: t.locale, whatSlot, modeSlot, canSlot, listAside, tools, groups, countLive, listBody, listNote, rulesAside, rulesBody, tabs,
      programsPanel: container.querySelector('[aria-labelledby="apps-list-title"]'), rulesPanel: container.querySelector('[aria-labelledby="apps-rules-title"]') };
  }

  function describe(record, t) {
    const state = app.store.getState();
    if (described.locale !== t.locale || described.records !== state.records) {
      described = { locale: t.locale, records: state.records, map: described.locale === t.locale ? described.map : new Map(), resolver: processNameResolver(state.records) };
    }
    let out = described.map.get(record.seq);
    if (!out) {
      out = describeRecord(record, t, { nowUtcMs: last.nowUtcMs, processName: described.resolver });
      described.map.set(record.seq, out);
    }
    return out;
  }

  /**
   * @param {{ state: object, status: import("../store.js").Status, nowUtcMs: number, t: Function }} props
   */
  function update(props) {
    last = props;
    const { state, status, nowUtcMs, t } = props;
    if (!built || built.locale !== t.locale) build(t);
    renderIfChanged(built.tabs, `${t.locale}|${ui.tab}`, () => segmented({
      label: t("apps.tabs"), value: ui.tab, focusKey: "apps-tab",
      options: [{ value: "programs", label: t("apps.tab.programs"), icon: "process" }, { value: "rules", label: t("apps.tab.rules"), icon: "rule" }],
      onChange: (value) => {
        ui.tab = value;
        history.replaceState(null, "", value === "rules" ? "#/apps?tab=rules" : appsHash(ui.open));
        rerender();
      },
    }));
    built.programsPanel.hidden = ui.tab !== "programs";
    built.rulesPanel.hidden = ui.tab !== "rules";
    const heartbeat = state.heartbeat;

    // ---- data: the program list, the rules (again whenever the policy version moved on), the dossier
    if (state.link.state === "connected") {
      if (state.data.apps === null && load.apps === "done") load.apps = "idle";
      requestApps(false);
      const version = currentPolicyVersion(state);
      if (state.data.rules === null && load.rules === "done") load.rules = "idle";
      if (load.rules === "idle") requestRules();
      else if (state.data.rules && load.rules !== "loading" && version > state.data.rules.policy_version && load.rulesFor !== version) {
        load.rulesFor = version;
        requestRules();
      }
      if (ui.open !== null && dos.key !== ui.open) requestDossier(ui.open);
    } else if (ui.open !== null && dos.key !== ui.open) requestDossier(ui.open);

    const appsReply = state.data.apps;
    const rulesReply = state.data.rules;
    const promptKeys = new Set(state.prompts.filter((entry) => entry.phase === "idle" || entry.phase === "sending").map((entry) => entry.prompt.app?.key).filter(Boolean));
    const promptSig = [...promptKeys].sort().join(",");
    const rowsKey = [idOf(appsReply), idOf(rulesReply), ui.query, ui.scope, ui.category, ui.sort, promptSig, t.locale].join("|");
    if (memo.key !== rowsKey) {
      memo = {
        key: rowsKey,
        model: appRows({ apps: appsReply?.apps ?? [], rules: rulesReply?.rules ?? [], promptKeys, query: ui.query, scope: ui.scope, category: ui.category, sort: ui.sort, locale: t.locale }),
      };
      const opened = memo.model.rows.findIndex((row) => row.summary.app.key === ui.open);
      ui.page = opened >= 0 ? Math.floor(opened / 50) : 0;
    }
    const model = memo.model;
    const ageKey = status.fresh ? "" : typeof status.ageMs === "number" ? fmtAge(status.ageMs, t) : "-";
    const minute = Math.floor(nowUtcMs / 60_000);

    // ---- top band
    renderIfChanged(built.whatSlot, [t.locale, status.mode, ageKey, idOf(appsReply), model.counts.all, model.counts.attention, promptKeys.size, load.apps, load.appsAt].join("|"),
      () => buildWhat({ t, status, nowUtcMs, appsReply, counts: model.counts, prompts: promptKeys.size, load }));
    renderIfChanged(built.modeSlot, [t.locale, status.mode, ageKey, heartbeat?.mode, heartbeat?.policy_version, idOf(rulesReply)].join("|"),
      () => buildMode({ t, status, heartbeat, rules: rulesReply, nowUtcMs }));
    const canKey = heartbeat ? CAPABILITIES.map((capability) => enforcementOf(heartbeat, capability)).join(",") : "-";
    renderIfChanged(built.canSlot, [t.locale, status.mode, ageKey, canKey].join("|"), () => buildCan({ t, status, heartbeat, nowUtcMs }));

    // ---- program list
    renderIfChanged(built.listAside, [t.locale, load.apps, load.appsAt, state.link.state].join("|"), () => [
      load.appsAt !== null ? h("span", { class: "apps__stamp" }, t("apps.list.at", { time: fmtClock(load.appsAt) })) : null,
      h("button", {
        class: "btn btn--quiet btn--sm", type: "button", dataset: { focusKey: "apps-refresh" },
        disabled: state.link.state !== "connected" || load.apps === "loading", on: { click: () => requestApps(true) },
      }, t(load.apps === "loading" ? "apps.list.asking" : "apps.list.refresh")),
    ]);
    renderIfChanged(built.tools, [t.locale, model.counts.all, model.counts.rules, model.counts.attention, ui.scope, ui.sort, appsReply ? 1 : 0].join("|"), () => {
      if (!appsReply || model.total === 0) return null;
      const input = h("input", {
        class: "apps-find__input", type: "search", value: ui.query, autocomplete: "off", spellcheck: "false",
        placeholder: t("apps.find.placeholder"), dataset: { focusKey: "apps-find" },
      });
      input.addEventListener("input", () => {
        ui.query = input.value;
        rerender();
      });
      const sort = h("select", { class: "apps-select", dataset: { focusKey: "apps-sort" } },
        ["attention", "recent", "name"].map((value) => h("option", { value, selected: value === ui.sort }, t(`apps.sort.${value}`))));
      sort.addEventListener("change", () => {
        ui.sort = sort.value;
        rerender();
      });
      return [
        h("label", { class: "apps-field apps-field--find" },
          h("span", { class: "kicker apps-field__label" }, t("apps.find.label")),
          h("span", { class: "apps-field__box" }, icon("scope", { size: 14 }), input)),
        // the order sits next to the search: on a narrow window these two share a line, the scope takes the next
        h("label", { class: "apps-field" },
          h("span", { class: "kicker apps-field__label" }, t("apps.sort.label")),
          h("span", { class: "apps-field__box" }, sort, icon("chevron", { size: 14, class: "apps-field__chev" }))),
        h("div", { class: "apps-field", role: "group", "aria-labelledby": "apps-scope-label" },
          h("span", { class: "kicker apps-field__label", id: "apps-scope-label" }, t("apps.scope.label")),
          segmented({
            label: t("apps.scope.label"), value: ui.scope, focusKey: "apps-scope",
            options: [
              { value: "all", label: t("apps.scope.all", { n: model.counts.all }) },
              { value: "rules", label: t("apps.scope.rules", { n: model.counts.rules }) },
              { value: "attention", label: t("apps.scope.attention", { n: model.counts.attention }) },
            ],
            onChange: (value) => {
              ui.scope = value;
              rerender();
            },
          })),
      ];
    });
    renderIfChanged(built.groups, rowsKey, () => appsReply && model.total > 0
      ? categoryFilter({ value: ui.category, counts: model.categories, t, id: "apps-group", onChange: (value) => { ui.category = value; rerender(); } }) : null);
    // Apps.total (ipc.rs): the programs the service knows; the reply carries the first of them and may be cut
    const knownTotal = appsReply && Number.isInteger(appsReply.total) ? appsReply.total : null;
    const cut = knownTotal !== null && knownTotal > (appsReply.apps?.length ?? 0);
    const countText = appsReply && model.total > 0 ? t("apps.list.count", { shown: model.rows.length, n: cut ? knownTotal : model.total }) : "";
    if (built.countLive.textContent !== countText) built.countLive.textContent = countText;

    const { columns, unobserved } = matrixColumns(appsReply?.apps ?? [], heartbeat);
    const families = matrixFamilies(columns);
    const dosKey = ui.open === null ? "-" : `${dos.key}:${dos.load}:${dos.records.map((record) => record.seq).join(",")}`;
    const page = pageWindow(model.rows.length, ui.page, 50);
    const listKey = [rowsKey, page.page, minute, status.mode, ageKey, load.apps, ui.open, dosKey, columns.map((column) => column.capability).join(","), heartbeat?.policy_version].join("|");
    const rebuilt = renderIfChanged(built.listBody, listKey, () => {
      if (!appsReply) {
        if (load.apps === "failed") return emptyState(t("apps.list.failed.title"), t("apps.list.failed.text"));
        if (state.link.state !== "connected") return emptyState(t("apps.list.offline.title"), t("apps.list.offline.text"));
        return loadingState(t("apps.list.loading"));
      }
      if (model.total === 0) return emptyState(t("apps.list.none.title"), t("apps.list.none.text"));
      const old = !status.fresh
        ? h("p", { class: "apps-old s-unknown" }, mark("unknown", { size: 16 }), h("span", null,
          load.appsAt !== null ? t("apps.list.old", { time: fmtClock(load.appsAt) }) : t("apps.list.old.notime"), " ", agedText(status, nowUtcMs, t)))
        : null;
      if (model.rows.length === 0) {
        return [old, h("div", { class: "empty" },
          h("p", { class: "empty__title" }, t("apps.list.nomatch.title")),
          h("p", { class: "empty__text" }, t("apps.list.nomatch.text")),
          h("button", {
            class: "btn btn--sm", type: "button", dataset: { focusKey: "apps-reset" },
            on: { click: () => { ui.query = ""; ui.scope = "all"; ui.category = "all"; built.tools.__signature = null; rerender(); } },
          }, t("apps.list.reset")))];
      }
      const ctx = {
        t, nowUtcMs, families, ui, heartbeat, status, dos, rulesReply,
        toggle, goRule, openRecord: (seq) => app.openRecord(seq, 1), describe: (record) => describe(record, t),
      };
      const list = h("ol", { class: "apps-list", "aria-labelledby": "apps-list-title" }, grouped(model.rows.slice(page.start, page.end), (row) => row.summary.app).map((group) => h("li", { class: ["app-group", `cat--${group.category}`] },
        h("h3", { class: "app-group__title" }, categoryBadge(group.category, t, group.items.length)),
        h("ol", null, group.items.map((row) => appRow(row, ctx, model.rows.indexOf(row)))))));
      const turnPage = (value) => {
        const direction = value > page.page ? "next" : "previous";
        ui.page = value;
        rerender();
        built.listBody.scrollIntoView({ block: "start", behavior: "auto" });
        const target = built.listBody.querySelector(`[data-focus-key="apps-page:${direction}"]:not(:disabled)`)
          ?? built.listBody.querySelector('.pager button:not(:disabled)');
        target?.focus({ preventScroll: true });
      };
      return [
        old,
        pager(page, t, turnPage, "apps-page"),
        h("div", { class: "apps-hrow", "aria-hidden": "true" },
          h("span", { class: "kicker apps-hrow__last" }, t("apps.mx.last")),
          h("span", { class: "kicker apps-hrow__app" }, t("apps.mx.app")),
          matrixHead(families, t),
          h("span", { class: "kicker apps-hrow__side" }, t("apps.mx.risk"))),
        list,
        pager(page, t, turnPage, "apps-page-bottom"),
        cut ? h("p", { class: "apps-cut" }, icon("info", { size: 14 }),
          h("span", null, t("apps.list.cut", { shown: appsReply.apps.length, n: knownTotal }))) : null,
      ];
    });
    if (rebuilt && ui.scrollPending && ui.open !== null && appsReply) {
      // A link to one program (#/apps?app=…): bring its dossier into view once.
      ui.scrollPending = false;
      built.listBody.querySelector(".apps-row.is-open")?.scrollIntoView({ block: "start", behavior: "auto" });
    }
    renderIfChanged(built.listNote, [t.locale, status.fresh, unobserved.join(","), appsReply ? 1 : 0].join("|"), () => {
      if (!appsReply) return null;
      const list = unobserved.map((capability) => capLabel(capability, t)).join(", ");
      return h("ul", { class: "apps-note__list" },
        h("li", null, h("span", { class: "apps-cell apps-cell--2 apps-note__sw", "aria-hidden": "true" }), h("span", null, t("apps.list.note.cells"))),
        h("li", null, h("span", { class: "apps-cell has-rule apps-note__sw", "aria-hidden": "true" }), h("span", null, t("apps.list.note.rule"))),
        list ? h("li", null, icon("info", { size: 14 }), h("span", null, t(status.fresh ? "apps.list.note.unobserved" : "apps.list.note.unobserved.last", { list }))) : null,
        h("li", null, icon("remote", { size: 14 }), h("span", null, t("apps.list.note.remote"), " ",
          h("a", { class: "more", href: "#/remote", dataset: { focusKey: "apps-remote" } }, t("apps.list.note.remote.link"), icon("arrow", { size: 14 })))));
    });

    // ---- rules
    renderIfChanged(built.rulesAside, [t.locale, load.rules, load.rulesAt, rulesReply?.policy_version, state.link.state].join("|"), () => [
      rulesReply && load.rulesAt !== null
        ? h("span", { class: "apps__stamp" }, t("apps.rules.at", { v: String(rulesReply.policy_version), time: fmtClock(load.rulesAt) }))
        : null,
      h("button", {
        class: "btn btn--quiet btn--sm", type: "button", dataset: { focusKey: "apps-rules-refresh" },
        disabled: state.link.state !== "connected" || load.rules === "loading", on: { click: () => requestRules() },
      }, t(load.rules === "loading" ? "apps.list.asking" : "apps.list.refresh")),
    ]);
    const canRevoke = status.fresh && state.link.state === "connected" && ui.busy === null;
    const overKey = (rulesReply?.rules ?? []).map((rule) => (termState(rule.term, nowUtcMs, heartbeat?.boot ?? null).over ? 1 : 0)).join("");
    const rulesKey = [ui.ruleCategory, t.locale, idOf(rulesReply), idOf(appsReply), status.mode, ageKey, minute, overKey, canRevoke, ui.confirm, ui.busy,
      ui.notice ? `${ui.notice.rule}:${ui.notice.text}` : "-", load.rules, load.rulesMissing, state.link.state].join("|");
    renderIfChanged(built.rulesBody, rulesKey, () => {
      if (!rulesReply) {
        if (load.rules === "failed") return emptyState(t("apps.rules.failed.title"), t("apps.rules.failed.text"));
        if (state.link.state !== "connected") return emptyState(t("apps.rules.offline.title"), t("apps.rules.offline.text"));
        return loadingState(t("apps.rules.loading"));
      }
      const ctx = {
        t, nowUtcMs, heartbeat, status, rulesReply, appsReply, ui, canRevoke,
        ask, cancel, revoke, openOrigin,
      };
      const allRules = sortRules(rulesReply.rules);
      const ruleApp = (rule) => ruleIdentity(rule, appsReply?.apps);
      const rules = allRules.filter((rule) => ui.ruleCategory === "all" || appCategory(ruleApp(rule)) === ui.ruleCategory);
      // a later page that did not arrive: the list is a part of the policy, and it says so with a way to ask again
      const partial = !rulesComplete(rulesReply) && load.rules !== "loading";
      return [
        partial
          ? h("div", { class: "apps-old apps-partial s-unknown", role: "status" }, mark("unknown", { size: 16 }),
            h("span", null, h("b", null, load.rulesMissing ? t("apps.rules.partial", { n: load.rulesMissing }) : t("apps.rules.partial.page")), " ",
              t("apps.rules.partial.note")),
            h("button", {
              class: "btn btn--quiet btn--sm", type: "button", dataset: { focusKey: "apps-rules-retry" },
              disabled: state.link.state !== "connected" ? true : null, on: { click: () => requestRules() },
            }, t("apps.rules.partial.retry")))
          : null,
        canRevoke ? null : h("p", { class: "apps-old s-unknown", id: "apps-rules-offline" }, mark("unknown", { size: 16 }), h("span", null, t("apps.revoke.offline"))),
        allRules.length > 0 ? categoryFilter({ value: ui.ruleCategory, counts: categoryCounts(allRules, ruleApp), t, id: "rules-group", onChange: (value) => { ui.ruleCategory = value; rerender(); } }) : null,
        rules.length === 0 && allRules.length > 0 ? h("p", { class: "empty__title" }, t("group.empty")) : rules.length === 0
          ? emptyState(t("apps.rules.none.title"), t("apps.rules.none.text", { mode: modeWord(rulesReply.mode, t) }))
          : [rulesLegend(t), h("ol", { class: "apps-rules__list" }, grouped(rules, ruleApp).map((group) => h("li", { class: ["app-group", `cat--${group.category}`] },
            h("h3", { class: "app-group__title" }, categoryBadge(group.category, t, group.items.length)),
            h("ol", null, group.items.map((rule) => ruleCard(rule, ctx))))))],
      ];
    });
    if (ui.focusAfter !== null) {
      const key = ui.focusAfter;
      ui.focusAfter = null;
      for (const candidate of container.querySelectorAll("[data-focus-key]")) {
        if (candidate.dataset.focusKey === key) {
          candidate.focus({ preventScroll: false });
          break;
        }
      }
    }
    // the countdowns of time-limited rules move every second without rebuilding the cards
    for (const element of built.rulesBody.querySelectorAll("[data-until]")) {
      const text = t("apps.term.left", { left: fmtCountdown(Number(element.dataset.until) - nowUtcMs) });
      if (element.textContent !== text) element.textContent = text;
    }
  }

  return {
    update,
    destroy() {
      alive = false;
      window.removeEventListener("hashchange", onHash);
      load.epoch += 1;
      dos.epoch += 1;
      built = null;
      mount(container);
    },
  };
}

/** The common view factory name used by the router (main.js). */
export const createView = createApps;
