// RADAR-13 · view 02 «Приложения и правила»: the pure part.
//
// No DOM and no clock: every function takes what it needs, so the rules that
// decide what the view may claim are tested under Node (ui/tests/apps.test.mjs).
//
// THE RULES THIS FILE GUARDS
//   * A rule is worded by what the product can actually do about its
//     capability (the heartbeat's enforcement, honesty rule f). A deny rule
//     blocks only where the enforcement is prevent_before; where it is
//     restrict_after it restricts after the action; where it is warn, observe
//     or none it means "always warn" and never "blocked". When the status is
//     not fresh the effect is unknown (honesty rule c).
//   * A binding by path alone follows the FILE NAME, not the file content.
//   * Removing a deny or ask rule weakens the policy: in strict mode it needs
//     an administrator, and this window cannot provide one in this build, so
//     the button is not offered (honesty rule d). Removing an allow rule
//     tightens the policy and is always offered.
//   * From model v5 a rule binds either the account that made it (scope
//     "user") or every user of the computer ("machine", also a rule without
//     the field). A rule of another account is named so, never by its SID
//     (the service sends ANOTHER_USER instead). Only an administrator removes
//     a rule for every user or a rule of another account; the refusal names
//     that cause.

import { CAPABILITIES, enforcementOf, isAnotherUser, pathClassUserWritable, riskRank, ruleScopeOf } from "../model.js";
import { fileNameOf, safeText } from "../format.js";
import { appCategory, categoryCounts } from "../app-groups.js";

export const APP_SORTS = Object.freeze(["attention", "recent", "name"]);
export const APP_SCOPES = Object.freeze(["all", "rules", "attention"]);

/** Families of the capability matrix, in column order. A capability outside them gets its own family. */
const FAMILY = Object.freeze({ net: "net", "clip.read": "clip", "clip.write": "clip", "kbd.hook": "kbd", "kbd.raw": "kbd", "kbd.poll": "kbd" });
/** Remote access is a property of a logon session, never of a program: it has no column. */
const NOT_PER_APP = new Set(["remote"]);

/** The file name of a program, sanitised (hostile code points become visible markers). */
export function appName(app) {
  return safeText(fileNameOf(app?.path ?? app?.key ?? ""), { max: 512 });
}

/** Rules grouped by the program key they apply to. */
export function rulesByApp(rules) {
  const out = new Map();
  for (const rule of rules ?? []) {
    const key = rule?.subject?.app;
    if (typeof key !== "string") continue;
    if (!out.has(key)) out.set(key, []);
    out.get(key).push(rule);
  }
  return out;
}

/** Lower-cased, sanitised text a search looks through: name, path, signer, service. */
function haystack(summary) {
  const app = summary.app ?? {};
  return [app.path, app.signer?.subject, app.service, app.package_family, app.md5, app.sha256, app.run_as, ...(summary.running_users ?? [])]
    .filter((item) => typeof item === "string")
    .map((item) => safeText(item, { max: 1024 }).toLocaleLowerCase())
    .join("\n");
}

/** Whether a program matches the text filter. An empty filter matches everything. */
export function matchesQuery(summary, query) {
  const needle = String(query ?? "").trim().toLocaleLowerCase();
  if (needle === "") return true;
  return haystack(summary).includes(needle);
}

/**
 * The rows of the program list.
 * @param {object} input
 * @param {import("../model.js").AppSummary[]} input.apps
 * @param {import("../model.js").Rule[]} input.rules
 * @param {Set<string>} [input.promptKeys]   programs with an open question
 * @param {string} [input.query]
 * @param {"all"|"rules"|"attention"} [input.scope]
 * @param {"attention"|"recent"|"name"} [input.sort]
 * @param {string} [input.locale]
 */
export function appRows(input) {
  const byApp = rulesByApp(input.rules);
  const prompts = input.promptKeys ?? new Set();
  const all = (input.apps ?? []).filter((summary) => summary && summary.app && typeof summary.app.key === "string").map((summary) => {
    const key = summary.app.key;
    const rank = riskRank(summary.risk?.level);
    const prompt = prompts.has(key);
    return {
      key, summary, name: appName(summary.app), rules: byApp.get(key) ?? [],
      category: appCategory(summary.app),
      riskRank: rank, score: Number.isFinite(summary.risk?.score) ? summary.risk.score : -1,
      prompt, attention: rank >= 1 || prompt,
      writable: pathClassUserWritable(summary.app.path_class),
    };
  });
  const counts = {
    all: all.length,
    rules: all.filter((row) => row.rules.length > 0).length,
    attention: all.filter((row) => row.attention).length,
  };
  const scope = APP_SCOPES.includes(input.scope) ? input.scope : "all";
  let rows = all.filter((row) => matchesQuery(row.summary, input.query));
  if (scope === "rules") rows = rows.filter((row) => row.rules.length > 0);
  if (scope === "attention") rows = rows.filter((row) => row.attention);
  const categories = categoryCounts(rows, (row) => row.summary.app);
  if (input.category && input.category !== "all") rows = rows.filter((row) => row.category === input.category);
  const collator = new Intl.Collator(input.locale ?? "ru", { sensitivity: "base", numeric: true });
  const byName = (a, b) => collator.compare(a.name, b.name) || a.key.localeCompare(b.key);
  const byRecent = (a, b) => (b.summary.last_seen_utc_ms ?? 0) - (a.summary.last_seen_utc_ms ?? 0);
  const sort = APP_SORTS.includes(input.sort) ? input.sort : "attention";
  if (sort === "name") rows.sort(byName);
  else if (sort === "recent") rows.sort((a, b) => byRecent(a, b) || byName(a, b));
  else rows.sort((a, b) => (Number(b.prompt) - Number(a.prompt)) || (b.riskRank - a.riskRank) || (b.score - a.score) || byRecent(a, b) || byName(a, b));
  return { rows, counts, categories, total: all.length };
}

/**
 * Columns of the capability matrix: what the service observes per program
 * (enforcement other than none) plus anything a program actually used, in the
 * fixed order. `unobserved` lists the capabilities nobody can see in this build.
 * @param {import("../model.js").AppSummary[]} apps
 * @param {import("../model.js").Heartbeat|null} heartbeat
 */
export function matrixColumns(apps, heartbeat) {
  const used = new Set();
  for (const summary of apps ?? []) for (const entry of summary.activity ?? []) if (entry.count > 0) used.add(entry.capability);
  const known = [...CAPABILITIES, ...[...used].filter((capability) => !CAPABILITIES.includes(capability))];
  const columns = [];
  const unobserved = [];
  for (const capability of known) {
    if (NOT_PER_APP.has(capability) && !used.has(capability)) continue;
    const observed = heartbeat ? enforcementOf(heartbeat, capability) !== "none" : false;
    if (observed || used.has(capability)) columns.push({ capability, family: FAMILY[capability] ?? capability });
    else if (CAPABILITIES.includes(capability)) unobserved.push(capability);
  }
  return { columns, unobserved };
}

/** Groups consecutive columns of one family: [{ family, columns: [...] }]. */
export function matrixFamilies(columns) {
  const out = [];
  for (const column of columns) {
    const last = out[out.length - 1];
    if (last && last.family === column.family) last.columns.push(column);
    else out.push({ family: column.family, columns: [column] });
  }
  return out;
}

/** Intensity step of a matrix cell: 0 none, 1 a few, 2 some, 3 many. */
export function activityLevel(count) {
  if (!Number.isFinite(count) || count <= 0) return 0;
  if (count < 5) return 1;
  if (count < 50) return 2;
  return 3;
}

/** A count that fits a matrix cell: 7, 214, 1.2k, 38k. The exact number goes into the hint. */
export function compactCount(count, locale = "ru") {
  const n = Math.max(0, Math.floor(Number(count) || 0));
  if (n < 1000) return String(n);
  const thousands = n / 1000;
  const text = thousands < 10 ? (Math.floor(thousands * 10) / 10).toLocaleString(locale === "en" ? "en-US" : "ru-RU") : String(Math.floor(thousands));
  return `${text}k`;
}

/** The activity of one program by capability. */
export function activityByCapability(summary) {
  const out = new Map();
  for (const entry of summary?.activity ?? []) {
    if (typeof entry?.capability === "string") out.set(entry.capability, entry);
  }
  return out;
}

/**
 * How firmly a rule is tied to a program.
 *   path_sha     path and exact file content (strongest: new content does not inherit the rule)
 *   path_signer  path and the signing certificate subject
 *   path         path only: the rule follows the FILE NAME, not the content
 * `service` narrows a rule to one service of a shared host process.
 * @param {import("../model.js").Rule} rule
 */
export function bindingOf(rule) {
  const subject = rule?.subject ?? {};
  const sha = typeof subject.sha256 === "string" && subject.sha256 !== "";
  const signer = typeof subject.signer === "string" && subject.signer !== "";
  const kind = sha ? "path_sha" : signer ? "path_signer" : "path";
  return {
    kind,
    strength: sha ? 3 : signer ? 2 : 1,
    sha256: sha ? subject.sha256 : null,
    signer: signer ? subject.signer : null,
    alsoSigner: sha && signer,
    service: typeof subject.service === "string" && subject.service !== "" ? subject.service : null,
  };
}

/**
 * What a rule does right now, from the heartbeat's enforcement of its capability.
 * Keys (dictionary `apps.effect.<key>`):
 *   allow                                    as named
 *   ask                                      the question comes before the action (prevent_before)
 *   ask.after                                the question can only come after the action
 *   deny.prevent                             stopped before the action (the only "blocking" wording)
 *   deny.restrict                            the program is restricted after the action
 *   deny.warn                                "always warn": the action cannot be stopped (warn and observe)
 *   deny.none, allow.none, ask.none          the capability is not observed: the rule has nothing to act on
 *   unknown                                  the status is not fresh: what the rule does now is not known
 * @param {import("../model.js").Rule} rule
 * @param {import("../model.js").Enforcement|null} enforcement  null when the status is not fresh
 * @returns {{ key: string, state: "prevented"|"unknown"|null, blocks: boolean }}
 */
export function ruleEffect(rule, enforcement) {
  if (enforcement === null || enforcement === undefined) return { key: "unknown", state: "unknown", blocks: false };
  const decision = ["allow", "ask", "deny"].includes(rule?.decision) ? rule.decision : null;
  if (decision === null) return { key: "unknown", state: "unknown", blocks: false };
  if (enforcement === "none") return { key: `${decision}.none`, state: "unknown", blocks: false };
  if (decision === "allow") return { key: "allow", state: null, blocks: false };
  if (decision === "ask") return { key: enforcement === "prevent_before" ? "ask" : "ask.after", state: null, blocks: false };
  if (enforcement === "prevent_before") return { key: "deny.prevent", state: "prevented", blocks: true };
  if (enforcement === "restrict_after") return { key: "deny.restrict", state: null, blocks: false };
  // warn, observe and any value this build does not know: never worded as blocking
  return { key: "deny.warn", state: null, blocks: false };
}

/**
 * Whether this window may offer to remove a rule.
 * @param {import("../model.js").Rule} rule
 * @param {import("../model.js").Mode|null} mode   the mode the service reported with the rules
 * @returns {{ offered: boolean, weakening: boolean, why: "strict"|null }}
 */
export function revokeGate(rule, mode) {
  const weakening = rule?.decision !== "allow";
  if (weakening && mode === "strict") return { offered: false, weakening, why: "strict" };
  return { offered: true, weakening, why: null };
}

/**
 * Whose processes a rule binds, as this window may say it (model v5):
 *   "user"        a rule of the user scope made by this window's own account;
 *   "other_user"  a rule of the user scope made by another account (`created_by.sid`
 *                 is ANOTHER_USER: the service never sends that account's SID);
 *   "machine"     every user of the computer (also every rule without the field).
 * @param {import("../model.js").Rule} rule
 * @returns {"user"|"other_user"|"machine"}
 */
export function ruleReach(rule) {
  if (ruleScopeOf(rule) !== "user") return "machine";
  return isAnotherUser(rule?.created_by) ? "other_user" : "user";
}

/**
 * Whether only an administrator can remove the rule: an account without administrator
 * rights may remove only the user-scope rules it created itself (the service answers
 * `elevation_required` otherwise).
 */
export function revokeNeedsAdmin(rule) {
  return ruleReach(rule) !== "user";
}

/**
 * Whose processes a removed rule bound, from the service's answer (DecisionResult.scope)
 * and the rule the person saw; null when the service did not say (before model v5).
 * @param {unknown} scope  DecisionResult.scope
 * @param {import("../model.js").Rule} rule
 * @returns {"user"|"other_user"|"machine"|null}
 */
export function revokedReach(scope, rule) {
  if (scope === "machine") return "machine";
  if (scope === "user") return isAnotherUser(rule?.created_by) ? "other_user" : "user";
  return null;
}

/**
 * How the view answers a refused or failed revocation.
 *   key      dictionary key of the message (`apps.revoke.err.*`)
 *   reload   ask the service for the rules again
 *   retry    the same request may be sent again as it is
 * `elevation_required` names its cause when the rule shows it: a rule for every user,
 * or a rule of another account (model v5); otherwise it is the strict-mode weakening.
 * @param {string} code an IpcErrorCode or a client code (no_reply, not_connected, bad_request)
 * @param {import("../model.js").Rule} [rule]  the rule the person tried to remove
 */
export function revokeOutcome(code, rule) {
  switch (code) {
    case "stale_policy": return { key: "apps.revoke.err.stale_policy", reload: true, retry: false };
    case "elevation_required": {
      const reach = rule ? ruleReach(rule) : "user";
      const key = reach === "user" ? "apps.revoke.err.elevation_required" : `apps.revoke.err.elevation_required.${reach}`;
      return { key, reload: false, retry: false };
    }
    case "unauthorized": return { key: "apps.revoke.err.unauthorized", reload: false, retry: false };
    case "unknown_reference": return { key: "apps.revoke.err.unknown_reference", reload: true, retry: false };
    case "policy_refused": return { key: "apps.revoke.err.policy_refused", reload: false, retry: false };
    case "rate_limited": return { key: "apps.revoke.err.rate_limited", reload: false, retry: true };
    case "internal": return { key: "apps.revoke.err.internal", reload: false, retry: true };
    case "no_reply": return { key: "apps.revoke.err.no_reply", reload: true, retry: false };
    case "not_connected": return { key: "apps.revoke.err.not_connected", reload: false, retry: true };
    case "bad_request":
    case "bad_frame":
    case "unsupported_protocol": return { key: "apps.revoke.err.bad_request", reload: false, retry: false };
    default: return { key: "apps.revoke.err.unknown", reload: true, retry: false };
  }
}

/**
 * The term of a rule at time `nowUtcMs`.
 * @param {import("../model.js").Term} term
 * @param {number} nowUtcMs
 * @param {string|null} boot  the boot id of the current heartbeat, if known
 */
export function termState(term, nowUtcMs, boot) {
  if (term?.type === "until") {
    const left = term.utc_ms - nowUtcMs;
    return { kind: "until", untilUtcMs: term.utc_ms, leftMs: Math.max(0, left), over: left <= 0 };
  }
  if (term?.type === "until_reboot") {
    return { kind: "until_reboot", untilUtcMs: null, leftMs: null, over: typeof boot === "string" && typeof term.boot === "string" && term.boot !== boot };
  }
  return { kind: "forever", untilUtcMs: null, leftMs: null, over: false };
}

/**
 * Whether the rule list the page holds is the whole list. get_rules is paged
 * (ipc.rs GetRules): the store appends continuation pages and keeps the `more`
 * of the last page it received, so `more: true` after the reading stopped means
 * a page did not arrive and the list is only a part of the policy.
 * @param {object|null} reply  state.data.rules
 */
export function rulesComplete(reply) {
  return !!reply && reply.more !== true;
}

/**
 * Counts of rules by decision. Over an incomplete list (`complete` false) every
 * count is a lower bound: `atLeast` says so, and the view writes «≥».
 */
export function ruleCounts(rules, complete = true) {
  const out = { total: 0, allow: 0, deny: 0, ask: 0, atLeast: !complete };
  for (const rule of rules ?? []) {
    out.total += 1;
    if (rule.decision in out && rule.decision !== "atLeast") out[rule.decision] += 1;
  }
  return out;
}

/** Rules in display order: newest first, then by number. */
export function sortRules(rules) {
  return [...(rules ?? [])].sort((a, b) => (b.created_utc_ms ?? 0) - (a.created_utc_ms ?? 0) || (b.id ?? 0) - (a.id ?? 0));
}

/** The program a rule refers to, from the list of programs (by key), or null when it is not listed. */
export function appOfRule(rule, apps) {
  return (apps ?? []).find((summary) => summary.app?.key === rule?.subject?.app)?.app ?? null;
}

/** The selected program from the location hash `#/apps?app=<key>`. */
export function parseAppsHash(hash) {
  const query = String(hash ?? "").split("?")[1] ?? "";
  const app = new URLSearchParams(query).get("app");
  return { app: app && app.length <= 4096 ? app : null };
}

/** The location hash for a selected program (or none). */
export function appsHash(appKey) {
  return appKey ? `#/apps?${new URLSearchParams({ app: appKey }).toString()}` : "#/apps";
}
