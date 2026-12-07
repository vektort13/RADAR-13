// Primary categories mirror AppIdentity::group in r13-model.
export const APP_CATEGORIES = Object.freeze(["system", "installed", "service", "portable", "driver", "other"]);
export const CATEGORY_ICON = Object.freeze({ system: "system", installed: "package", service: "service", portable: "portable", driver: "driver", other: "process" });

export function appCategory(app) {
  if (app?.category === "driver") return "driver";
  if (typeof app?.service === "string" && app.service.length > 0) return "service";
  if (APP_CATEGORIES.includes(app?.category)) return app.category;
  if (app?.path_class === "system") return "system";
  if (app?.path_class === "program_files" || app?.package_family) return "installed";
  const path = String(app?.path ?? app?.key ?? "").replaceAll("/", "\\").toLowerCase();
  if (path.split("\\").some((part) => part === "portable" || part === "portableapps")) return "portable";
  if (path.includes("\\appdata\\local\\programs\\")) return "installed";
  return "other";
}

export function categoryCounts(items, identity = (item) => item) {
  const counts = Object.fromEntries(["all", ...APP_CATEGORIES].map((key) => [key, 0]));
  for (const item of items) { counts.all += 1; counts[appCategory(identity(item))] += 1; }
  return counts;
}

export function grouped(items, identity = (item) => item) {
  return APP_CATEGORIES.map((category) => ({ category, items: items.filter((item) => appCategory(identity(item)) === category) }))
    .filter((group) => group.items.length > 0);
}

export function ruleIdentity(rule, apps = []) {
  return apps.find((row) => row.app?.key === rule.subject?.app)?.app
    ?? { path: rule.subject?.app, service: rule.subject?.service };
}

// A signature check is an explainable trust level; behavior keeps its separate risk score.
export function signatureTrust(app) {
  if (app?.signature === "trusted" && app.signer?.trusted === true && app.signer.subject) return "verified";
  if (app?.signature === "untrusted") return "rejected";
  if (app?.signature === "unsigned") return "unsigned";
  return "unknown";
}
