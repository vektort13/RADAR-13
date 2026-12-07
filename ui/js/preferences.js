// Preferences for presentation only. Never part of the service configuration.
export const PREFERENCES_KEY = "radar13.appearance.v1";
export const DEFAULT_PREFERENCES = Object.freeze({ theme: "light", density: "comfortable", hashes: true, clock: false, motion: true, graphMinutes: 60, graphDetails: false });

export function normalizePreferences(raw) {
  const value = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  return Object.fromEntries(Object.entries(DEFAULT_PREFERENCES).map(([key, fallback]) => [key,
    key === "theme" ? (["light", "space"].includes(value[key]) ? value[key] : fallback)
      : key === "density" ? (["comfortable", "compact"].includes(value[key]) ? value[key] : fallback)
      : key === "graphMinutes" ? ([15, 30, 60].includes(value[key]) ? value[key] : fallback)
        : typeof value[key] === "boolean" ? value[key] : fallback]));
}

let memory;
export function preferences() {
  if (!memory) {
    try { memory = normalizePreferences(JSON.parse(globalThis.localStorage?.getItem(PREFERENCES_KEY) ?? "null")); }
    catch { memory = { ...DEFAULT_PREFERENCES }; }
  }
  return { ...memory };
}

export function applyPreferences(root = globalThis.document?.body) {
  if (!root) return;
  const value = preferences();
  root.ownerDocument.documentElement.dataset.theme = value.theme;
  root.classList.toggle("is-compact", value.density === "compact");
  root.classList.toggle("hide-list-hashes", !value.hashes);
  root.classList.toggle("reduce-motion", !value.motion);
}

export function savePreferences(patch) {
  memory = normalizePreferences({ ...preferences(), ...patch });
  try { globalThis.localStorage?.setItem(PREFERENCES_KEY, JSON.stringify(memory)); } catch { /* retain this window's preferences */ }
  applyPreferences();
  globalThis.dispatchEvent?.(new Event("r13:preferences"));
}

globalThis.addEventListener?.("storage", (event) => {
  if (event.key !== PREFERENCES_KEY) return;
  memory = undefined;
  applyPreferences();
  globalThis.dispatchEvent(new Event("r13:preferences"));
});
