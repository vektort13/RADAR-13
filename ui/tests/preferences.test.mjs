import { test } from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_PREFERENCES, normalizePreferences } from "../js/preferences.js";
import { pageWindow } from "../js/components/pager.js";

test("damaged and old appearance settings recover without accepting service configuration", () => {
  for (const value of [null, [], "compact", 13, undefined]) assert.deepEqual(normalizePreferences(value), DEFAULT_PREFERENCES);
  assert.deepEqual(normalizePreferences({ density: "giant", hashes: "false", graphMinutes: 0, service: "disabled", rules: [] }), DEFAULT_PREFERENCES);
  assert.deepEqual(normalizePreferences({ density: "compact", hashes: false, clock: true, graphMinutes: 15 }), { ...DEFAULT_PREFERENCES, density: "compact", hashes: false, clock: true, graphMinutes: 15 });
  assert.equal(normalizePreferences({ theme: "space" }).theme, "space");
  assert.equal(normalizePreferences({ theme: "auto" }).theme, "light");
  assert.deepEqual(normalizePreferences({ ...DEFAULT_PREFERENCES, sound: false, soundEnabled: false }), DEFAULT_PREFERENCES);
});

test("pagination clamps after filtering and visits every item exactly once", () => {
  assert.deepEqual(pageWindow(0, 100), { page: 0, pages: 1, start: 0, end: 0, total: 0 });
  assert.equal(pageWindow(2, 99).page, 0);
  assert.equal(pageWindow(100, -2).start, 0);
  const seen = [];
  for (let page = 0; page < pageWindow(769, 0, 50).pages; page++) {
    const window = pageWindow(769, page, 50);
    for (let i = window.start; i < window.end; i++) seen.push(i);
  }
  assert.deepEqual(seen, Array.from({ length: 769 }, (_, i) => i));
});
