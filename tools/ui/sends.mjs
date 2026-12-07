// RADAR-13 · what the page sends to the service, captured from the running page.
//
// The demo transport copies every envelope the page posts into a list at
// globalThis.__r13DemoSends when that list exists (ui/js/transport/demo.js,
// «CAPTURE»). capture-sends.mjs drives the demo pages and writes one sample of
// every shape into ui/tests/page-sends.json, which the Rust contract test
// (crates/r13-model/tests/ui_demo_contract.rs) decodes as ClientMessage and
// ui/tests/wire.test.mjs checks against the model. shots.mjs captures every send
// of every shot and fails when the page sent a shape the file does not hold.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const SENDS_FILE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "ui", "tests", "page-sends.json");

/** Every ClientMessage type the page is allowed to send (hello and get_status belong to the host). */
export const PAGE_SEND_TYPES = ["decide", "get_activity", "get_apps", "get_events", "get_rules", "get_sessions", "revoke_rule"];

/**
 * The field structure of a message: its type and every key path, a tagged variant by its tag
 * (`term=forever`). Two messages of the same structure decode the same way.
 */
export function shapeOf(message) {
  const paths = [];
  const walk = (value, at) => {
    if (value === null || typeof value !== "object" || Array.isArray(value)) return;
    for (const key of Object.keys(value).sort()) {
      const next = at ? `${at}.${key}` : key;
      paths.push(next);
      walk(value[key], next);
    }
    if (at && typeof value.type === "string") paths.push(`${at}=${value.type}`);
  };
  walk(message, "");
  return `${message?.type}{${paths.join(",")}}`;
}

/** The structure plus which values are null: the samples kept in the file differ by this. */
export function sampleKeyOf(message) {
  const nulls = [];
  const walk = (value, at) => {
    if (value === null) nulls.push(at);
    else if (typeof value === "object" && !Array.isArray(value)) for (const key of Object.keys(value).sort()) walk(value[key], at ? `${at}.${key}` : key);
  };
  walk(message, "");
  return `${shapeOf(message)}|null:${nulls.join(",")}`;
}

/** The messages of ui/tests/page-sends.json. */
export function readSends() {
  return JSON.parse(fs.readFileSync(SENDS_FILE, "utf8"));
}

/** Installs the capture list in a puppeteer page before any of its scripts runs. */
export async function installCapture(page) {
  await page.evaluateOnNewDocument(() => {
    Object.defineProperty(globalThis, "__r13DemoSends", { value: [], writable: false, configurable: false, enumerable: false });
  });
}

/** The ClientMessages the page posted since the last call (envelopes `{ t: "send" }` only). */
export async function takeSends(page) {
  const envelopes = await page.evaluate(() => (Array.isArray(globalThis.__r13DemoSends) ? globalThis.__r13DemoSends.splice(0) : []));
  return envelopes.filter((envelope) => envelope?.t === "send").map((envelope) => envelope.message);
}
