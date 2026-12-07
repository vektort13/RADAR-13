import assert from "node:assert/strict";
import { test } from "node:test";

import { compactOfferText, promptDetailChunks } from "../js/components/prompt.js";
import { createTranslator } from "../js/i18n/index.js";
import { fmtMoment } from "../js/format.js";

const nowUtcMs = Date.UTC(2026, 11, 7, 10, 0);
const until = { type: "until", utc_ms: nowUtcMs + 60_000 };
const forever = { type: "forever" };
const context = { primary: "net", timing: "before", nowUtcMs, timeZone: "UTC", enforcement: () => "prevent_before" };

for (const locale of ["ru", "en"]) {
  const t = createTranslator(locale);
  test(`${locale}: compact decisions distinguish temporary and permanent allows`, () => {
    const short = compactOfferText({ capability: "net", decision: "allow", term: until }, context, t);
    const permanent = compactOfferText({ capability: "net", decision: "allow", term: forever }, context, t);
    assert.equal(short.label, t("prompt.choice.allow"));
    assert.equal(short.term, t("offer.term.until", { time: fmtMoment(until.utc_ms, nowUtcMs, { timeZone: "UTC", seconds: false }) }));
    assert.equal(permanent.label, short.label);
    assert.equal(permanent.term, t("prompt.choice.forever"));
    assert.notEqual(short.term, permanent.term);
  });

  test(`${locale}: after-event choices never claim to stop an action already observed`, () => {
    const after = { ...context, timing: "after" };
    assert.equal(compactOfferText({ capability: "net", decision: "allow", term: forever }, after, t).action, "trust");
    assert.equal(compactOfferText({ capability: "net", decision: "deny", term: forever }, after, t).action, "cut_net");
    assert.equal(compactOfferText({ capability: "net", decision: "deny", term: forever }, context, t).action, "deny");
  });

  test(`${locale}: observe-only denials remain warnings for every timing`, () => {
    for (const timing of ["before", "after", "suspicion", "protection_problem"]) {
      const offered = { capability: "screen", decision: "deny", term: forever };
      const result = compactOfferText(offered, { ...context, primary: "screen", timing, enforcement: () => "observe_after" }, t);
      assert.equal(result.action, "warn");
      assert.equal(result.label, t("prompt.choice.warn"));
      assert.equal(result.term, t("prompt.choice.forever"));
    }
  });

  test(`${locale}: secondary-capability decisions retain their target and reboot duration`, () => {
    const offered = { capability: "screen", decision: "allow", term: { type: "until_reboot", boot: "boot-1" } };
    const original = JSON.stringify(offered);
    const result = compactOfferText(offered, context, t);
    assert.equal(result.label, t("prompt.choice.allow.cap", { cap: t("cap.short.screen") }));
    assert.equal(result.term, t("offer.term.until_reboot"));
    assert.equal(JSON.stringify(offered), original);
    const network = compactOfferText({ capability: "net", decision: "deny", term: forever }, { ...context, primary: "clip.read", timing: "after" }, t);
    assert.equal(network.label, t("prompt.choice.cut_net"));
  });
}

test("detail pagination preserves all text, Unicode characters and visible control-code markers", () => {
  const source = `${"😀".repeat(25)} C:\\Users\\User\\[U+202E]report.exe — ${"Длинная подробность. ".repeat(30)}`;
  const pages = promptDetailChunks(source, 64);
  assert.ok(pages.length > 1);
  assert.equal(pages.join(""), source);
  for (const page of pages) {
    assert.ok([...page].length <= 64);
    assert.doesNotMatch(page, /[\uD800-\uDBFF]$|^[\uDC00-\uDFFF]/u);
    const start = page.lastIndexOf("[U+");
    if (start >= 0) assert.ok(page.indexOf("]", start) >= 0);
  }
});

test("detail pagination has a finite page size for invalid optional limits", () => {
  const source = "x".repeat(501);
  for (const size of [0, -1, NaN, Infinity]) {
    const pages = promptDetailChunks(source, size);
    assert.equal(pages.join(""), source);
    assert.ok(pages.length > 1);
  }
  const boundarySpace = `${"x".repeat(24)} ${"y".repeat(30)}`;
  const bounded = promptDetailChunks(boundarySpace, 24);
  assert.equal(bounded.join(""), boundarySpace);
  assert.ok(bounded.every((page) => [...page].length <= 24));
});
