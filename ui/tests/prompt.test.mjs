import assert from "node:assert/strict";
import { test } from "node:test";

import { compactOfferText, partitionPromptChoices, promptDetailChunks } from "../js/components/prompt.js";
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

test("decision pages fit whole buttons at exact width boundaries and keep at most four choices", () => {
  assert.deepEqual(partitionPromptChoices([100, 100, 100], 314, 7), [[0, 1, 2]]);
  assert.deepEqual(partitionPromptChoices([100, 100, 100], 313, 7), [[0, 1], [2]]);
  assert.deepEqual(partitionPromptChoices([10, 10, 10, 10, 10], 1000), [[0, 1, 2, 3], [4]]);
  assert.deepEqual(partitionPromptChoices([600, 80], 400), [[0], [1]]);
  assert.deepEqual(partitionPromptChoices([], 400), [[]]);
});

test("resizing decision pages preserves service order, original indices and complete request fields", () => {
  const prompt = {
    seq: 73, nonce: "same-question", subject: { hash: "original-app", user: "account-1" },
    offers: [
      { capability: "clip.read", decision: "allow", term: { type: "until_reboot", boot: "original-boot" } },
      { capability: "clip.read", decision: "allow", term: forever },
      { capability: "net", decision: "deny", term: forever },
      { capability: "screen", decision: "allow", term: { type: "until_reboot", boot: "original-boot" } },
      { capability: "remote", decision: "allow", term: until },
      { capability: "kbd.poll", decision: "ask", term: forever },
    ],
  };
  const original = structuredClone(prompt);
  const widths = [131, 131, 135, 165, 174, 103];
  const expected = prompt.offers.map((offer, index) => ({ index, seq: prompt.seq, nonce: prompt.nonce, subject: prompt.subject, ...offer }));
  for (const width of [410, 362, 560, 300, 410]) {
    const pages = partitionPromptChoices(widths, width);
    const commands = pages.flatMap((page) => page.map((index) => ({ index, seq: prompt.seq, nonce: prompt.nonce, subject: prompt.subject, ...prompt.offers[index] })));
    assert.deepEqual(commands, expected);
    assert.deepEqual(pages.flat(), [0, 1, 2, 3, 4, 5]);
    for (const page of pages) {
      assert.ok(page.length <= 4);
      assert.ok(page.length === 1 || page.reduce((sum, index) => sum + widths[index], 0) + 7 * (page.length - 1) <= width);
    }
  }
  assert.deepEqual(prompt, original);
});
