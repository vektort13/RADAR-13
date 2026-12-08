// Windows-security views: filtering, stale inspection, evidence and text safety.
import assert from "node:assert/strict";
import fs from "node:fs";
import puppeteer from "puppeteer-core";
import { startServer } from "./serve.mjs";
import { installCapture, takeSends } from "./sends.mjs";
import { SECURITY_FAMILIES } from "../../ui/js/security.js";
import { createTranslator } from "../../ui/js/i18n/index.js";

const server = await startServer({ port: 0 });
const browser = await puppeteer.launch({ executablePath: process.env.R13_CHROME ?? "C:/Program Files/Google/Chrome/Application/chrome.exe", headless: true });
const errors = [], layouts = [];
fs.mkdirSync("target/security-verify", { recursive: true });
const settle = (page) => page.evaluate(async () => { await document.fonts.ready; await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))); });
async function fit(page, label) {
  await settle(page);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), `${label}: horizontal overflow`);
  assert.deepEqual(await page.evaluate(async () => [...(await import("/js/i18n/index.js")).missingKeys]), [], `${label}: missing translation`);
}
try {
  for (const theme of ["light", "space"]) for (const locale of ["ru", "en"]) {
    const t = createTranslator(locale), page = await browser.newPage();
    page.on("pageerror", (error) => errors.push(error.message));
    await installCapture(page);
    await page.evaluateOnNewDocument((value) => localStorage.setItem("radar13.appearance.v1", JSON.stringify({ theme: value, motion: false })), theme);
    for (const [width, height, scale] of [[1350, 900, 1], [900, 600, 1.5], [675, 450, 2]]) {
      await page.setViewport({ width, height, deviceScaleFactor: scale });
      await page.goto(`${server.url}/?demo=1&freeze=1&scene=security&lang=${locale}#/health?tab=windows`, { waitUntil: "networkidle0" });
      await page.waitForSelector('.health-os__check[data-check-id="defender.realtime"]');
      assert.equal(await page.$eval('.health-os__check[data-check-id="defender.realtime"]', (node) => node.dataset.state), "disabled");
      assert.equal(await page.$eval('.health-os__check[data-check-id="hvci"]', (node) => node.dataset.state), "enabled");
      assert.equal(await page.$eval('.health-os__check[data-check-id="credential_guard"]', (node) => node.dataset.state), "unknown");
      assert.equal(await page.$$eval(".health-os__check", (nodes) => nodes.length), 15);
      const catalog = '.health-os__check[data-check-id="driver_indicators"]';
      assert.ok(await page.$eval(catalog, (node, text) => node.textContent.includes(text), t("security.check.driver_indicators")));
      assert.equal(await page.$eval(`${catalog} .health-os__state`, (node) => node.textContent), t("security.catalog.loaded"));
      assert.ok(await page.$eval(".health-os__summary", (node, text) => node.textContent.includes(text), t("security.health.current")));
      await page.$eval('[data-focus-key="windows-security"]', (node) => node.click());
      assert.deepEqual(await page.evaluate(() => globalThis.__r13DemoSends.filter((envelope) => envelope.t === "ui").at(-1)),
        { t: "ui", action: "open_windows_security", value: null }, "shortcut requests only fixed Windows UI");
      await fit(page, `${theme}/${locale}/${scale}/health`);
      await page.screenshot({ path: `target/security-verify/windows-${theme}-${locale}-${scale}.png`, fullPage: true });
      await page.$eval(".health-os__summary a", (node) => node.click());
      await page.waitForSelector(".hist-ev");
      for (const family of SECURITY_FAMILIES) {
        await page.select('[data-focus-key="hist-cap"]', `security:${family}`);
        await page.waitForFunction((expected) => location.hash.includes(`security=${expected}`), {}, family);
        await page.waitForFunction((label) => {
          const rows = [...document.querySelectorAll(".hist-ev")];
          return rows.length > 0 && rows.every((node) => node.textContent.includes(label));
        }, {}, t(`security.family.${family}`));
        await fit(page, `${theme}/${locale}/${scale}/${family}`);
      }
      await page.$eval(".hist-ev .ev__say", (node) => node.click());
      await page.waitForSelector("#drawer .drawer__title");
      for (const key of ["security.object", "security.origin", "security.count", "security.flags"]) {
        assert.ok(await page.$eval("#drawer", (node, text) => node.textContent.includes(text), t(key)), `${key}: evidence available`);
      }
      await fit(page, `${theme}/${locale}/${scale}/evidence`);
      await page.keyboard.press("Escape");
      const sends = await takeSends(page);
      assert.ok(sends.some((message) => message.type === "get_events" && message.filter.security_family === "credentials"));
      assert.ok(sends.every((message) => message.type.startsWith("get_")), "security inspection never creates rules or decisions");
      layouts.push({ theme, locale, scale, families: SECURITY_FAMILIES.length });
    }
    await page.close();
  }
  const page = await browser.newPage();
  page.on("pageerror", (error) => errors.push(error.message));
  await page.setViewport({ width: 900, height: 650 });
  await page.setRequestInterception(true);
  let stale = true;
  page.on("request", async (request) => {
    if (!request.url().includes("/demo/security.json")) return request.continue();
    const messages = JSON.parse(fs.readFileSync("ui/demo/security.json", "utf8"));
    for (const message of messages) if (message.heartbeat?.os_security && stale) message.heartbeat.os_security.updated_utc_ms -= 90_000;
    const entry = messages.find((message) => message.type === "events").records[0].body.observation.kind.event;
    const hostile = '<img src=x onerror="window.securityInjected=true"> C:\\Demo\\<script>bad</script>\u202e';
    Object.assign(entry, { object: hostile, before: hostile, after: hostile, related_image: hostile, user_sid: hostile });
    await request.respond({ status: 200, contentType: "application/json", body: JSON.stringify(messages) });
  });
  await page.goto(`${server.url}/?demo=1&freeze=1&scene=security&lang=en#/health?tab=windows`, { waitUntil: "networkidle0" });
  await page.waitForSelector(".health-os__check");
  assert.ok(await page.$$eval(".health-os__check", (rows) => rows.every((node) => node.dataset.state === "unknown")), "fresh heartbeat does not refresh stale OS inspection");
  assert.ok(await page.$eval(".health-os__summary", (node) => node.textContent.includes("out of date")));
  stale = false;
  await page.goto(`${server.url}/?demo=1&freeze=1&scene=security&lang=en#/history?security=protection`, { waitUntil: "networkidle0" });
  await page.waitForSelector(".hist-ev .ev__say");
  await page.$eval(".hist-ev .ev__say", (node) => node.click());
  await page.waitForSelector("#drawer .drawer__title");
  assert.equal(await page.evaluate(() => window.securityInjected), undefined);
  assert.equal(await page.$$eval("#drawer img,#drawer script", (nodes) => nodes.length), 0, "hostile metadata is never interpreted as markup");
  for (const label of ["Object", "Previous value", "New value", "Related executable", "Account SID"]) {
    assert.ok(await page.$eval("#drawer", (node, text) => node.textContent.includes(text), label));
  }
  await fit(page, "hostile metadata");
  await page.close();
  for (const theme of ["light", "space"]) for (const locale of ["ru", "en"]) {
    const t = createTranslator(locale), muted = await browser.newPage();
    muted.on("pageerror", (error) => errors.push(error.message));
    await installCapture(muted);
    await muted.evaluateOnNewDocument((value) => localStorage.setItem("radar13.appearance.v1", JSON.stringify({ theme: value, motion: false })), theme);
    await muted.setViewport({ width: 675, height: 450, deviceScaleFactor: 2 });
    await muted.setRequestInterception(true);
    muted.on("request", async (request) => {
      if (!request.url().endsWith("/js/transport/demo.js")) return request.continue();
      const source = fs.readFileSync("ui/js/transport/demo.js", "utf8").replace("const emit = (envelope) => {", "globalThis.__securityHost = (envelope) => emit(envelope);\n  const emit = (envelope) => {");
      await request.respond({ status: 200, contentType: "text/javascript", body: source });
    });
    await muted.goto(`${server.url}/?demo=1&freeze=1&scene=security&lang=${locale}#/history?security=execution`, { waitUntil: "networkidle0" });
    await muted.waitForSelector(".hist-ev .ev__say");
    await muted.evaluate(() => globalThis.__securityHost({ t: "security_mutes", items: [] }));
    await muted.$eval(".hist-ev .ev__say", (node) => node.click());
    await muted.waitForSelector('[data-focus-key="security-mute:89993"]');
    await muted.$eval('[data-focus-key="security-mute:89993"]', (node) => node.click());
    assert.equal(await muted.$eval("#toasts", (node, text) => node.textContent.includes(text), t("security.mute.saved")), false, "sending mute is not a success notification");
    assert.ok(await muted.evaluate(() => globalThis.__r13DemoSends.some((envelope) => envelope.t === "ui" && envelope.action === "mute_security" && envelope.value === 89993)));
    const item = { kind: "process_launch", sha256: "a".repeat(64), path: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", expires_utc_ms: 1796566382000 + 86_400_000 };
    await muted.evaluate((value) => globalThis.__securityHost({ t: "security_mutes", items: [{ ...value, path: "C:\\Other\\powershell.exe" }] }), item);
    assert.equal(await muted.$eval("#toasts", (node, text) => node.textContent.includes(text), t("security.mute.saved")), false, "another file cannot confirm this request");
    await muted.evaluate((value) => globalThis.__securityHost({ t: "security_mutes", items: [value] }), item);
    await muted.waitForFunction((text) => document.getElementById("toasts").textContent.includes(text), {}, t("security.mute.saved"));
    await muted.keyboard.press("Escape");
    await muted.evaluate(() => { location.hash = "#/settings"; });
    await muted.waitForSelector('[data-focus-key="settings-tab:notifications"]');
    await muted.$eval('[data-focus-key="settings-tab:notifications"]', (node) => node.click());
    await muted.$eval('[data-focus-key="security-mutes"]', (node) => node.click());
    await muted.waitForSelector(".security-mutes__list button");
    await fit(muted, `${theme}/${locale}/notification exceptions`);
    await muted.$eval(".security-mutes__list button", (node) => node.click());
    assert.ok(await muted.$(".security-mutes__list button"), "removal remains visible until the host confirms it");
    assert.equal(await muted.$eval("#toasts", (node, text) => node.textContent.includes(text), t("security.mute.removed")), false);
    await muted.evaluate(() => globalThis.__securityHost({ t: "security_mutes", items: [] }));
    await muted.waitForFunction((text) => document.querySelector(".security-mutes").textContent.includes(text), {}, t("security.mute.empty"));
    await muted.waitForFunction((text) => document.getElementById("toasts").textContent.includes(text), {}, t("security.mute.removed"));
    assert.ok(await muted.evaluate(() => globalThis.__r13DemoSends.some((envelope) => envelope.t === "ui" && envelope.action === "unmute_security"
      && envelope.value === `process_launch:${"a".repeat(64)}:c:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe`)));
    const sends = await takeSends(muted);
    assert.ok(sends.every((message) => message.type.startsWith("get_")), "notification exceptions never write service decisions or rules");
    await muted.close();
  }
  for (const theme of ["light", "space"]) for (const locale of ["ru", "en"]) {
    const t = createTranslator(locale), optional = await browser.newPage();
    optional.on("pageerror", (error) => errors.push(error.message));
    await optional.evaluateOnNewDocument((value) => localStorage.setItem("radar13.appearance.v1", JSON.stringify({ theme: value, motion: false })), theme);
    for (const scale of [1, 2]) {
      await optional.setViewport({ width: scale === 1 ? 1350 : 675, height: scale === 1 ? 900 : 450, deviceScaleFactor: scale });
      const url = `${server.url}/?demo=1&freeze=1&scene=optional_security&lang=${locale}`;
      await optional.goto(`${url}#/overview`, { waitUntil: "networkidle0" });
      await optional.waitForSelector(".overview-summary__health.s-narrowed");
      assert.equal(await optional.$(".nav__health-count"), null, "optional absence never increments the failure badge");
      assert.equal(await optional.$(".overview-summary__issue.s-problem"), null);
      assert.equal(await optional.$(".act__plot .c-gap--hard,.act__plot .c-gap--partial"), null, "optional absence alone cannot make the global graph red");
      assert.ok(await optional.$eval(".overview-summary__notes", (node) => node.textContent.includes("Sysmon")));
      await fit(optional, `${theme}/${locale}/${scale}/optional overview`);
      await optional.goto(`${url}#/health`, { waitUntil: "networkidle0" });
      await optional.waitForSelector(".health-source-group .health-src");
      assert.ok(await optional.$$eval(".health-src", (rows, word) => rows.some((node) => node.textContent.includes("Sysmon")
        && node.classList.contains("s-narrowed") && node.textContent.includes(word)), t("srcstate.unavailable")), "Sysmon remains unavailable in the limited-coverage source group");
      assert.equal(await optional.$(".health-issues .health-src"), null);
      await fit(optional, `${theme}/${locale}/${scale}/optional sources`);
      await optional.$eval('[data-focus-key="health-tab:coverage"]', (node) => node.click());
      await optional.waitForSelector(".health-cov__svg");
      assert.equal(await optional.$(".health-cov__svg .c-gap--hard,.health-cov__svg .c-gap--partial"), null);
      assert.ok(await optional.$(".health-cov__svg .c-gap--narrowed"), "per-source coverage still marks missing optional observation");
      await fit(optional, `${theme}/${locale}/${scale}/optional coverage`);
      await optional.goto(`${url}#/history`, { waitUntil: "networkidle0" });
      await optional.waitForSelector(".hist-open.s-narrowed");
      assert.ok(await optional.$$eval(".hist-open", (rows, word) => rows.some((node) => node.textContent.includes("Sysmon")
        && node.classList.contains("s-narrowed") && node.textContent.includes(word)), t("srcstate.unavailable")));
      assert.equal(await optional.$(".hist-open.s-problem"), null);
      await fit(optional, `${theme}/${locale}/${scale}/optional history`);
    }
    await optional.close();
  }
  for (const mode of ["query", "loss"]) {
    const failed = await browser.newPage();
    failed.on("pageerror", (error) => errors.push(error.message));
    await failed.setRequestInterception(true);
    failed.on("request", async (request) => {
      if (!request.url().includes("/demo/optional-security.json")) return request.continue();
      const messages = JSON.parse(fs.readFileSync("ui/demo/optional-security.json", "utf8"));
      for (const message of messages) {
        const health = message.heartbeat?.sources.find((entry) => entry.source === "system_monitor");
        if (health) { if (mode === "query") health.reason = "security.log_unavailable"; else health.lost_events = 2; }
        if (mode === "query") for (const record of message.records ?? []) {
          const kind = record.body.observation?.kind;
          if (kind?.type === "source_state_changed" && kind.source === "system_monitor") kind.reason = "security.log_unavailable";
        }
      }
      if (mode === "loss") {
        const heartbeat = messages.find((message) => message.heartbeat).heartbeat;
        const events = messages.find((message) => message.type === "events");
        const record = structuredClone(events.records[0]);
        record.seq = 40000; record.at.utc_ms = heartbeat.utc_ms;
        record.body.observation.source = "system_monitor";
        record.body.observation.kind = { type: "coverage_gap", source: "system_monitor", from_utc_ms: heartbeat.utc_ms - 60_000,
          to_utc_ms: heartbeat.utc_ms, lost_events: 2, reason: "events_lost" };
        events.records.unshift(record);
      }
      await request.respond({ status: 200, contentType: "application/json", body: JSON.stringify(messages) });
    });
    const url = `${server.url}/?demo=1&freeze=1&scene=optional_security&lang=en`;
    await failed.goto(`${url}#/overview`, { waitUntil: "networkidle0" });
    await failed.waitForSelector(".overview-summary__health.s-problem");
    assert.equal(await failed.$eval(".nav__health-count", (node) => node.textContent), "1", `${mode}: the genuine failure stays counted`);
    await failed.goto(`${url}#/health?tab=coverage`, { waitUntil: "networkidle0" });
    await failed.waitForSelector(".health-cov__svg .c-gap--hard");
    await failed.close();
  }
  assert.deepEqual(errors, []);
  console.log(`PASS ${layouts.length} layouts, 7 family filters each; stale OS inspection, original evidence, hostile metadata; 4 confirmed notification mute/remove layouts; 8 optional-source layouts and genuine query/loss controls; no service writes`);
} finally { await browser.close(); await server.close(); }
