// RADAR-13 · static rules of the interface code.
//
//   * Content-Security-Policy: no inline script, no inline style, no on*=
//     handlers in the pages; no innerHTML and friends in the scripts.
//   * Nothing is loaded from the network: no CDN, no remote font, no URL
//     outside the page's own folder.
//   * The request path of the development server never leaves ui/.
//   * Text is never smaller than 11 px; dark surfaces require the explicit Space theme.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { request as httpRequest } from "node:http";

import { hostAllowed, resolveRequestPath, startServer, UI_ROOT } from "../../tools/ui/serve.mjs";

const UI = fileURLToPath(new URL("../", import.meta.url));

function files(dir, extension) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...files(path, extension));
    else if (name.endsWith(extension)) out.push(path);
  }
  return out;
}
const read = (path) => readFileSync(path, "utf8");
const rel = (path) => path.slice(UI.length).replaceAll("\\", "/");
/** Code without comments (good enough for this code base: no comment markers inside strings that matter here). */
const stripComments = (text) => text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`\\])\/\/.*$/gm, "$1");

test("the pages carry a strict Content-Security-Policy and no inline code", () => {
  const pages = files(UI, ".html").filter((path) => !path.includes(`${sep}tests${sep}`));
  assert.ok(pages.length >= 2);
  for (const page of pages) {
    const html = read(page);
    const csp = html.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/);
    assert.ok(csp, `${rel(page)} has a CSP`);
    const policy = csp[1];
    for (const directive of ["default-src 'none'", "script-src 'self'", "style-src 'self'", "base-uri 'none'", "form-action 'none'"]) {
      assert.ok(policy.includes(directive), `${rel(page)}: ${directive}`);
    }
    assert.doesNotMatch(policy, /unsafe-inline|unsafe-eval|https?:|\*/, `${rel(page)}: nothing loosens the policy`);
    for (const script of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)) {
      assert.match(script[1], /\bsrc="[a-z0-9_./-]+"/, `${rel(page)}: a script without src`);
      assert.equal(script[2].trim(), "", `${rel(page)}: inline script`);
    }
    assert.doesNotMatch(html, /<style\b/i, `${rel(page)}: inline <style>`);
    assert.doesNotMatch(html, /\sstyle\s*=/i, `${rel(page)}: style attribute`);
    assert.doesNotMatch(html, /\son[a-z]+\s*=/i, `${rel(page)}: on* handler`);
  }
});

test("the scripts never build markup from strings", () => {
  const problems = [];
  for (const path of files(join(UI, "js"), ".js")) {
    const code = stripComments(read(path));
    for (const pattern of [/\.innerHTML\b/, /\.outerHTML\b/, /insertAdjacentHTML/, /document\.write/, /\beval\s*\(/, /new Function\s*\(/,
      /setAttribute\(\s*["'](style|srcdoc)["']/, /\.srcdoc\b/, /createContextualFragment/, /DOMParser/]) {
      if (pattern.test(code)) problems.push(`${rel(path)}: ${pattern}`);
    }
  }
  assert.deepEqual(problems, []);
});

test("nothing is loaded from the network", () => {
  const problems = [];
  const allowed = /^https?:\/\/www\.w3\.org\//; // XML namespaces, never fetched
  for (const path of [...files(join(UI, "js"), ".js"), ...files(join(UI, "styles"), ".css"), ...files(UI, ".html"), ...files(join(UI, "brand"), ".svg")]) {
    const code = path.endsWith(".js") ? stripComments(read(path)) : read(path);
    for (const match of code.matchAll(/(https?:)?\/\/[a-z0-9.-]+\.[a-z]{2,}[^\s"'`)]*/gi)) {
      if (match[1] && !allowed.test(match[0])) problems.push(`${rel(path)}: ${match[0]}`);
    }
    if (/@import\s+url\(\s*["']?https?:/i.test(code) || /url\(\s*["']?https?:/i.test(code)) problems.push(`${rel(path)}: remote url()`);
  }
  assert.deepEqual(problems, []);
});

test("no text in the stylesheets is set below 11 px", () => {
  const problems = [];
  for (const path of files(join(UI, "styles"), ".css")) {
    const css = read(path).replace(/\/\*[\s\S]*?\*\//g, "");
    for (const match of css.matchAll(/font(?:-size)?\s*:\s*([^;}]*)/g)) {
      for (const size of match[1].matchAll(/(?:^|[\s/])(\d+(?:\.\d+)?)px/g)) {
        // in the `font` shorthand the size comes before "/line-height"; a line height is not a text size
        const before = match[1].slice(0, size.index + size[0].length);
        if (/\/\s*\d+(?:\.\d+)?px$/.test(before.trim()) && before.includes("/")) continue;
        if (Number(size[1]) < 11) problems.push(`${rel(path)}: ${match[0].trim()}`);
      }
    }
    for (const token of css.matchAll(/--fs-[a-z]+\s*:\s*(\d+(?:\.\d+)?)px/g)) if (Number(token[1]) < 11) problems.push(`${rel(path)}: ${token[0]}`);
  }
  assert.deepEqual(problems, []);
});

test("the default theme stays light; Space styles are isolated behind an explicit choice", () => {
  const problems = [];
  for (const path of files(join(UI, "styles"), ".css")) {
    const css = read(path).replace(/\/\*[\s\S]*?\*\//g, "");
    if (/prefers-color-scheme\s*:\s*dark/.test(css)) problems.push(`${rel(path)}: a dark scheme`);
    if (rel(path) === "styles/space.css") {
      for (const rule of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
        if (!rule[1].trim().startsWith('html[data-theme="space"]')) problems.push(`${rel(path)}: unscoped Space rule: ${rule[1].trim()}`);
      }
      continue;
    }
    for (const match of css.matchAll(/background(?:-color)?\s*:\s*(#[0-9a-f]{3,8})\b/gi)) {
      const hex = match[1].slice(1);
      const full = hex.length === 3 ? [...hex].map((ch) => ch + ch).join("") : hex.slice(0, 6);
      const [r, g, b] = [0, 2, 4].map((at) => parseInt(full.slice(at, at + 2), 16) / 255);
      const lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
      if (lum < 0.12) problems.push(`${rel(path)}: ${match[0]} is a near-black surface`);
    }
  }
  assert.deepEqual(problems, []);
});

test("the development server never serves a file outside ui/", () => {
  const root = resolve(UI_ROOT);
  assert.equal(resolveRequestPath(root, "/index.html"), join(root, "index.html"));
  assert.equal(resolveRequestPath(root, "/js/main.js?demo=1#x"), join(root, "js", "main.js"));
  for (const evil of ["/../package.json", "/%2e%2e/package.json", "/js/..%2f..%2fpackage.json", "/..\\..\\x", "/C:/Windows/win.ini",
    "/.git/config", "/js/%00.js", "/%E0%A4%A", "relative.html", "/index.html.", "/index.html "]) {
    assert.equal(resolveRequestPath(root, evil), null, evil);
  }
});

test("the development server answers only to its own host name and refuses a file path with a trailing slash", async () => {
  assert.equal(hostAllowed("127.0.0.1:4713", 4713), true);
  assert.equal(hostAllowed("localhost:4713", 4713), true);
  assert.equal(hostAllowed("evil.example.net:4713", 4713), false, "a rebound DNS name");
  assert.equal(hostAllowed("127.0.0.1:80", 4713), false);
  assert.equal(hostAllowed(undefined, 4713), false);

  const server = await startServer({ port: 0 });
  try {
    const get = (path, host) => new Promise((done, fail) => {
      const request = httpRequest({ host: "127.0.0.1", port: server.port, path, method: "GET", headers: host ? { Host: host } : {} }, (response) => {
        response.resume();
        response.on("end", () => done(response.statusCode));
      });
      request.on("error", fail);
      request.end();
    });
    assert.equal(await get("/index.html"), 200);
    assert.equal(await get("/index.html", `rebound.example.net:${server.port}`), 421);
    assert.equal(await get("/index.html/"), 404);
    assert.equal(await get("/js/"), 404, "a folder without index.html");
  } finally {
    await server.close();
  }
});
