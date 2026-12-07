import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstat, mkdir, readFile, readdir, realpath, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Reports contain locations and categories only. Never print matched values.
const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const args = process.argv.slice(2);
const option = (name) => {
  const i = args.indexOf(name);
  if (i < 0) return null;
  if (!args[i + 1] || args[i + 1].startsWith("--")) throw new Error(`${name} needs a value`);
  return args[i + 1];
};

const rules = [
  ["private-key", /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/g],
  ["github-token", /\b(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{60,255})\b/g],
  ["aws-access-key", /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g],
  ["google-api-key", /\bAIza[0-9A-Za-z_-]{35}\b/g],
  ["slack-token", /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/g],
  ["stripe-secret", /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g],
  ["openai-api-key", /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,}\b/g],
  ["npm-token", /\bnpm_[A-Za-z0-9]{36}\b/g],
  ["azure-storage-key", /AccountKey=[A-Za-z0-9+/]{70,}={0,2}/g],
  ["url-credentials", /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/[^\s/@:]+:[^\s/@]{8,}@/g],
  ["literal-credential", /\b(?:password|passwd|api[_-]?key|access[_-]?token|client[_-]?secret|secret[_-]?key)\b["']?\s*[:=]\s*["']([^"'\r\n]{8,})["']/gi],
];
const placeholder = /^(?:example|test|fake|dummy|sample|placeholder|your[_-]|change[_-]?me|<|\$|process\.env\.|env\(|getenv|none|null|undefined|\*{3,}|x{8,})/i;

function findSecrets(source) {
  const found = [];
  for (const [kind, pattern] of rules) {
    pattern.lastIndex = 0;
    for (const match of source.matchAll(pattern)) {
      if (kind === "literal-credential") {
        const value = match[1];
        if (placeholder.test(value) || /^[a-z][a-z_]{0,30}$/.test(value)) continue;
      }
      found.push({ kind, line: source.slice(0, match.index).split("\n").length });
    }
  }
  return found;
}

if (args.includes("--self-test")) {
  const assert = (condition, message) => { if (!condition) throw new Error(message); };
  const samples = [
    ["github-token", "ghp_" + "Ab7".repeat(13)],
    ["private-key", "-----BEGIN " + "RSA PRIVATE KEY-----"],
    ["aws-access-key", "AKIA" + "A2".repeat(8)],
    ["literal-credential", 'password = "' + "Q8!pY7_9vT" + '"'],
    ["literal-credential", 'api_key = "' + "A8k".repeat(14) + '"'],
    ["url-credentials", "https://alice:" + "Q8!pY7_9vT" + "@example.test/"],
  ];
  for (const [kind, input] of samples) assert(findSecrets(input).some((x) => x.kind === kind), `missed ${kind}`);
  assert(findSecrets('password = "example-password"').length === 0, "placeholder was flagged");
  assert(findSecrets('const access_token = "token_name"').length === 0, "identifier was flagged");
  assert(findSecrets("// contact: security@example.test").length === 0, "email was flagged as a credential");
  console.log("Publication scanner self-test passed (6 positive, 3 negative cases).");
  process.exit(0);
}

const treeOption = option("--directory");
const scope = treeOption ? path.resolve(repo, treeOption) : repo;
const reportFile = path.resolve(repo, option("--report") ?? "target/publication-audit.json");
const files = [];
async function walk(dir, prefix = "") {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const relative = `${prefix}${entry.name}`;
    if (entry.isDirectory()) await walk(path.join(dir, entry.name), `${relative}/`);
    else files.push(relative);
  }
}
if (treeOption) await walk(scope);
else {
  const inventory = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard", "-z"], {
    cwd: repo, encoding: "utf8", maxBuffer: 64 * 1024 * 1024,
  });
  files.push(...inventory.split("\0").filter(Boolean));
}

const inventory = [];
const findings = [];
const review = [];
let textFiles = 0;
const rootReal = await realpath(scope);
for (const relative of [...new Set(files)].sort()) {
  const absolute = path.resolve(scope, relative);
  const stat = await lstat(absolute);
  if (stat.isSymbolicLink()) {
    findings.push({ file: relative, kind: "symbolic-link", reason: "Review the target before publishing." });
    continue;
  }
  const resolved = await realpath(absolute);
  const boundary = path.relative(rootReal, resolved);
  if (boundary.startsWith("..") || path.isAbsolute(boundary)) {
    findings.push({ file: relative, kind: "outside-scope" });
    continue;
  }
  if (!stat.isFile()) { findings.push({ file: relative, kind: "non-regular-file" }); continue; }
  if (stat.size > 100 * 1024 * 1024) {
    findings.push({ file: relative, kind: "github-file-limit", bytes: stat.size });
    inventory.push({ file: relative, bytes: stat.size, sha256: null, skipped: "github-file-limit" });
    continue;
  }
  if (stat.size > 10 * 1024 * 1024) review.push({ file: relative, kind: "large-file", bytes: stat.size });
  if (/(^|\/)(?:\.env(?:\.(?!example$|sample$)[^/]+)?|credentials(?:\.[^/]+)?|id_(?:rsa|ed25519|ecdsa)|\.npmrc|\.netrc)$/i.test(relative)
    || /\.(?:pem|pfx|p12|key|jks|keystore|etl|evtx|dmp|vhdx?|vmdk|qcow2?|bak)$/i.test(relative)) {
    findings.push({ file: relative, kind: "private-or-machine-artifact" });
  }
  if (/^(?:target|node_modules|\.devdata|docs\/audits|design\/(?:references|explorations)|lab\/results\/[^/]+\/raw)\//.test(relative)) {
    findings.push({ file: relative, kind: "local-generated-or-reference-artifact" });
  }
  if (/^docs\/(?:tz\/|src\/(?:lab\/|decisions\/|reference\/roadmap\.md$))/.test(relative)) {
    findings.push({ file: relative, kind: "internal-working-documentation" });
  }
  const bytes = await readFile(absolute);
  inventory.push({ file: relative, bytes: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") });
  if (!bytes.includes(0)) {
    textFiles++;
    const source = bytes.toString("utf8");
    for (const finding of findSecrets(source)) findings.push({ file: relative, ...finding });
    if (relative.endsWith(".md")) {
      const reports = /^#{1,6}[ \t]+(?:Что (?:проверено|осталось)|Проверки установленной версии|Чего [^\r\n]*(?:не доказывает|ждать нельзя))[^\r\n]*/gimu;
      for (const match of source.matchAll(reports)) {
        findings.push({ file: relative, kind: "working-report-heading", line: source.slice(0, match.index).split("\n").length });
      }
    }
    // Context review only: fixtures and Windows path tests deliberately contain these.
    if (/[A-Z]:\\{1,2}Users\\{1,2}[^\\\s"']+/i.test(source)) review.push({ file: relative, kind: "user-path-context" });
    if (/\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/.test(source)) review.push({ file: relative, kind: "private-ip-context" });
  }
}
const report = {
  schema: "radar13.publication-audit.v1",
  scope: treeOption ? path.relative(repo, scope).replaceAll("\\", "/") : "git-publication-inventory",
  generated_utc: new Date().toISOString(),
  ok: findings.length === 0,
  totals: { files: inventory.length, text_files: textFiles, bytes: inventory.reduce((sum, x) => sum + x.bytes, 0), findings: findings.length, review_contexts: review.length },
  findings,
  review_contexts: review,
  inventory,
};
await mkdir(path.dirname(reportFile), { recursive: true });
await writeFile(reportFile, `${JSON.stringify(report, null, 2)}\n`);
console.log(JSON.stringify({ ok: report.ok, ...report.totals, report: path.relative(repo, reportFile).replaceAll("\\", "/"), findings }, null, 2));
if (!report.ok) process.exitCode = 1;
