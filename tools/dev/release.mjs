// Bundle an already verified Windows package and verify every ZIP member.
// Usage: npm run package && npm run release:bundle
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const cargo = fs.readFileSync(path.join(root, "Cargo.toml"), "utf8");
const version = cargo.split("[workspace.package]")[1]?.split(/^\[/m)[0].match(/^version\s*=\s*"([^"]+)"/m)?.[1];
if (!version || !/^\d+\.\d+\.\d+$/.test(version)) throw new Error("Expected a stable workspace version X.Y.Z");
if (process.platform !== "win32") throw new Error("Release bundling uses Windows PowerShell and .NET ZIP verification");

const folder = `RADAR-13-${version}`;
const source = path.join(root, "target/dist", folder);
const out = path.join(root, "target/releases");
const name = `${folder}-windows-x64.zip`;
const zip = path.join(out, name);
const temporary = path.join(out, `${folder}.tmp-${process.pid}.zip`);
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

function plainAncestors(location) {
  for (let current = path.resolve(location); current; current = path.dirname(current)) {
    if (fs.existsSync(current) && fs.lstatSync(current).isSymbolicLink()) throw new Error(`Linked path: ${current}`);
    if (path.dirname(current) === current) break;
  }
}
function files(location, prefix = "") {
  return fs.readdirSync(location, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(location, entry.name);
    const relative = prefix + entry.name;
    if (entry.isSymbolicLink()) throw new Error(`Linked file: ${relative}`);
    if (entry.isDirectory()) return files(full, `${relative}/`);
    if (!entry.isFile()) throw new Error(`Not a regular file: ${relative}`);
    return [{ name: relative, bytes: fs.statSync(full).size, hash: sha256(fs.readFileSync(full)) }];
  });
}

plainAncestors(source);
plainAncestors(out);
const inventory = files(source);
const manifest = fs.readFileSync(path.join(source, "payload.sha256"), "utf8");
if (!manifest.startsWith("# RADAR-13 payload manifest 1\n") || !manifest.includes(`# version ${version}\n`)) {
  throw new Error("Package version or manifest header differs");
}
const expectedPayload = new Map();
for (const line of manifest.split(/\r?\n/)) {
  if (!line || line.startsWith("#")) continue;
  const match = /^([0-9a-f]{64})  (payload\/.+)$/.exec(line);
  if (!match || expectedPayload.has(match[2])) throw new Error("Malformed or duplicate payload manifest member");
  expectedPayload.set(match[2], match[1]);
}
const payload = inventory.filter((entry) => entry.name.startsWith("payload/"));
if (payload.length !== expectedPayload.size) throw new Error("Payload file count differs from its manifest");
for (const entry of payload) if (expectedPayload.get(entry.name) !== entry.hash) throw new Error(`Payload mismatch: ${entry.name}`);
for (const required of ["radar13-setup.exe", "payload/LICENSE", "payload/THIRD-PARTY-NOTICES.txt", "payload/licenses/WebView2-SDK-LICENSE.txt"]) {
  if (!inventory.some((entry) => entry.name === required)) throw new Error(`Missing release member: ${required}`);
}

fs.mkdirSync(out, { recursive: true });
const shell = path.join(process.env.SystemRoot ?? "C:/Windows", "System32/WindowsPowerShell/v1.0/powershell.exe");
const script = [
  "$ErrorActionPreference = 'Stop'",
  "Add-Type -AssemblyName System.IO.Compression.FileSystem",
  "Compress-Archive -LiteralPath $env:R13_RELEASE_SOURCE -DestinationPath $env:R13_RELEASE_TEMP -CompressionLevel Optimal",
  "$releaseArchive = [IO.Compression.ZipFile]::OpenRead($env:R13_RELEASE_TEMP)",
  "try {",
  "  $releaseMembers = @($releaseArchive.Entries | Where-Object { -not $_.FullName.Replace([char]92,[char]47).EndsWith('/') } | ForEach-Object {",
  "    $releaseStream = $_.Open()",
  "    try { [pscustomobject]@{ name = $_.FullName.Replace([char]92,[char]47); bytes = $_.Length; hash = (Get-FileHash -InputStream $releaseStream -Algorithm SHA256).Hash.ToLowerInvariant() } } finally { $releaseStream.Dispose() }",
  "  })",
  "  ConvertTo-Json -InputObject $releaseMembers -Compress",
  "} finally { $releaseArchive.Dispose() }",
].join("\n");

try {
  const output = execFileSync(shell, ["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script], {
    cwd: root, encoding: "utf8", maxBuffer: 4 * 1024 * 1024,
    env: { ...process.env, R13_RELEASE_SOURCE: source, R13_RELEASE_TEMP: temporary },
  });
  const members = JSON.parse(output.replace(/^\uFEFF/, "").trim());
  const expected = new Map(inventory.map((entry) => [`${folder}/${entry.name}`, entry]));
  if (members.length !== expected.size) {
    const names = new Set(members.map((entry) => entry.name));
    const missing = [...expected.keys()].filter((entry) => !names.has(entry));
    throw new Error(`Archive has ${members.length} of ${expected.size} files; missing: ${missing.join(", ")}`);
  }
  for (const entry of members) {
    const original = expected.get(entry.name);
    if (!original || original.bytes !== entry.bytes || original.hash !== entry.hash) throw new Error(`Archive mismatch: ${entry.name}`);
    expected.delete(entry.name);
  }
  if (expected.size) throw new Error("Archive omitted package files");
  fs.renameSync(temporary, zip);
  const hash = sha256(fs.readFileSync(zip));
  fs.writeFileSync(path.join(out, "SHA256SUMS.txt"), `${hash}  ${name}\n`);
  let commit = null;
  try { commit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(); } catch { /* initial local preparation */ }
  const metadata = { version, commit, file: name, bytes: fs.statSync(zip).size, sha256: hash, verified_members: members.length };
  fs.writeFileSync(path.join(out, "release.json"), `${JSON.stringify(metadata, null, 2)}\n`);
  console.log(JSON.stringify(metadata, null, 2));
} finally {
  if (fs.existsSync(temporary)) fs.unlinkSync(temporary);
}
