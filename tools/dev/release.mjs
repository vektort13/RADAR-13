// Build the single-file Windows installer from a verified native package.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { plainPath, prepareInstaller } from "./prepare-installer.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const cargo = fs.readFileSync(path.join(root, "Cargo.toml"), "utf8");
const version = cargo.split("[workspace.package]")[1]?.split(/^\[/m)[0].match(/^version\s*=\s*"([^"]+)"/m)?.[1];
if (!version || !/^\d+\.\d+\.\d+$/.test(version)) throw new Error("Expected a stable workspace version X.Y.Z");
if (process.platform !== "win32") throw new Error("The Windows installer must be built on Windows");

const source = path.join(root, "target/dist", `RADAR-13-${version}`);
const out = path.join(root, "target/releases");
const name = `RADAR-13-${version}-setup-x64.exe`;
const executable = path.join(out, name);
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

function files(location, prefix = "") {
  return fs.readdirSync(location, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(location, entry.name);
    const relative = prefix + entry.name;
    if (entry.isSymbolicLink()) throw new Error(`Linked package member: ${relative}`);
    if (entry.isDirectory()) return files(full, `${relative}/`);
    if (!entry.isFile()) throw new Error(`Not a regular package member: ${relative}`);
    return [{ name: relative, bytes: fs.statSync(full).size, hash: sha256(fs.readFileSync(full)) }];
  });
}

plainPath(source);
plainPath(out);
const inventory = files(source);
for (const entry of inventory) {
  if (!entry.name.startsWith("payload/") && !["radar13-setup.exe", "payload.sha256"].includes(entry.name)) {
    throw new Error(`Unexpected package member: ${entry.name}`);
  }
}
const manifest = fs.readFileSync(path.join(source, "payload.sha256"), "utf8");
if (!manifest.startsWith("# RADAR-13 payload manifest 1\n") || !manifest.includes(`# version ${version}\n`)) throw new Error("Package version or manifest header differs");
const expected = new Map();
for (const line of manifest.split(/\r?\n/)) {
  if (!line || line.startsWith("#")) continue;
  const match = /^([0-9a-f]{64})  (payload\/.+)$/.exec(line);
  if (!match || expected.has(match[2])) throw new Error("Malformed or duplicate payload manifest member");
  expected.set(match[2], match[1]);
}
const payload = inventory.filter((entry) => entry.name.startsWith("payload/"));
if (payload.length !== expected.size) throw new Error("Payload file count differs from its manifest");
for (const entry of payload) if (expected.get(entry.name) !== entry.hash) throw new Error(`Payload mismatch: ${entry.name}`);
for (const required of ["radar13-setup.exe", "payload/LICENSE", "payload/THIRD-PARTY-NOTICES.txt", "payload/licenses/WebView2-SDK-LICENSE.txt", "payload/licenses/WebView2-Runtime-LICENSE.txt"]) {
  if (!inventory.some((entry) => entry.name === required)) throw new Error(`Missing installer member: ${required}`);
}

const { compiler, webview, lock } = await prepareInstaller();
fs.mkdirSync(out, { recursive: true });
const buildDirectory = fs.mkdtempSync(path.join(out, ".installer-"));
const builtExecutable = path.join(buildDirectory, name);
console.log(`Compiling RADAR-13 ${version}: ${inventory.length} verified files and the offline WebView2 runtime…`);
execFileSync(compiler, [
  "/Qp",
  `/DR13_VERSION=${version}`,
  `/DR13_PACKAGE_DIR=${source}`,
  `/DR13_WEBVIEW_INSTALLER=${webview}`,
  `/DR13_OUTPUT_DIR=${buildDirectory}`,
  path.join(root, "installer/windows/radar13.iss"),
], { cwd: root, windowsHide: true, stdio: "inherit", timeout: 20 * 60_000 });

plainPath(builtExecutable);
const bytes = fs.readFileSync(builtExecutable);
if (bytes.subarray(0, 2).toString() !== "MZ" || bytes.length < 10_000_000) throw new Error("Installer output is absent or malformed");
const hash = sha256(bytes);
plainPath(executable);
fs.renameSync(builtExecutable, executable);
fs.rmdirSync(buildDirectory);
fs.writeFileSync(path.join(out, "SHA256SUMS.txt"), `${hash}  ${name}\n`);
const commit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
const metadata = {
  version, commit, file: name, bytes: bytes.length, sha256: hash,
  verified_members: inventory.length, format: "single-exe-offline",
  compiler: { version: lock.inno.version, sha256: lock.inno.sha256 },
  webview2: { bytes: lock.webview2.bytes, sha256: lock.webview2.sha256 },
};
fs.writeFileSync(path.join(out, "release.json"), `${JSON.stringify(metadata, null, 2)}\n`);
console.log(JSON.stringify(metadata, null, 2));
