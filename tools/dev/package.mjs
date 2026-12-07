#!/usr/bin/env node
// Builds the RADAR-13 package folder target/dist/RADAR-13-<version>/:
//
//   radar13-setup.exe        the installer (asks for elevation itself)
//   payload.sha256           SHA-256 of every file below payload/ (format: crates/r13-setup/src/manifest.rs)
//   payload/
//     radar13-service.exe    the service
//     radar13.exe            the window host
//     ui/                    the window's pages (ui/ of the repository without ui/tests)
//     docs/site/             the documentation site
//     LICENSE                GPL-3.0-or-later
//     THIRD-PARTY-NOTICES.txt
//
// Steps:
//   1. Release build of radar13-service, radar13 and radar13-setup through tools\dev\cargo.cmd
//      (--release --locked) into its own target folder (--target-dir, default target/package).
//   2. Check that THIRD-PARTY-NOTICES.txt names every crate of Cargo.lock as "name version".
//   3. Copy the files; a symbolic link anywhere in a copied folder stops the script.
//   4. Check every payload path against the installer's path rules and write payload.sha256.
//   5. Print the import tables of the three programs (DLLs loaded at start and delay-loaded),
//      the tree with sizes, and fail when radar13-setup.exe imports at start anything other
//      than kernel32.dll, ntdll.dll or API sets, or when radar13-service.exe or radar13.exe
//      imports a Visual C++ runtime DLL (vcruntime*, msvcp*): both link the runtime statically
//      (crates/r13-service/build.rs, crates/r13-ui/build.rs), so the package needs no Visual
//      C++ redistributable and carries no runtime DLL. radar13.exe must not import
//      WebView2Loader.dll either (the loader is linked statically).
//
// Usage: node tools/dev/package.mjs [--target-dir DIR] [--offline] [--no-build]
//   --no-build  assemble from an existing release build in the target folder.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const PROGRAMS = [
  { pkg: "r13-service", bin: "radar13-service", place: "payload" },
  { pkg: "r13-ui", bin: "radar13", place: "payload" },
  { pkg: "r13-setup", bin: "radar13-setup", place: "root" },
];
const MANIFEST_HEADER = "# RADAR-13 payload manifest 1";
const MAX_MANIFEST_FILES = 8192;
const MAX_PATH_CHARS = 180;
const RESERVED = new Set([
  "con", "prn", "aux", "nul",
  "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
  "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
]);

function fail(message) {
  console.error(`package: ${message}`);
  process.exit(1);
}

function parseArgs(argv) {
  const options = { targetDir: path.join("target", "package"), offline: false, build: true };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--target-dir") {
      const value = argv[i + 1];
      if (!value) fail("--target-dir needs a value");
      options.targetDir = value;
      i += 1;
    } else if (arg === "--offline") {
      options.offline = true;
    } else if (arg === "--no-build") {
      options.build = false;
    } else {
      fail(`unknown argument ${JSON.stringify(arg)}; usage: node tools/dev/package.mjs [--target-dir DIR] [--offline] [--no-build]`);
    }
  }
  return options;
}

function workspaceVersion() {
  const text = fs.readFileSync(path.join(ROOT, "Cargo.toml"), "utf8");
  const section = text.split(/^\[workspace\.package\]\s*$/m)[1] ?? "";
  const match = section.split(/^\[/m)[0].match(/^version\s*=\s*"([^"]+)"/m);
  if (!match) fail("no version in [workspace.package] of Cargo.toml");
  return match[1];
}

function build(options) {
  const args = ["build", "--release", "--locked", "--target-dir", options.targetDir];
  if (options.offline) args.push("--offline");
  for (const program of PROGRAMS) args.push("-p", program.pkg);
  for (const program of PROGRAMS) args.push("--bin", program.bin);
  const cmd = path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "cmd.exe");
  const managed = process.env.LOCALAPPDATA && fs.existsSync(path.join(process.env.LOCALAPPDATA, "Radar13Dev", "rust", "current.txt"));
  const cargo = managed ? path.join("tools", "dev", "cargo.cmd") : "cargo";
  console.log(`> ${cargo} ${args.join(" ")}`);
  const result = spawnSync(cmd, ["/d", "/c", cargo, ...args], {
    cwd: ROOT,
    stdio: "inherit",
  });
  if (result.error) fail(`cargo could not be started: ${result.error.message}`);
  if (result.status !== 0) fail(`cargo build failed with exit code ${result.status}`);
}

/** Every package of Cargo.lock as "name version", local crates excluded. */
function lockedCrates() {
  const text = fs.readFileSync(path.join(ROOT, "Cargo.lock"), "utf8");
  const crates = [];
  for (const block of text.split("[[package]]").slice(1)) {
    const name = block.match(/^name = "([^"]+)"/m)?.[1];
    const version = block.match(/^version = "([^"]+)"/m)?.[1];
    if (name && version && /^source = /m.test(block)) crates.push(`${name} ${version}`);
  }
  return crates;
}

function checkNotices() {
  const notices = fs.readFileSync(path.join(ROOT, "THIRD-PARTY-NOTICES.txt"), "utf8");
  const normalised = notices.replace(/[ \t]+/g, " ");
  const missing = lockedCrates().filter((entry) => !normalised.includes(entry));
  if (missing.length > 0) fail(`THIRD-PARTY-NOTICES.txt does not name: ${missing.join(", ")}`);
  return lockedCrates().length;
}

function refuseLinks(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) fail(`${full} is a link; the package copies plain files only`);
    if (entry.isDirectory()) refuseLinks(full);
  }
}

function copyTree(from, to, skipTopLevel = []) {
  refuseLinks(from);
  fs.cpSync(from, to, {
    recursive: true,
    dereference: false,
    errorOnExist: true,
    force: false,
    filter: (source) => {
      const relative = path.relative(from, source);
      const top = relative.split(path.sep)[0];
      return !skipTopLevel.includes(top);
    },
  });
}

/** Files below dir as "/"-separated relative paths. */
function listFiles(dir, prefix = "") {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listFiles(full, relative));
    else if (entry.isFile()) out.push(relative);
    else fail(`${full} is neither a file nor a folder`);
  }
  return out;
}

/** The installer's path rules (crates/r13-setup/src/manifest.rs, check_path). */
function checkPath(relative) {
  if (relative.length === 0 || [...relative].length > MAX_PATH_CHARS) return "empty or too long";
  for (const segment of relative.split("/")) {
    if (segment === "" || segment === "." || segment === "..") return `segment ${JSON.stringify(segment)}`;
    if (segment.endsWith(".") || segment.endsWith(" ")) return `segment ${JSON.stringify(segment)} ends with a dot or a space`;
    if (/[\\:*?"<>|\u0000-\u001f\u007f]/.test(segment)) return `segment ${JSON.stringify(segment)} has a forbidden character`;
    if (RESERVED.has(segment.split(".")[0].toLowerCase().trimEnd())) return `segment ${JSON.stringify(segment)} is a device name`;
  }
  return null;
}

function sha256(file) {
  return createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

function writeManifest(dist, version) {
  const payload = path.join(dist, "payload");
  const files = listFiles(payload).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (files.length > MAX_MANIFEST_FILES) fail(`payload holds ${files.length} files, more than ${MAX_MANIFEST_FILES}`);
  const seen = new Set();
  const lines = [MANIFEST_HEADER, `# version ${version}`];
  let bytes = 0;
  for (const relative of files) {
    const problem = checkPath(relative);
    if (problem) fail(`payload/${relative}: ${problem}`);
    const lower = relative.toLowerCase();
    if (seen.has(lower)) fail(`payload/${relative} differs from another path only in letter case`);
    seen.add(lower);
    const full = path.join(payload, ...relative.split("/"));
    bytes += fs.statSync(full).size;
    lines.push(`${sha256(full)}  payload/${relative}`);
  }
  fs.writeFileSync(path.join(dist, "payload.sha256"), `${lines.join("\n")}\n`, "utf8");
  return { count: files.length, bytes };
}

// ------------------------------------------------------------ PE import tables

function peImports(file) {
  const bytes = fs.readFileSync(file);
  const u16 = (at) => bytes.readUInt16LE(at);
  const u32 = (at) => bytes.readUInt32LE(at);
  const pe = u32(0x3c);
  if (bytes.toString("latin1", pe, pe + 4) !== "PE\0\0") fail(`${file} is not a PE file`);
  const coff = pe + 4;
  const sectionCount = u16(coff + 2);
  const optional = coff + 20;
  if (u16(optional) !== 0x20b) fail(`${file} is not PE32+`);
  const directories = (index) => [u32(optional + 112 + index * 8), u32(optional + 116 + index * 8)];
  const table = optional + u16(coff + 16);
  const sections = [];
  for (let i = 0; i < sectionCount; i += 1) {
    const at = table + i * 40;
    sections.push({ va: u32(at + 12), vsize: u32(at + 8), raw: u32(at + 20), rsize: u32(at + 16) });
  }
  const offset = (rva) => {
    const section = sections.find((s) => rva >= s.va && rva < s.va + Math.max(s.vsize, s.rsize));
    if (!section) fail(`${file}: RVA ${rva} in no section`);
    return rva - section.va + section.raw;
  };
  const cString = (rva) => {
    const start = offset(rva);
    return bytes.toString("latin1", start, bytes.indexOf(0, start)).toLowerCase();
  };
  const names = (directory, stride, nameAt) => {
    const [rva] = directories(directory);
    const out = [];
    if (rva === 0) return out;
    for (let i = 0; i < 512; i += 1) {
      const name = u32(offset(rva) + i * stride + nameAt);
      if (name === 0) return out;
      out.push(cString(name));
    }
    fail(`${file}: too many import descriptors`);
    return out;
  };
  return { atStart: [...new Set(names(1, 20, 12))], delayed: [...new Set(names(13, 32, 4))] };
}

// ------------------------------------------------------------ output

function sizeText(bytes) {
  const exact = bytes.toLocaleString("en-US");
  if (bytes >= 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(2)} MiB (${exact} bytes)`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB (${exact} bytes)`;
  return `${exact} bytes`;
}

function treeSize(dir) {
  let bytes = 0;
  let count = 0;
  for (const relative of listFiles(dir)) {
    bytes += fs.statSync(path.join(dir, ...relative.split("/"))).size;
    count += 1;
  }
  return { bytes, count };
}

function printTree(dist) {
  const name = path.basename(dist);
  const total = treeSize(dist);
  const rows = [[`${name}/`, `${total.count} files, ${sizeText(total.bytes)}`]];
  const add = (label, full) => {
    const stat = fs.statSync(full);
    if (stat.isDirectory()) {
      const size = treeSize(full);
      rows.push([label, `${size.count} files, ${sizeText(size.bytes)}`]);
    } else {
      rows.push([label, sizeText(stat.size)]);
    }
  };
  add("  radar13-setup.exe", path.join(dist, "radar13-setup.exe"));
  add("  payload.sha256", path.join(dist, "payload.sha256"));
  add("  payload/", path.join(dist, "payload"));
  for (const entry of ["radar13-service.exe", "radar13.exe", "LICENSE", "THIRD-PARTY-NOTICES.txt"]) {
    add(`    ${entry}`, path.join(dist, "payload", entry));
  }
  add("    ui/", path.join(dist, "payload", "ui"));
  for (const entry of fs.readdirSync(path.join(dist, "payload", "ui")).sort()) {
    add(`      ${entry}${fs.statSync(path.join(dist, "payload", "ui", entry)).isDirectory() ? "/" : ""}`, path.join(dist, "payload", "ui", entry));
  }
  add("    docs/site/", path.join(dist, "payload", "docs", "site"));
  for (const entry of fs.readdirSync(path.join(dist, "payload", "docs", "site")).sort()) {
    add(`      ${entry}${fs.statSync(path.join(dist, "payload", "docs", "site", entry)).isDirectory() ? "/" : ""}`, path.join(dist, "payload", "docs", "site", entry));
  }
  const width = Math.max(...rows.map(([label]) => label.length)) + 2;
  for (const [label, size] of rows) console.log(`${label.padEnd(width)}${size}`);
}

// ------------------------------------------------------------ main

const options = parseArgs(process.argv.slice(2));
const version = workspaceVersion();
if (options.build) build(options);
const release = path.resolve(ROOT, options.targetDir, "release");
for (const program of PROGRAMS) {
  if (!fs.existsSync(path.join(release, `${program.bin}.exe`))) fail(`${program.bin}.exe is not in ${release}; build first`);
}
const crateCount = checkNotices();

const distRoot = path.join(ROOT, "target", "dist");
const dist = path.join(distRoot, `RADAR-13-${version}`);
if (path.relative(distRoot, dist).startsWith("..")) fail("the package folder must be below target/dist");
fs.rmSync(dist, { recursive: true, force: true });
fs.mkdirSync(path.join(dist, "payload", "docs"), { recursive: true });
for (const program of PROGRAMS) {
  const to = program.place === "root" ? path.join(dist, `${program.bin}.exe`) : path.join(dist, "payload", `${program.bin}.exe`);
  fs.copyFileSync(path.join(release, `${program.bin}.exe`), to, fs.constants.COPYFILE_EXCL);
}
copyTree(path.join(ROOT, "ui"), path.join(dist, "payload", "ui"), ["tests"]);
copyTree(path.join(ROOT, "docs", "site"), path.join(dist, "payload", "docs", "site"));
for (const file of ["LICENSE", "THIRD-PARTY-NOTICES.txt"]) {
  fs.copyFileSync(path.join(ROOT, file), path.join(dist, "payload", file), fs.constants.COPYFILE_EXCL);
}
copyTree(path.join(ROOT, "licenses"), path.join(dist, "payload", "licenses"));
const manifest = writeManifest(dist, version);

console.log("");
console.log(`THIRD-PARTY-NOTICES.txt names all ${crateCount} registry crates of Cargo.lock.`);
console.log(`payload.sha256: ${manifest.count} files, ${sizeText(manifest.bytes)}`);
console.log("");
console.log("Import tables:");
const problems = [];
for (const program of PROGRAMS) {
  const file = program.place === "root" ? path.join(dist, `${program.bin}.exe`) : path.join(dist, "payload", `${program.bin}.exe`);
  const imports = peImports(file);
  console.log(`  ${program.bin}.exe`);
  console.log(`    at start:     ${imports.atStart.join(", ")}`);
  console.log(`    delay-loaded: ${imports.delayed.length ? imports.delayed.join(", ") : "(none)"}`);
  const runtimeDlls = imports.atStart.filter((name) => name.startsWith("vcruntime") || name.startsWith("msvcp"));
  if (program.bin === "radar13-setup") {
    const extra = imports.atStart.filter((name) => name !== "kernel32.dll" && name !== "ntdll.dll" && !name.startsWith("api-ms-win-"));
    if (extra.length) problems.push(`radar13-setup.exe loads ${extra.join(", ")} at start`);
  } else {
    // The service (LocalSystem) and the window host (every logon) link the C runtime statically
    // (crates/r13-service/build.rs, crates/r13-ui/build.rs): no Visual C++ redistributable needed.
    if (runtimeDlls.length) problems.push(`${program.bin}.exe imports ${runtimeDlls.join(", ")}; it must link the C runtime statically`);
    const loader = [...imports.atStart, ...imports.delayed].filter((name) => name === "webview2loader.dll");
    if (loader.length) problems.push(`${program.bin}.exe imports WebView2Loader.dll; the loader must be linked statically`);
  }
}
console.log("");
printTree(dist);
console.log("");
console.log(`Package: ${path.relative(ROOT, dist)}`);
if (problems.length) fail(problems.join("; "));
