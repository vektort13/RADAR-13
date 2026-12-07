// Installs a pinned Rust toolchain into %LOCALAPPDATA%\Radar13Dev\rust\<version>
// without rustup. Intended for machines whose firewall blocks outbound traffic
// for new executables: every download is done by Node itself and verified
// against the SHA-256 published in the official channel manifest.
//
// Usage: node tools/dev/bootstrap-rust.mjs [--channel stable] [--force]
//
// On a machine with a normal rustup installation this script is not needed.

import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { Readable } from 'node:stream';

const TARGET = 'x86_64-pc-windows-msvc';
const COMPONENTS = ['rustc', 'cargo', 'rust-std', 'clippy-preview', 'rustfmt-preview'];
const DIST = 'https://static.rust-lang.org/dist';

const args = process.argv.slice(2);
const channel = args.includes('--channel') ? args[args.indexOf('--channel') + 1] : 'stable';
const force = args.includes('--force');

const devRoot = path.join(process.env.LOCALAPPDATA, 'Radar13Dev');
const rustRoot = path.join(devRoot, 'rust');
const dlDir = path.join(devRoot, 'downloads');
fs.mkdirSync(dlDir, { recursive: true });
fs.mkdirSync(rustRoot, { recursive: true });

function section(toml, header) {
  const start = toml.indexOf(`\n[${header}]\n`);
  if (start < 0) return null;
  const from = start + header.length + 4;
  const end = toml.indexOf('\n[', from);
  return toml.slice(from, end < 0 ? undefined : end);
}

function field(body, name) {
  const m = body.match(new RegExp(`^${name} = "([^"]*)"`, 'm'));
  return m ? m[1] : null;
}

async function download(url, file, sha256) {
  if (fs.existsSync(file) && hashFile(file) === sha256) {
    console.log(`  cached   ${path.basename(file)}`);
    return;
  }
  console.log(`  download ${url}`);
  const res = await fetch(url);
  if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
  await pipeline(Readable.fromWeb(res.body), fs.createWriteStream(file));
  const actual = hashFile(file);
  if (actual !== sha256) {
    fs.rmSync(file, { force: true });
    throw new Error(`SHA-256 mismatch for ${url}: expected ${sha256}, got ${actual}`);
  }
}

function hashFile(file) {
  const h = createHash('sha256');
  const fd = fs.openSync(file, 'r');
  const buf = Buffer.allocUnsafe(1 << 20);
  for (;;) {
    const n = fs.readSync(fd, buf, 0, buf.length, null);
    if (n === 0) break;
    h.update(buf.subarray(0, n));
  }
  fs.closeSync(fd);
  return h.digest('hex');
}

function copyTree(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, entry.name);
    const d = path.join(dst, entry.name);
    if (entry.isDirectory()) copyTree(s, d);
    else fs.copyFileSync(s, d);
  }
}

const manifestRes = await fetch(`${DIST}/channel-rust-${channel}.toml`);
if (!manifestRes.ok) throw new Error(`cannot fetch channel manifest: HTTP ${manifestRes.status}`);
const manifest = (await manifestRes.text()).replace(/\r\n/g, '\n');

const rustcBody = section(manifest, 'pkg.rustc');
const version = field(rustcBody, 'version').split(' ')[0];
const sysroot = path.join(rustRoot, version);
console.log(`Rust ${version} (${channel}) -> ${sysroot}`);

const marker = path.join(sysroot, '.r13-complete');
if (fs.existsSync(marker) && !force) {
  console.log('Already installed. Use --force to reinstall.');
} else {
  fs.rmSync(sysroot, { recursive: true, force: true });
  fs.mkdirSync(sysroot, { recursive: true });
  const tar = path.join(process.env.SystemRoot, 'System32', 'tar.exe');

  for (const comp of COMPONENTS) {
    const body = section(manifest, `pkg.${comp}.target.${TARGET}`);
    if (!body || field(body, 'available') === 'false') throw new Error(`component ${comp} unavailable for ${TARGET}`);
    const url = field(body, 'xz_url');
    const sha = field(body, 'xz_hash');
    const file = path.join(dlDir, path.basename(new URL(url).pathname));
    await download(url, file, sha);

    const stage = path.join(devRoot, 'stage', comp);
    fs.rmSync(stage, { recursive: true, force: true });
    fs.mkdirSync(stage, { recursive: true });
    console.log(`  extract  ${comp}`);
    execFileSync(tar, ['-xf', file, '-C', stage], { stdio: 'inherit' });

    const top = path.join(stage, fs.readdirSync(stage)[0]);
    const parts = fs.readFileSync(path.join(top, 'components'), 'utf8').split('\n').map((s) => s.trim()).filter(Boolean);
    for (const part of parts) {
      const partDir = path.join(top, part);
      for (const entry of fs.readdirSync(partDir, { withFileTypes: true })) {
        if (!entry.isDirectory()) continue; // skips manifest.in
        copyTree(path.join(partDir, entry.name), path.join(sysroot, entry.name));
      }
    }
    fs.rmSync(stage, { recursive: true, force: true });
  }
  fs.rmSync(path.join(devRoot, 'stage'), { recursive: true, force: true });
  fs.writeFileSync(marker, new Date().toISOString());
}

fs.writeFileSync(path.join(rustRoot, 'current.txt'), version);
const rustc = path.join(sysroot, 'bin', 'rustc.exe');
console.log(execFileSync(rustc, ['--version', '--verbose'], { encoding: 'utf8' }).trim());
console.log(`\nDone. Build with: tools\\dev\\cargo.cmd <args>`);
