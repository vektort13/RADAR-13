// Builds an offline crates.io mirror ("local registry") for this workspace in
// %LOCALAPPDATA%\Radar13Dev\registry and points the dev CARGO_HOME at it.
//
// Why: on a machine whose firewall blocks outbound traffic for new executables
// cargo.exe cannot reach crates.io. Node can, so Node fetches the sparse index
// entries and the exact .crate files named in Cargo.lock, verifying each file
// against the checksum recorded in the index. Cargo itself stays offline.
//
// Usage: node tools/dev/mirror-crates.mjs
//
// Convention: every third-party dependency is declared once in the root
// Cargo.toml under [workspace.dependencies]; member crates use `workspace = true`.

import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const devRoot = path.join(process.env.LOCALAPPDATA, 'Radar13Dev');
const registry = path.join(devRoot, 'registry');
const indexDir = path.join(registry, 'index');
const cargoHome = path.join(devRoot, 'cargo-home');
const rustVersion = fs.readFileSync(path.join(devRoot, 'rust', 'current.txt'), 'utf8').trim();
const rustBin = path.join(devRoot, 'rust', rustVersion, 'bin');

fs.mkdirSync(indexDir, { recursive: true });
fs.mkdirSync(cargoHome, { recursive: true });

// ---------- semver (the subset Cargo requirements use) ----------

function parseVersion(text) {
  const m = text.match(/^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/);
  return m ? { major: +m[1], minor: +m[2], patch: +m[3], pre: m[4] ?? null } : null;
}

function compare(a, b) {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (a.pre === b.pre) return 0;
  if (a.pre === null) return 1;
  if (b.pre === null) return -1;
  return a.pre < b.pre ? -1 : 1;
}

function parsePartial(text) {
  const core = text.split('+')[0];
  const [numbers, pre = null] = core.split(/-(.+)/);
  const parts = numbers.split('.').map((p) => (p === '*' || p === 'x' || p === 'X' || p === '' ? null : +p));
  return { major: parts[0] ?? null, minor: parts[1] ?? null, patch: parts[2] ?? null, pre };
}

function comparatorMatches(comparator, v) {
  const m = comparator.match(/^(\^|~|>=|<=|=|>|<)?\s*(.+)$/);
  let op = m[1] ?? '^';
  const p = parsePartial(m[2]);
  if (p.major === null) return true; // "*"
  const lo = { major: p.major, minor: p.minor ?? 0, patch: p.patch ?? 0, pre: p.pre };
  const wildcard = m[2].includes('*');
  if (wildcard && !m[1]) op = '~';
  const lt = (hi) => compare(v, hi) < 0;
  const ge = () => compare(v, lo) >= 0;
  switch (op) {
    case '^': {
      let hi;
      if (p.major > 0 || p.minor === null) hi = { major: p.major + 1, minor: 0, patch: 0, pre: null };
      else if (p.minor > 0 || p.patch === null) hi = { major: 0, minor: p.minor + 1, patch: 0, pre: null };
      else hi = { major: 0, minor: 0, patch: p.patch + 1, pre: null };
      return ge() && lt(hi);
    }
    case '~': {
      const hi = p.minor === null
        ? { major: p.major + 1, minor: 0, patch: 0, pre: null }
        : { major: p.major, minor: p.minor + 1, patch: 0, pre: null };
      return ge() && lt(hi);
    }
    case '=':
      if (p.minor === null) return v.major === p.major;
      if (p.patch === null) return v.major === p.major && v.minor === p.minor;
      return compare(v, lo) === 0;
    case '>=': return ge();
    case '>': return compare(v, lo) > 0;
    case '<=': return compare(v, lo) <= 0;
    case '<': return compare(v, lo) < 0;
    default: return false;
  }
}

function satisfies(req, versionText) {
  const v = parseVersion(versionText);
  if (!v) return false;
  if (v.pre !== null && !req.includes('-')) return false;
  return req.split(',').map((c) => c.trim()).filter(Boolean).every((c) => comparatorMatches(c, v));
}

// ---------- index ----------

function indexPath(name) {
  const n = name.toLowerCase();
  if (n.length === 1) return `1/${n}`;
  if (n.length === 2) return `2/${n}`;
  if (n.length === 3) return `3/${n[0]}/${n}`;
  return `${n.slice(0, 2)}/${n.slice(2, 4)}/${n}`;
}

const indexCache = new Map();

async function loadIndex(name) {
  if (indexCache.has(name)) return indexCache.get(name);
  const rel = indexPath(name);
  const res = await fetch(`https://index.crates.io/${rel}`);
  if (!res.ok) throw new Error(`index entry for "${name}": HTTP ${res.status}`);
  const text = await res.text();
  const file = path.join(indexDir, ...rel.split('/'));
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  const entries = text.split('\n').filter(Boolean).map((line) => JSON.parse(line));
  indexCache.set(name, entries);
  return entries;
}

function bestMatch(entries, req) {
  let best = null;
  for (const e of entries) {
    if (e.yanked || !satisfies(req, e.vers)) continue;
    if (!best || compare(parseVersion(e.vers), parseVersion(best.vers)) > 0) best = e;
  }
  return best;
}

// ---------- workspace roots ----------

function workspaceDependencies() {
  const toml = fs.readFileSync(path.join(repo, 'Cargo.toml'), 'utf8').replace(/\r\n/g, '\n');
  const start = toml.indexOf('[workspace.dependencies]');
  if (start < 0) throw new Error('root Cargo.toml has no [workspace.dependencies] table');
  const rest = toml.slice(start + '[workspace.dependencies]'.length);
  const end = rest.search(/\n\[/);
  const body = end < 0 ? rest : rest.slice(0, end);
  const roots = [];
  for (const raw of body.split('\n')) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) continue;
    const m = line.match(/^([A-Za-z0-9_-]+)\s*=\s*(.+)$/);
    if (!m) continue;
    const value = m[2];
    if (/\bpath\s*=/.test(value)) continue; // workspace member, not a registry crate
    let req;
    let name = m[1];
    if (value.startsWith('"')) req = value.slice(1, value.indexOf('"', 1));
    else {
      const v = value.match(/version\s*=\s*"([^"]+)"/);
      if (!v) continue;
      req = v[1];
      const p = value.match(/package\s*=\s*"([^"]+)"/);
      if (p) name = p[1];
    }
    roots.push({ name, req });
  }
  return roots;
}

async function crawl(roots) {
  const visited = new Set();
  const queue = roots.map((r) => ({ ...r, depth: 0 }));
  while (queue.length) {
    const { name, req, depth } = queue.shift();
    const key = `${name}@${req}`;
    if (visited.has(key)) continue;
    visited.add(key);
    const entries = await loadIndex(name);
    const pick = bestMatch(entries, req);
    if (!pick) {
      console.warn(`  warn: nothing satisfies ${name} ${req}`);
      continue;
    }
    for (const dep of pick.deps ?? []) {
      if (dep.kind === 'dev') continue;
      if (dep.optional && depth > 0) continue; // feature-gated deps are added on demand below
      queue.push({ name: dep.package ?? dep.name, req: dep.req, depth: depth + 1 });
    }
  }
}

// ---------- cargo ----------

function cargo(args) {
  return spawnSync(path.join(rustBin, 'cargo.exe'), args, {
    cwd: repo,
    encoding: 'utf8',
    env: { ...process.env, PATH: `${rustBin};${process.env.PATH}`, CARGO_HOME: cargoHome },
  });
}

fs.writeFileSync(
  path.join(cargoHome, 'config.toml'),
  [
    '# Written by tools/dev/mirror-crates.mjs. Cargo never touches the network.',
    '[source.crates-io]',
    'replace-with = "r13-local"',
    '',
    '[source.r13-local]',
    `local-registry = "${registry.replace(/\\/g, '/')}"`,
    '',
  ].join('\n'),
);

const roots = workspaceDependencies();
console.log(`roots: ${roots.map((r) => `${r.name} ${r.req}`).join(', ')}`);
await crawl(roots);

for (let round = 1; round <= 60; round += 1) {
  const res = cargo(['generate-lockfile']);
  if (res.status === 0) break;
  const missing = [...res.stderr.matchAll(/no matching package (?:named|found)[^`]*`([A-Za-z0-9_-]+)`/g)].map((m) => m[1]);
  const fresh = missing.filter((name) => !indexCache.has(name));
  if (!fresh.length) {
    process.stderr.write(res.stderr);
    throw new Error('cargo generate-lockfile failed and no missing crate could be identified');
  }
  console.log(`  round ${round}: adding ${fresh.join(', ')}`);
  await crawl(fresh.map((name) => ({ name, req: '*' })));
}

const lock = fs.readFileSync(path.join(repo, 'Cargo.lock'), 'utf8').replace(/\r\n/g, '\n');
const packages = lock.split('[[package]]').slice(1).map((block) => ({
  name: block.match(/^name = "([^"]+)"/m)?.[1],
  version: block.match(/^version = "([^"]+)"/m)?.[1],
  source: block.match(/^source = "([^"]+)"/m)?.[1] ?? null,
  checksum: block.match(/^checksum = "([^"]+)"/m)?.[1] ?? null,
}));

let downloaded = 0;
let cached = 0;
let bytes = 0;
for (const pkg of packages) {
  if (!pkg.source || !pkg.source.startsWith('registry+')) continue;
  const file = path.join(registry, `${pkg.name}-${pkg.version}.crate`);
  if (fs.existsSync(file)) {
    const have = createHash('sha256').update(fs.readFileSync(file)).digest('hex');
    if (have === pkg.checksum) { cached += 1; continue; }
  }
  const res = await fetch(`https://static.crates.io/crates/${pkg.name}/${pkg.name}-${pkg.version}.crate`);
  if (!res.ok) throw new Error(`${pkg.name} ${pkg.version}: HTTP ${res.status}`);
  const data = Buffer.from(await res.arrayBuffer());
  const actual = createHash('sha256').update(data).digest('hex');
  if (actual !== pkg.checksum) throw new Error(`${pkg.name} ${pkg.version}: checksum mismatch`);
  fs.writeFileSync(file, data);
  downloaded += 1;
  bytes += data.length;
}
console.log(`crates: ${downloaded} downloaded (${(bytes / 1048576).toFixed(1)} MiB), ${cached} already present, registry at ${registry}`);
