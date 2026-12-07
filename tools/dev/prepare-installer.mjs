// Fetch pinned, signed build prerequisites. The runtime is redistributed unchanged.
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const lock = JSON.parse(fs.readFileSync(path.join(root, "tools/dev/prerequisites.lock.json"), "utf8"));
const powershell = path.join(process.env.SystemRoot ?? "C:/Windows", "System32/WindowsPowerShell/v1.0/powershell.exe");

export function plainPath(location) {
  for (let current = path.resolve(location); current; current = path.dirname(current)) {
    if (fs.existsSync(current) && fs.lstatSync(current).isSymbolicLink()) throw new Error(`Linked build path: ${current}`);
    if (path.dirname(current) === current) break;
  }
}

function hash(file) {
  return createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

function verifySignature(file, publisher) {
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$signature = Get-AuthenticodeSignature -LiteralPath $env:R13_PREREQUISITE_FILE",
    "if ($signature.Status -ne 'Valid') { throw 'Prerequisite signature is not valid' }",
    "if ($signature.SignerCertificate.Subject -notlike ('*O=' + $env:R13_PREREQUISITE_PUBLISHER + ',*')) { throw 'Unexpected prerequisite publisher' }",
  ].join("\n");
  execFileSync(powershell, ["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script], {
    cwd: root, stdio: "pipe", env: { ...process.env, R13_PREREQUISITE_FILE: file, R13_PREREQUISITE_PUBLISHER: publisher },
  });
}

async function acquire(spec, file) {
  plainPath(file);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  if (!fs.existsSync(file)) {
    console.log(`Downloading ${spec.file} from its publisher…`);
    const response = await fetch(spec.url, { signal: AbortSignal.timeout(10 * 60_000) });
    if (!response.ok || !response.body) throw new Error(`Download failed: ${response.status} ${spec.file}`);
    if (!response.url.startsWith("https://")) throw new Error("A prerequisite redirected away from HTTPS");
    const temporary = `${file}.part-${process.pid}`;
    plainPath(temporary);
    try {
      await pipeline(Readable.fromWeb(response.body), fs.createWriteStream(temporary, { flags: "wx" }));
      if (fs.statSync(temporary).size !== spec.bytes || hash(temporary) !== spec.sha256) throw new Error(`Downloaded prerequisite differs from its lock: ${spec.file}`);
      verifySignature(temporary, spec.publisher);
      fs.renameSync(temporary, file);
    } finally {
      if (fs.existsSync(temporary)) fs.unlinkSync(temporary);
    }
  }
  if (fs.statSync(file).size !== spec.bytes || hash(file) !== spec.sha256) throw new Error(`Cached prerequisite differs from its lock: ${spec.file}`);
  verifySignature(file, spec.publisher);
  return file;
}

export async function prepareInstaller() {
  if (process.platform !== "win32") throw new Error("The Windows installer must be built on Windows");
  const webview = await acquire(lock.webview2, path.join(root, "target/prerequisites", lock.webview2.file));
  const compilerDir = path.join(root, "target/tools", `inno-${lock.inno.version}`, "compiler");
  const compiler = process.env.R13_ISCC ? path.resolve(process.env.R13_ISCC) : path.join(compilerDir, "ISCC.exe");
  plainPath(compiler);
  if (!fs.existsSync(compiler)) {
    const setup = await acquire(lock.inno, path.join(root, "target/tools", `inno-${lock.inno.version}`, lock.inno.file));
    console.log(`Preparing Inno Setup ${lock.inno.version} in target/tools…`);
    execFileSync(setup, ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-", "/NOICONS", "/CURRENTUSER", "/TASKS=", `/DIR=${compilerDir}`], {
      cwd: root, windowsHide: true, stdio: "pipe", timeout: 120_000,
    });
  }
  if (!fs.existsSync(compiler)) throw new Error("Inno Setup did not provide ISCC.exe");
  verifySignature(compiler, lock.inno.publisher);
  return { compiler, webview, lock };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { compiler, webview } = await prepareInstaller();
  console.log(JSON.stringify({ compiler: path.relative(root, compiler), webview: path.relative(root, webview) }, null, 2));
}
