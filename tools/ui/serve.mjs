// RADAR-13 · static server for the interface folder (ui/).
//
// Development and screenshot tool only: the product loads the same files from
// disk through the WebView2 host and never listens on a socket.
//
//   node tools/ui/serve.mjs [--port 4713]
//
// Guarantees:
//   * binds to 127.0.0.1 only;
//   * serves files below ui/ and nothing else: the requested path is decoded,
//     normalised and must stay inside the root (no "..", no absolute paths,
//     no NUL, no alternate data streams, no backslashes);
//   * no directory listing: a directory answers with its index.html or 404;
//   * only GET and HEAD;
//   * the Host header must name this server (127.0.0.1 or localhost with its port):
//     a page on another site that rebinds its DNS name to 127.0.0.1 gets 421;
//   * a file path with a trailing slash ("/index.html/") is refused, not served as the file;
//   * every response carries an explicit MIME type and "nosniff".

import { createServer } from "node:http";
import { stat, readFile } from "node:fs/promises";
import { dirname, extname, join, normalize, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));

/** Absolute path of the ui/ folder of this repository. */
export const UI_ROOT = resolve(HERE, "..", "..", "ui");

const MIME = new Map([
  [".html", "text/html; charset=utf-8"],
  [".css", "text/css; charset=utf-8"],
  [".js", "text/javascript; charset=utf-8"],
  [".mjs", "text/javascript; charset=utf-8"],
  [".json", "application/json; charset=utf-8"],
  [".svg", "image/svg+xml"],
  [".png", "image/png"],
  [".ico", "image/x-icon"],
  [".woff2", "font/woff2"],
  [".txt", "text/plain; charset=utf-8"],
]);

/**
 * Maps a request URL to a file path inside `root`, or returns null when the
 * request must be refused. Pure: does not touch the file system.
 * @param {string} root absolute folder
 * @param {string} rawUrl request target as received (path and query)
 * @returns {string | null}
 */
export function resolveRequestPath(root, rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.startsWith("/")) return null;
  const pathOnly = rawUrl.split("?")[0].split("#")[0];
  let decoded;
  try {
    decoded = decodeURIComponent(pathOnly);
  } catch {
    return null;
  }
  // Refuse everything that is not a plain relative POSIX-style path.
  if (decoded.includes("\0") || decoded.includes("\\") || decoded.includes(":")) return null;
  const parts = decoded.split("/").filter((part) => part.length > 0);
  if (parts.some((part) => part === ".." || part === "." || part.startsWith(".") || part.endsWith(".") || part.endsWith(" "))) {
    return null;
  }
  const candidate = normalize(join(root, ...parts));
  const rootWithSep = root.endsWith(sep) ? root : root + sep;
  if (candidate !== root && !candidate.startsWith(rootWithSep)) return null;
  return candidate;
}

/**
 * Whether a Host header names this server: 127.0.0.1, localhost or [::1], with the listening port.
 * @param {string | undefined} host
 * @param {number | undefined} port
 */
export function hostAllowed(host, port) {
  if (typeof host !== "string" || !Number.isInteger(port)) return false;
  return [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`].includes(host.toLowerCase());
}

/**
 * Starts the server. Port 0 asks the system for a free port.
 * @param {{ root?: string, port?: number }} [options]
 * @returns {Promise<{ url: string, port: number, close: () => Promise<void> }>}
 */
export function startServer(options = {}) {
  const root = resolve(options.root ?? UI_ROOT);
  const port = options.port ?? 0;

  const server = createServer(async (req, res) => {
    const send = (status, body, type = "text/plain; charset=utf-8") => {
      res.writeHead(status, {
        "Content-Type": type,
        "Content-Length": Buffer.byteLength(body),
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Cross-Origin-Resource-Policy": "same-origin",
      });
      res.end(req.method === "HEAD" ? undefined : body);
    };

    if (req.method !== "GET" && req.method !== "HEAD") {
      res.setHeader("Allow", "GET, HEAD");
      return send(405, "method not allowed");
    }
    if (!hostAllowed(req.headers.host, server.address()?.port)) return send(421, "misdirected request");
    let filePath = resolveRequestPath(root, req.url ?? "");
    if (filePath === null) return send(400, "bad request");
    const trailingSlash = (req.url ?? "").split("?")[0].split("#")[0].endsWith("/");

    try {
      let info = await stat(filePath);
      if (info.isDirectory()) {
        filePath = join(filePath, "index.html");
        info = await stat(filePath);
      } else if (trailingSlash) return send(404, "not found");
      if (!info.isFile()) return send(404, "not found");
      const type = MIME.get(extname(filePath).toLowerCase());
      if (!type) return send(404, "not found");
      const body = await readFile(filePath);
      return send(200, body, type);
    } catch {
      return send(404, "not found");
    }
  });

  return new Promise((resolveStart, rejectStart) => {
    server.once("error", rejectStart);
    server.listen(port, "127.0.0.1", () => {
      const address = server.address();
      const actualPort = typeof address === "object" && address ? address.port : port;
      resolveStart({
        url: `http://127.0.0.1:${actualPort}`,
        port: actualPort,
        close: () =>
          new Promise((done) => {
            server.closeAllConnections?.();
            server.close(() => done());
          }),
      });
    });
  });
}

// Run directly: serve until interrupted.
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const portArg = process.argv.indexOf("--port");
  const port = portArg > 0 ? Number(process.argv[portArg + 1]) : 4713;
  const started = await startServer({ port: Number.isInteger(port) ? port : 4713 });
  console.log(`RADAR-13 interface: ${started.url}/index.html?demo=1`);
  console.log("Scenes: &scene=busy | calm | stale | lost | offline | untrusted | mismatch | hostile | queue | tampered   ·   &lang=en   ·   &freeze=1");
}
