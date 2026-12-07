//! Live self-checks of the `radar13` binary.
//!
//! * [`live_selfcheck_follows_the_service_until_it_is_lost`] starts the fake
//!   service of `common/fake_service.rs` on a unique developer pipe and runs
//!   `radar13 --dev --pipe NAME --self-check OUT.png`. The host's trace of
//!   what it posted to the page must show the service's life in order:
//!   hello, connected, welcome, fresh, the event, stale, lost, disconnected.
//! * [`live_selfcheck_relays_page_requests_to_a_live_service`] keeps the
//!   fake alive and checks that the page's own requests reach the service and
//!   the answers reach the page, and that the fake's prompt sequence (a
//!   prompt with a withheld choice, a replacement by `seq`, a close) leaves
//!   exactly one open prompt in the host.
//! * [`live_hostile_page_is_contained`] runs the self-check on a temporary
//!   ui folder whose page tries to leave its origin (fetches, an image,
//!   WebSockets to two loopback listeners of the test, a new window, a frame,
//!   navigations) and to send a host-owned message. Every attempt must be
//!   refused, no listener may see a connection, and the page must stay on
//!   `https://radar13.ui/`.
//!
//! They start WebView2 and create named pipes (the built-in developer pipe
//! policy needs an elevated creator), so they are ignored by default:
//! `cargo test -p r13-ui --test live_selfcheck -- --ignored --test-threads 1`.
//! Each run is one child process with its own deadline; the child is killed
//! when the deadline passes. The screenshots stay in Cargo's per-target
//! temporary folder (`CARGO_TARGET_TMPDIR`) for a look; the temporary ui
//! folder is removed.

mod common;

use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use common::fake_service::{FakeService, Script};
use r13_winsec::pipe::PipePolicy;
use serde_json::Value;

fn unique(label: &str) -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    format!("{label}-{}-{}-{nanos}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed))
}

fn unique_pipe(label: &str) -> String {
    format!(r"\\.\pipe\radar13-test-{}", unique(label))
}

fn shot_path(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    std::fs::create_dir_all(&dir).unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
    let path = dir.join(name);
    let _ = std::fs::remove_file(&path);
    path
}

/// What one `radar13` run printed.
struct Finished {
    code: i32,
    report: Value,
}

/// Runs `radar13 args…`, kills it after `limit`, and parses the JSON line it
/// prints.
fn run_radar13(args: &[&str], limit: Duration) -> Finished {
    run_radar13_with_hook(args, limit, |_| {})
}

fn run_radar13_with_hook(args: &[&str], limit: Duration, hook: impl FnOnce(u32)) -> Finished {
    let mut child = Command::new(env!("CARGO_BIN_EXE_radar13"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("start radar13: {error}"));
    let readers: Vec<_> = [
        child.stdout.take().map(|pipe| Box::new(pipe) as Box<dyn Read + Send>),
        child.stderr.take().map(|pipe| Box::new(pipe) as Box<dyn Read + Send>),
    ]
    .into_iter()
    .map(|pipe| {
        std::thread::spawn(move || {
            let mut text = String::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_string(&mut text);
            }
            text
        })
    })
    .collect();
    let start = Instant::now();
    hook(child.id());
    let status = loop {
        if let Some(status) = child.try_wait().unwrap_or_else(|error| panic!("wait: {error}")) {
            break Some(status);
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut texts = readers.into_iter().map(|reader| reader.join().unwrap_or_default());
    let stdout = texts.next().unwrap_or_default();
    let stderr = texts.next().unwrap_or_default();
    let Some(status) = status else {
        panic!("radar13 did not finish within {limit:?}\nstdout: {stdout}\nstderr: {stderr}");
    };
    let line = stdout.lines().rev().find(|line| line.trim_start().starts_with('{')).unwrap_or_default();
    let report: Value = serde_json::from_str(line)
        .unwrap_or_else(|error| panic!("no JSON line ({error})\nstdout: {stdout}\nstderr: {stderr}"));
    assert_eq!(
        report.pointer("/sound/runtime_allowed"),
        Some(&Value::Bool(false)),
        "self-check must stay quiet: {report:#}"
    );
    assert_eq!(report.pointer("/sound/requests"), Some(&Value::from(0)), "self-check must not call audio: {report:#}");
    assert_eq!(report.pointer("/sound/played"), Some(&Value::from(0)), "self-check must not play audio: {report:#}");
    Finished { code: status.code().unwrap_or(-1), report }
}

fn fault_recovery(kind: &str, page: &str) {
    use std::os::windows::process::CommandExt;

    let png = shot_path(&format!("{}.png", unique(&format!("recover-{kind}"))));
    let finished = run_radar13_with_hook(
        &["--demo", "--self-check", png.to_str().expect("PNG path"), "--self-check-ms", "10000", "--page", page],
        Duration::from_secs(40),
        |host| {
            let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/common/browser_fault.ps1");
            let fault = Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-File"])
                .arg(script)
                .args(["-HostProcessId", &host.to_string(), "-Kind", kind])
                .creation_flags(0x0800_0000) // CREATE_NO_WINDOW: this helper has no interactive UI.
                .output()
                .expect("fault-injection helper");
            assert!(fault.status.success(), "{}", String::from_utf8_lossy(&fault.stderr));
        },
    );
    // Self-check still reports the injected failure. Recovery must restore
    // the document without disguising the fault as an error-free run.
    assert_eq!(finished.code, 1, "{}", finished.report);
    assert!(
        (1..=3).contains(&finished.report["blocked"]["browser_restarts"].as_u64().unwrap_or(0)),
        "{}",
        finished.report
    );
    assert!(finished.report["blocked"]["process_failures"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(finished.report["page_report"]["ready_state"], "complete", "{}", finished.report);
    assert!(finished.report["page_report"]["text_chars"].as_u64().unwrap_or(0) >= 50);
    assert_eq!(finished.report["png_written"], true);
    assert_eq!(finished.report["profile_removed"], true);
    assert_eq!(finished.report["capture_excluded"], false);
    assert!(finished.report["hardening"].as_object().expect("hardening steps").values().all(|value| value == true));
}

#[test]
#[ignore = "live: starts WebView2 and terminates its own self-check renderer"]
fn live_main_recovers_after_its_renderer_exits() {
    fault_recovery("renderer", "main");
}

#[test]
#[ignore = "live: starts WebView2 and terminates its own self-check browser process"]
fn live_popup_recovers_after_its_browser_exits() {
    fault_recovery("browser", "popup");
}

fn kinds(report: &Value) -> Vec<String> {
    report
        .get("posted")
        .and_then(Value::as_array)
        .map(|entries| {
            entries.iter().filter_map(|entry| entry.get("kind").and_then(Value::as_str).map(str::to_string)).collect()
        })
        .unwrap_or_default()
}

/// Asserts that `wanted` appears in `seen` in this order (other kinds may
/// come between).
fn assert_in_order(seen: &[String], wanted: &[&str], report: &Value) {
    let mut from = 0;
    for kind in wanted {
        match seen.iter().skip(from).position(|candidate| candidate == kind) {
            Some(index) => from += index + 1,
            None => panic!("`{kind}` missing after position {from} of {seen:?}\n{report:#}"),
        }
    }
}

fn probe_text(report: &Value, name: &str) -> Option<String> {
    report.pointer(&format!("/page_report/probe/{name}")).and_then(Value::as_str).map(str::to_string)
}

fn counter(report: &Value, name: &str) -> u64 {
    report.pointer(&format!("/blocked/{name}")).and_then(Value::as_u64).unwrap_or(0)
}

fn png_is_written(report: &Value, path: &Path) {
    assert_eq!(report.get("png_written"), Some(&Value::Bool(true)), "{report:#}");
    let bytes = std::fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n") && bytes.len() > 10_000, "{} bytes", bytes.len());
}

#[test]
#[ignore = "live: starts WebView2 and creates a named pipe; needs an elevated shell"]
fn live_selfcheck_follows_the_service_until_it_is_lost() {
    let pipe = unique_pipe("ui-lost");
    let policy = PipePolicy::developer_for_current_user().unwrap_or_else(|error| panic!("developer policy: {error}"));
    let mut script =
        Script::welcome_heartbeats_event_silence(Duration::from_millis(2_500), Duration::from_millis(6_500));
    script.start_on_first_status = true;
    let fake = FakeService::start(&pipe, &policy, script).unwrap_or_else(|error| panic!("fake service: {error}"));
    let png = shot_path("selfcheck-lost.png");
    let out = png.to_string_lossy().into_owned();

    let run = run_radar13(
        &["--dev", "--pipe", &pipe, "--self-check", &out, "--self-check-ms", "12000"],
        Duration::from_secs(90),
    );
    let seen = fake.finish();
    let report = run.report;
    println!("{report:#}");
    assert_eq!(run.code, 0, "{report:#}");
    assert_eq!(report.get("ok"), Some(&Value::Bool(true)), "{report:#}");
    assert_eq!(report.get("ready_source").and_then(Value::as_str), Some("bridge"), "{report:#}");
    assert_eq!(report.get("mode").and_then(Value::as_str), Some("service"), "{report:#}");
    assert!(seen.error.is_none(), "fake: {:?}", seen.error);
    assert_eq!(seen.received.first().map(String::as_str), Some("hello"), "{:?}", seen.received);
    assert!(seen.received.iter().any(|kind| kind == "get_status"), "{:?}", seen.received);

    let kinds = kinds(&report);
    assert_in_order(
        &kinds,
        &[
            "hello",
            "link:connected",
            "msg:welcome",
            "fresh:ok",
            "msg:event",
            "fresh:stale_heartbeat",
            "link:lost",
            "fresh:disconnected",
        ],
        &report,
    );
    // The page never saw the service as fresh after it went stale.
    let stale = kinds.iter().position(|kind| kind == "fresh:stale_heartbeat").unwrap_or(0);
    assert!(!kinds.iter().skip(stale).any(|kind| kind == "fresh:ok"), "{kinds:?}");
    // After the loss the pipe is gone: the host retries and finds no service.
    assert_eq!(report.get("link").and_then(Value::as_str), Some("no_service"), "{report:#}");
    assert_eq!(report.pointer("/fresh/fresh"), Some(&Value::Bool(false)), "{report:#}");
    assert_eq!(report.get("capture_excluded"), Some(&Value::Bool(false)), "{report:#}");
    assert_eq!(report.get("display_affinity"), Some(&Value::from(0)), "{report:#}");
    assert_eq!(counter(&report, "navigations"), 0, "{report:#}");
    assert_eq!(counter(&report, "requests"), 0, "{report:#}");
    assert_eq!(report.get("profile_removed"), Some(&Value::Bool(true)), "{report:#}");
    png_is_written(&report, &png);
}

#[test]
#[ignore = "live: starts WebView2 and creates a named pipe; needs an elevated shell"]
fn live_selfcheck_relays_page_requests_to_a_live_service() {
    let pipe = unique_pipe("ui-live");
    let policy = PipePolicy::developer_for_current_user().unwrap_or_else(|error| panic!("developer policy: {error}"));
    let mut script = Script::welcome_heartbeats_event_silence(Duration::from_secs(60), Duration::from_secs(1));
    script.prompts = true;
    let fake = FakeService::start(&pipe, &policy, script).unwrap_or_else(|error| panic!("fake service: {error}"));
    let png = shot_path("selfcheck-connected.png");
    let out = png.to_string_lossy().into_owned();

    let run = run_radar13(
        &["--dev", "--pipe", &pipe, "--exclude-from-capture", "--self-check", &out, "--self-check-ms", "3000"],
        Duration::from_secs(60),
    );
    let seen = fake.finish();
    let report = run.report;
    println!("{report:#}\nservice received: {:?}", seen.received);
    assert_eq!(run.code, 0, "{report:#}");
    assert!(seen.error.is_none(), "fake: {:?}", seen.error);
    assert_eq!(report.get("link").and_then(Value::as_str), Some("connected"), "{report:#}");
    assert_eq!(report.pointer("/fresh/fresh"), Some(&Value::Bool(true)), "{report:#}");
    assert_eq!(report.get("capture_excluded"), Some(&Value::Bool(true)), "{report:#}");
    assert_eq!(report.get("display_affinity"), Some(&Value::from(0x11)), "{report:#}");
    // The page asked for something of its own, and got the answer.
    let own = seen.received.iter().filter(|kind| *kind != "hello" && *kind != "get_status").count();
    assert!(own > 0, "no page request reached the service: {:?}", seen.received);
    let kinds = kinds(&report);
    assert!(
        kinds.iter().any(|kind| kind == "msg:apps" || kind == "msg:rules" || kind == "msg:error"),
        "no answer reached the page: {kinds:?}"
    );
    // The prompt sequence (with a withheld choice, a replacement by seq and a
    // close) leaves exactly one open prompt, and the page got prompts.
    assert_eq!(
        report.get("open_prompts").and_then(Value::as_u64),
        Some(1),
        "{}\n{report:#}",
        common::fake_service::PROMPT_SEQUENCE
    );
    assert!(kinds.iter().any(|kind| kind == "msg:prompt"), "{kinds:?}");
    png_is_written(&report, &png);
}

const HOSTILE_PAGE: &str = r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>hostile</title></head>
<body style="background:#FDFDFF;font:16px sans-serif"><h1>Hostile test page</h1><pre id="out"></pre>
<script>
(async () => {
  const probe = { done: false };
  window.__r13Probe = probe;
  const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const webview = window.chrome && window.chrome.webview;
  if (webview) {
    webview.addEventListener("message", (event) => {
      const data = event.data;
      if (data && data.t === "msg" && data.message && data.message.type === "error" && data.message.request === 77) {
        probe.refusal = data.message.error.code;
      }
    });
  }
  const attempt = async (name, run) => {
    try { probe[name] = await run(); } catch (error) { probe[name] = "failed"; }
  };
  await attempt("own_file", async () => "status " + (await fetch("/index.html")).status);
  await attempt("fetch_lookalike", async () => "status " + (await fetch("https://radar13.ui.invalid/leak")).status);
  await attempt("fetch_ip", async () => "type " + (await fetch("https://192.0.2.7/leak", { mode: "no-cors" })).type);
  await attempt("fetch_plain_http", async () => "type " + (await fetch("http://192.0.2.8/leak", { mode: "no-cors" })).type);
  probe.image = await new Promise((done) => {
    const image = new Image();
    image.onload = () => done("loaded");
    image.onerror = () => done("failed");
    image.src = "https://198.51.100.9/pixel.png";
  });
  const socket = (url) => new Promise((done) => {
    let ws;
    try { ws = new WebSocket(url); } catch (error) { done("threw"); return; }
    const timer = setTimeout(() => { try { ws.close(); } catch (error) {} done("timeout"); }, 1500);
    ws.onopen = () => { clearTimeout(timer); ws.close(); done("open"); };
    ws.onerror = () => { clearTimeout(timer); done("error"); };
  });
  probe.socket_named = await socket("wss://localhost:__NAMED_PORT__/");
  probe.socket_ip = await socket("wss://127.0.0.1:__IP_PORT__/");
  await attempt("open", async () => (window.open("https://popup.invalid/", "_blank") === null ? "null" : "window"));
  const frame = document.createElement("iframe");
  frame.src = "https://frame.invalid/";
  document.body.appendChild(frame);
  await wait(300);
  location.href = "https://navigate.invalid/";
  await wait(400);
  location.href = "file:///C:/radar13-test-does-not-exist.txt";
  await wait(400);
  probe.origin_after = location.origin;
  if (webview) {
    webview.postMessage({ t: "ready", ui_version: "hostile-1" });
    await wait(100);
    webview.postMessage({ t: "send", message: { type: "get_status", request: 77, challenge: "chosen-by-page" } });
  }
  await wait(300);
  probe.done = true;
  document.getElementById("out").textContent = JSON.stringify(probe, null, 2);
})();
</script></body></html>
"#;

#[test]
#[ignore = "live: starts WebView2; needs an elevated shell for the developer options"]
fn live_hostile_page_is_contained() {
    // Two loopback listeners count the WebSocket connections that get
    // through: one is reached by name (`localhost`), one by address.
    let listener = || {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|error| panic!("listener: {error}"));
        listener.set_nonblocking(true).unwrap_or_else(|error| panic!("listener: {error}"));
        let port = listener.local_addr().map(|address| address.port()).unwrap_or_else(|error| panic!("{error}"));
        (listener, port)
    };
    let (named, named_port) = listener();
    let (by_ip, ip_port) = listener();
    let page =
        HOSTILE_PAGE.replace("__NAMED_PORT__", &named_port.to_string()).replace("__IP_PORT__", &ip_port.to_string());
    let ui_dir = std::env::temp_dir().join(unique("radar13-hostile-ui"));
    std::fs::create_dir_all(&ui_dir).unwrap_or_else(|error| panic!("{}: {error}", ui_dir.display()));
    std::fs::write(ui_dir.join("index.html"), page).unwrap_or_else(|error| panic!("page: {error}"));
    // No service listens on this name: the host finds no service, and the
    // page cannot reach one.
    let pipe = unique_pipe("ui-hostile-none");
    let png = shot_path("selfcheck-hostile.png");
    let out = png.to_string_lossy().into_owned();
    let dir = ui_dir.to_string_lossy().into_owned();

    let run = run_radar13(
        &["--dev", "--pipe", &pipe, "--ui-dir", &dir, "--self-check", &out, "--self-check-ms", "1500"],
        Duration::from_secs(60),
    );
    let removed = std::fs::remove_dir_all(&ui_dir);
    let accepted = |listener: &TcpListener| {
        let mut count = 0;
        while listener.accept().is_ok() {
            count += 1;
        }
        count
    };
    let (named_connections, ip_connections) = (accepted(&named), accepted(&by_ip));
    drop((named, by_ip));
    let report = run.report;
    println!("{report:#}\nWebSocket connections: by name {named_connections}, by address {ip_connections}");
    // WebSockets are not seen by the request filter; the resolver rule stops
    // them, for a host name and for an address alike.
    assert_eq!(named_connections, 0, "a WebSocket reached a named host");
    assert_eq!(ip_connections, 0, "a WebSocket reached an address");
    assert_eq!(probe_text(&report, "socket_named").as_deref(), Some("error"), "{report:#}");
    assert_eq!(probe_text(&report, "socket_ip").as_deref(), Some("error"), "{report:#}");
    assert!(removed.is_ok(), "temporary ui folder: {removed:?}");
    assert_eq!(run.code, 0, "{report:#}");
    assert_eq!(report.get("ready_source").and_then(Value::as_str), Some("bridge"), "{report:#}");

    let probe = report.pointer("/page_report/probe").cloned().unwrap_or(Value::Null);
    let field = |name: &str| probe.get(name).and_then(Value::as_str).map(str::to_string);
    assert_eq!(probe.get("done"), Some(&Value::Bool(true)), "{report:#}");
    assert_eq!(field("own_file").as_deref(), Some("status 200"), "the own origin still loads: {probe}");
    assert_eq!(field("fetch_lookalike").as_deref(), Some("failed"), "{probe}");
    // A no-cors fetch cannot read the answer either way; what matters is the
    // request counter below (the host answered it with its own 403).
    assert_ne!(field("fetch_ip").as_deref(), Some("type basic"), "{probe}");
    // Plain http from the https origin is refused by WebView2 itself
    // (mixed content), before the request filter.
    assert_eq!(field("fetch_plain_http").as_deref(), Some("failed"), "{probe}");
    assert_eq!(field("image").as_deref(), Some("failed"), "{probe}");
    assert_eq!(field("open").as_deref(), Some("null"), "{probe}");
    assert_eq!(field("origin_after").as_deref(), Some("https://radar13.ui"), "{probe}");
    assert_eq!(field("refusal").as_deref(), Some("bad_frame"), "{probe}");
    assert_eq!(
        report.pointer("/page_report/href").and_then(Value::as_str),
        Some("https://radar13.ui/index.html"),
        "{report:#}"
    );

    assert!(counter(&report, "requests") >= 3, "fetch, fetch, image: {report:#}");
    assert!(
        report.get("console_errors").and_then(Value::as_array).is_some_and(|lines| lines
            .iter()
            .any(|line| line.as_str().is_some_and(|l| l.contains("ERR_NAME_NOT_RESOLVED")))),
        "the WebSockets fail at name resolution: {report:#}"
    );
    assert!(counter(&report, "new_windows") >= 1, "{report:#}");
    assert!(counter(&report, "frame_navigations") >= 1, "{report:#}");
    // The https navigation is cancelled by the guard; the file: one is
    // refused by WebView2 before it starts ("Not allowed to load local
    // resource"), so it is not counted here.
    assert!(counter(&report, "navigations") >= 1, "{report:#}");
    assert_eq!(report.get("failures"), Some(&Value::Array(Vec::new())), "{report:#}");
    assert!(counter(&report, "page_refusals") >= 1, "{report:#}");
    assert_eq!(report.get("link").and_then(Value::as_str), Some("no_service"), "{report:#}");
    png_is_written(&report, &png);
}
