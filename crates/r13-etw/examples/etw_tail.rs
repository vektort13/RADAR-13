//! `etw_tail`: a diagnostic command-line tool for the RADAR-13 ETW adapter.
//!
//! ```text
//! etw_tail --provider <guid> --keywords <hex> [--level N] [--ids a,b,c] [--seconds N] [--max-events N]
//!     Start a real-time session, enable one provider and print one JSON
//!     object per event (provider, id, pid, timestamp, decoded fields), then
//!     the session and consumer statistics.
//!
//! etw_tail --self-test [--no-flush] [--settle-ms N]
//!     The keyboard-sensor self-test in miniature: start a Win32k session
//!     (AuditApiCalls, event 1001), run the keyboard canary and exit 0 only
//!     if event 1001 naming this very process arrives within 3 seconds.
//!     --no-flush leaves delivery to the session's 1 s flush timer;
//!     --settle-ms waits before the canary (to measure steady-state latency).
//!
//! etw_tail --clipboard-self-test
//!     The clipboard-sensor self-test: run the clipboard canary in a child
//!     process on a private window station, wait for the raw 460 and 463
//!     calls of that child, then pass them through the clipboard normaliser
//!     (smoke check: one `write` record and one read record of the child).
//!
//! etw_tail --process-probe
//!     Capture Kernel-Process (with a rundown) while starting `cmd /c exit 7`
//!     and exit 0 only if both the start and the exit (code 7) of that
//!     process were observed. Also reports whether the parent and the
//!     creator were named with exact keys and how many already running
//!     processes were reported as `process_seen`.
//!
//! etw_tail --error-probe
//!     Provoke the failures the library reports as typed errors (a session
//!     name that is taken, a replaced session, a consumer for a session that
//!     does not exist, invalid arguments) and print each one. Without
//!     elevation it shows the elevation error instead. Exits 0 when every
//!     step answered as documented.
//! ```
//!
//! Every mode needs an elevated prompt. Exit codes: 0 success, 1 the check
//! failed or a session error occurred, 2 bad command line.

use std::process::{Command, ExitCode};
use std::sync::mpsc::{Receiver, RecvTimeoutError, TrySendError, sync_channel};
use std::sync::{Arc, atomic::AtomicU64, atomic::Ordering};
use std::time::{Duration, Instant};

use r13_etw::canary::{self, CanaryReport};
use r13_etw::tdh::Decoder;
use r13_etw::{
    AdapterError, ClipboardCall, ClipboardNormalizer, Consumer, ConsumerError, ConsumerHandle, EventClock, Guid,
    KernelProcessAdapter, OnExisting, RawEvent, SessionConfig, SessionError, TraceSession, Win32kAdapter, Win32kEvent,
    kernel_process, session_exists, stop_session_by_name, win32k,
};
use r13_model::{ObservationKind, filetime_to_unix_ms};
use serde_json::json;

/// Hidden argument: run the clipboard canary child body and exit with its code.
const CHILD_ARG: &str = "--clipboard-canary-child";

/// How long the self-tests wait for their event.
const SELF_TEST_DEADLINE: Duration = Duration::from_secs(3);

/// Capacity of the queue between the consumer thread and the printing thread.
const QUEUE_CAPACITY: usize = 4096;

#[derive(Debug)]
struct TailArgs {
    provider: Guid,
    keywords: u64,
    level: u8,
    ids: Option<Vec<u16>>,
    seconds: u64,
    max_events: u64,
}

#[derive(Debug)]
enum Mode {
    Tail(TailArgs),
    SelfTest { flush: bool, settle: Duration },
    ClipboardSelfTest,
    ProcessProbe,
    ErrorProbe,
    ClipboardChild,
}

const USAGE: &str = "usage:\n  etw_tail --provider <guid> --keywords <hex> [--level N] [--ids a,b,c] [--seconds N] [--max-events N]\n  etw_tail --self-test [--no-flush] [--settle-ms N]\n  etw_tail --clipboard-self-test\n  etw_tail --process-probe\n  etw_tail --error-probe";

fn parse_hex(text: &str) -> Result<u64, String> {
    let digits = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text);
    u64::from_str_radix(digits, 16).map_err(|_| format!("not a hexadecimal number: {text}"))
}

fn parse_args(args: &[String]) -> Result<Mode, String> {
    let mut provider = None;
    let mut keywords = None;
    let mut level = 4u8;
    let mut ids = None;
    let mut seconds = 5u64;
    let mut max_events = 10_000u64;
    let mut self_test = false;
    let mut flush = true;
    let mut settle_ms = 0u64;
    let mut clipboard_self_test = false;
    let mut process_probe = false;
    let mut error_probe = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let mut value = |name: &str| iter.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            CHILD_ARG => return Ok(Mode::ClipboardChild),
            "--self-test" => self_test = true,
            "--no-flush" => flush = false,
            "--settle-ms" => {
                settle_ms = value("--settle-ms")?.parse().map_err(|_| "--settle-ms must be a number".to_string())?;
                if settle_ms > 60_000 {
                    return Err("--settle-ms must be at most 60000".to_string());
                }
            }
            "--clipboard-self-test" => clipboard_self_test = true,
            "--process-probe" => process_probe = true,
            "--error-probe" => error_probe = true,
            "--provider" => provider = Some(Guid::parse(value("--provider")?).map_err(|e| format!("--provider: {e}"))?),
            "--keywords" => keywords = Some(parse_hex(value("--keywords")?)?),
            "--level" => level = value("--level")?.parse().map_err(|_| "--level must be 0..=255".to_string())?,
            "--seconds" => {
                seconds = value("--seconds")?.parse().map_err(|_| "--seconds must be a number".to_string())?;
                if !(1..=3600).contains(&seconds) {
                    return Err("--seconds must be 1..=3600".to_string());
                }
            }
            "--max-events" => {
                max_events = value("--max-events")?.parse().map_err(|_| "--max-events must be a number".to_string())?;
            }
            "--ids" => {
                let list = value("--ids")?
                    .split(',')
                    .map(|part| part.trim().parse::<u16>().map_err(|_| format!("--ids: not an event id: {part}")))
                    .collect::<Result<Vec<_>, _>>()?;
                ids = Some(list);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    match (self_test, clipboard_self_test, process_probe, error_probe) {
        (true, false, false, false) => Ok(Mode::SelfTest { flush, settle: Duration::from_millis(settle_ms) }),
        (false, true, false, false) => Ok(Mode::ClipboardSelfTest),
        (false, false, true, false) => Ok(Mode::ProcessProbe),
        (false, false, false, true) => Ok(Mode::ErrorProbe),
        (false, false, false, false) => Ok(Mode::Tail(TailArgs {
            provider: provider.ok_or("--provider is required")?,
            keywords: keywords.ok_or("--keywords is required")?,
            level,
            ids,
            seconds,
            max_events,
        })),
        _ => Err("choose one of --self-test, --clipboard-self-test, --process-probe, --error-probe".to_string()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = match parse_args(&args) {
        Ok(mode) => mode,
        Err(message) => {
            eprintln!("{message}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let outcome = match mode {
        Mode::ClipboardChild => std::process::exit(canary::clipboard_canary_child()),
        Mode::Tail(args) => tail(&args),
        Mode::SelfTest { flush, settle } => keyboard_self_test(flush, settle),
        Mode::ClipboardSelfTest => clipboard_self_test(),
        Mode::ProcessProbe => process_probe(),
        Mode::ErrorProbe => Ok(error_probe()),
    };
    match outcome {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
    }
}

fn session_name(kind: &str) -> String {
    format!("RADAR13-dev-etw-{kind}-{}", std::process::id())
}

/// The JSON object printed for one event.
fn event_json(event: &RawEvent<'_>, decoder: &mut Decoder) -> serde_json::Value {
    let mut object = json!({
        "provider": event.provider().to_string(),
        "id": event.id(),
        "version": event.version(),
        "opcode": event.opcode(),
        "level": event.level(),
        "keyword": format!("0x{:x}", event.keyword()),
        "pid": event.pid(),
        "tid": event.tid(),
        // A FILETIME exceeds the exact range of a JavaScript number: a decimal string, as in the model.
        "timestamp": event.timestamp().to_string(),
        "utc_ms": filetime_to_unix_ms(event.timestamp()),
        "is_32bit": event.is_32bit(),
        "payload_bytes": event.user_data().len(),
    });
    match decoder.decode(event) {
        Ok(fields) => {
            object["fields"] = fields.to_json();
            if fields.trailing_bytes() != 0 {
                object["trailing_bytes"] = json!(fields.trailing_bytes());
            }
        }
        Err(error) => object["decode_error"] = json!(error.to_string()),
    }
    object
}

/// Stops consumer and session and prints the statistics line. Returns
/// whether the consumer thread ended.
fn finish(consumer: ConsumerHandle, session: &mut TraceSession, dropped: u64) -> bool {
    let live = session.stats();
    let report = consumer.stop(Duration::from_secs(5));
    let stopped = session.stop();
    let stats = stopped.as_ref().ok().or(live.as_ref().ok());
    println!(
        "{}",
        json!({
            "stats": {
                "session": session.name(),
                "replaced_existing": session.replaced_existing(),
                "events_lost": stats.map(|s| s.events_lost),
                "real_time_buffers_lost": stats.map(|s| s.real_time_buffers_lost),
                "log_buffers_lost": stats.map(|s| s.log_buffers_lost),
                "buffers_written": stats.map(|s| s.buffers_written),
                "stop_error": stopped.as_ref().err().map(ToString::to_string),
                "warnings": session.warnings().iter().map(ToString::to_string).collect::<Vec<_>>(),
                "consumer_events": report.stats.events,
                "consumer_handler_panics": report.stats.handler_panics,
                "consumer_lost_event_notices": report.stats.lost_event_notices,
                "consumer_lost_buffer_notices": report.stats.lost_buffer_notices,
                "consumer_ended": report.ended,
                "process_trace_status": report.process_trace_status,
                "output_dropped": dropped,
            }
        })
    );
    report.ended
}

fn tail(args: &TailArgs) -> Result<bool, String> {
    let name = session_name("tail");
    let mut session = TraceSession::start(&name, &SessionConfig::default()).map_err(|e| e.to_string())?;
    let enabled = session
        .enable_provider(args.provider, args.level, args.keywords, args.ids.as_deref())
        .map_err(|e| e.to_string())?;
    eprintln!("session {name}: provider {} enabled, event-id filter: {:?}", args.provider, enabled.filter);

    let (tx, rx) = sync_channel::<String>(QUEUE_CAPACITY);
    let dropped = Arc::new(AtomicU64::new(0));
    let dropped_in_handler = Arc::clone(&dropped);
    let mut decoder = Decoder::new();
    let mut win32k_adapter = Win32kAdapter::new();
    let mut process_adapter = KernelProcessAdapter::new();
    let consumer = Consumer::spawn(&name, move |event| {
        let mut object = event_json(event, &mut decoder);
        // For the two providers that have an adapter, show what it makes of the
        // event: a raw clipboard call (not normalised here) or an observation.
        let adapter_error = |error: AdapterError| json!(format!("{error} ({})", error.reason_code()));
        if event.provider() == win32k::PROVIDER {
            match win32k_adapter.translate(event) {
                Ok(Some(Win32kEvent::Clipboard(call))) => object["clipboard_call"] = json!(call),
                Ok(Some(Win32kEvent::Observation(kind))) => object["observation"] = json!(kind),
                Ok(None) => {}
                Err(error) => object["adapter_error"] = adapter_error(error),
            }
        } else if event.provider() == kernel_process::PROVIDER {
            match process_adapter.translate(event) {
                Ok(Some(kind)) => object["observation"] = json!(kind),
                Ok(None) => {}
                Err(error) => object["adapter_error"] = adapter_error(error),
            }
        }
        let line = object.to_string();
        if let Err(TrySendError::Full(_)) = tx.try_send(line) {
            dropped_in_handler.fetch_add(1, Ordering::Relaxed);
        }
    })
    .map_err(|e| e.to_string())?;

    let deadline = Instant::now() + Duration::from_secs(args.seconds);
    let mut printed = 0u64;
    while printed < args.max_events {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else { break };
        match rx.recv_timeout(left) {
            Ok(line) => {
                println!("{line}");
                printed += 1;
            }
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(finish(consumer, &mut session, dropped.load(Ordering::Relaxed)))
}

/// What the Win32k self-test handler forwards to the main thread.
type Translated = Result<Win32kEvent, AdapterError>;

/// Waits until a translated event matching `wanted` arrives or the deadline
/// passes. Adapter errors are printed and make the wait fail at once: a
/// schema mismatch is a failed self-test, not something to wait out.
fn wait_for<T>(
    rx: &Receiver<Result<T, AdapterError>>,
    deadline: Instant,
    mut wanted: impl FnMut(&T) -> bool,
) -> Option<T> {
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        match rx.recv_timeout(left) {
            Ok(Ok(item)) if wanted(&item) => return Some(item),
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                eprintln!("adapter error: {error} ({})", error.reason_code());
                return None;
            }
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => return None,
        }
    }
}

/// Whether a translated Win32k event is the one a canary caused: a finished
/// observation for the keyboard canary, a raw call for the clipboard canary.
fn canary_matches(report: &CanaryReport, event: &Win32kEvent) -> bool {
    match event {
        Win32kEvent::Observation(kind) => report.matches(kind),
        Win32kEvent::Clipboard(call) => report.matches_call(call),
    }
}

/// Starts a Win32k session for one sensor and a consumer that forwards every
/// translated event (or adapter error) to the returned channel.
fn win32k_pipeline(
    name: &str,
    keywords: u64,
    ids: &[u16],
) -> Result<(TraceSession, ConsumerHandle, Receiver<Translated>, Arc<AtomicU64>), String> {
    let mut session = TraceSession::start(name, &SessionConfig::default()).map_err(|e| e.to_string())?;
    let enabled =
        session.enable_provider(win32k::PROVIDER, win32k::LEVEL, keywords, Some(ids)).map_err(|e| e.to_string())?;
    eprintln!("session {name}: Win32k keywords 0x{keywords:x}, event-id filter {ids:?}: {:?}", enabled.filter);
    let (tx, rx) = sync_channel::<Translated>(QUEUE_CAPACITY);
    let dropped = Arc::new(AtomicU64::new(0));
    let dropped_in_handler = Arc::clone(&dropped);
    let mut adapter = Win32kAdapter::new();
    let consumer = Consumer::spawn(name, move |event| {
        let message = match adapter.translate(event) {
            Ok(Some(translated)) => Ok(translated),
            Ok(None) => return,
            Err(error) => Err(error),
        };
        if let Err(TrySendError::Full(_)) = tx.try_send(message) {
            dropped_in_handler.fetch_add(1, Ordering::Relaxed);
        }
    })
    .map_err(|e| e.to_string())?;
    Ok((session, consumer, rx, dropped))
}

fn print_report(report: &CanaryReport) {
    println!(
        "{}",
        json!({
            "canary": {
                "source": report.source,
                "process": report.process,
                "expected_event_ids": report.expected_event_ids,
                "action": report.action,
            }
        })
    );
}

fn keyboard_self_test(flush: bool, settle: Duration) -> Result<bool, String> {
    let name = session_name("selftest");
    let (mut session, consumer, rx, dropped) =
        win32k_pipeline(&name, win32k::KEYWORDS_KEYBOARD, &[win32k::EVENT_REGISTER_RAW_INPUT])?;

    if !settle.is_zero() {
        // A measurement aid, not part of the test: lets the consumer thread
        // sit in ProcessTrace for a while before the canary runs.
        std::thread::sleep(settle);
    }
    let started = Instant::now();
    let report = match canary::keyboard_canary() {
        Ok(report) => report,
        Err(error) => {
            finish(consumer, &mut session, dropped.load(Ordering::Relaxed));
            return Err(error.to_string());
        }
    };
    print_report(&report);
    if flush {
        // Without this the event arrives with the next flush-timer tick (1 s).
        session.flush().map_err(|e| e.to_string())?;
    }
    let found = wait_for(&rx, started + SELF_TEST_DEADLINE, |event| canary_matches(&report, event))
        .and_then(|event| event.observation().cloned());
    let elapsed_ms = started.elapsed().as_millis();
    println!(
        "{}",
        json!({
            "self_test": {
                "source": report.source,
                "passed": found.is_some(),
                "elapsed_ms": elapsed_ms as u64,
                "flushed": flush,
                "settle_ms": settle.as_millis() as u64,
                "observation": found,
            }
        })
    );
    let ended = finish(consumer, &mut session, dropped.load(Ordering::Relaxed));
    Ok(found.is_some() && ended)
}

fn clipboard_self_test() -> Result<bool, String> {
    let name = session_name("clipselftest");
    let (mut session, consumer, rx, dropped) =
        win32k_pipeline(&name, win32k::KEYWORDS_CLIPBOARD, &win32k::CLIPBOARD_EVENT_IDS)?;

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut child = Command::new(exe);
    child.arg(CHILD_ARG);
    // Evidence of isolation: the sequence number of *this* process's
    // (interactive) clipboard must not move because of the canary.
    let sequence_before = canary::clipboard_sequence_number();
    let started = Instant::now();
    let report = match canary::run_clipboard_canary(&mut child, Duration::from_secs(10)) {
        Ok(report) => report,
        Err(error) => {
            finish(consumer, &mut session, dropped.load(Ordering::Relaxed));
            return Err(error.to_string());
        }
    };
    let sequence_after = canary::clipboard_sequence_number();
    print_report(&report);
    session.flush().map_err(|e| e.to_string())?;

    // Collect every raw call of the child until the deadline, to show which ids arrive.
    let mut calls: Vec<ClipboardCall> = Vec::new();
    let deadline = Instant::now() + SELF_TEST_DEADLINE;
    while let Some(event) = wait_for(&rx, deadline, |event| canary_matches(&report, event)) {
        calls.extend(event.clipboard().copied());
    }
    let wrote = calls.iter().any(|call| matches!(call, ClipboardCall::Set { .. }));
    let read = calls.iter().any(|call| matches!(call, ClipboardCall::Read { .. }));
    let denied = calls.iter().any(|call| matches!(call, ClipboardCall::SetDenied { .. }));

    // Smoke check of the normaliser on the live calls: the child's write and
    // read must come out as one `write` record and one read record of the
    // child (the canary contract, CanaryReport::matches).
    let origin = calls.first().map_or(0, ClipboardCall::at);
    let mut normalizer = ClipboardNormalizer::new(EventClock::new(origin, 0));
    let mut normalised = Vec::new();
    for call in &calls {
        normalizer.push(call, &|_| None, &mut normalised);
    }
    normalizer.flush(&mut normalised);
    let write_records = normalised
        .iter()
        .filter(|o| report.matches(&o.kind) && matches!(o.kind, ObservationKind::ClipboardWrite { .. }))
        .count();
    let read_records = normalised
        .iter()
        .filter(|o| report.matches(&o.kind) && matches!(o.kind, ObservationKind::ClipboardRead { .. }))
        .count();
    let normaliser_ok = write_records == 1 && read_records == 1 && normalised.len() == 2;
    // The interactive sequence number is evidence of isolation, reported but not
    // part of the verdict: other programs of the session may change it meanwhile.
    let passed = wrote && read && !denied && normaliser_ok;
    println!(
        "{}",
        json!({
            "self_test": {
                "source": report.source,
                "passed": passed,
                "write_call_seen": wrote,
                "read_call_seen": read,
                "denied_call_seen": denied,
                "elapsed_ms": started.elapsed().as_millis() as u64,
                "interactive_clipboard_sequence_before": sequence_before,
                "interactive_clipboard_sequence_after": sequence_after,
                "interactive_clipboard_untouched": sequence_before == sequence_after,
                "calls": calls,
                "normalised": normalised,
                "normaliser_ok": normaliser_ok,
            }
        })
    );
    let ended = finish(consumer, &mut session, dropped.load(Ordering::Relaxed));
    Ok(passed && ended)
}

fn process_probe() -> Result<bool, String> {
    const EXIT_CODE: u32 = 7;
    let name = session_name("procprobe");
    let mut session = TraceSession::start(&name, &SessionConfig::default()).map_err(|e| e.to_string())?;
    let enabled = session
        .enable_provider(
            kernel_process::PROVIDER,
            kernel_process::LEVEL,
            kernel_process::KEYWORD_PROCESS,
            Some(&kernel_process::EVENT_IDS),
        )
        .map_err(|e| e.to_string())?;
    eprintln!("session {name}: Kernel-Process keyword 0x10, event-id filter: {:?}", enabled.filter);
    // Ask for one ProcessRundown per running process, so that a parent that
    // predates the session (this very process) can be named exactly.
    session
        .capture_state(kernel_process::PROVIDER, kernel_process::LEVEL, kernel_process::KEYWORD_PROCESS)
        .map_err(|e| e.to_string())?;

    // The handler forwards the translated observation together with the raw
    // decoded fields, so that the actual field names can be shown.
    let (tx, rx) = sync_channel::<(Result<ObservationKind, AdapterError>, serde_json::Value)>(QUEUE_CAPACITY);
    let dropped = Arc::new(AtomicU64::new(0));
    let dropped_in_handler = Arc::clone(&dropped);
    let rundown = Arc::new(AtomicU64::new(0));
    let rundown_in_handler = Arc::clone(&rundown);
    let mut adapter = KernelProcessAdapter::new();
    let mut decoder = Decoder::new();
    let consumer = Consumer::spawn(&name, move |event| {
        if event.provider() == kernel_process::PROVIDER && event.id() == kernel_process::EVENT_PROCESS_RUNDOWN {
            rundown_in_handler.fetch_add(1, Ordering::Relaxed);
        }
        let message = match adapter.translate(event) {
            Ok(Some(kind)) => Ok(kind),
            Ok(None) => return,
            Err(error) => Err(error),
        };
        let raw = event_json(event, &mut decoder);
        if let Err(TrySendError::Full(_)) = tx.try_send((message, raw)) {
            dropped_in_handler.fetch_add(1, Ordering::Relaxed);
        }
    })
    .map_err(|e| e.to_string())?;

    let comspec = std::env::var("ComSpec").unwrap_or_else(|_| "cmd.exe".to_string());
    let mut child =
        Command::new(comspec).args(["/c", "exit", &EXIT_CODE.to_string()]).spawn().map_err(|e| e.to_string())?;
    let key = canary::child_process_key(&child).map_err(|e| e.to_string())?;
    let status = child.wait().map_err(|e| e.to_string())?;
    println!("{}", json!({"child": {"process": key, "exit_code": status.code(), "parent_pid": std::process::id()}}));
    session.flush().map_err(|e| e.to_string())?;

    let own = canary::current_process_key().map_err(|e| e.to_string())?;
    let deadline = Instant::now() + SELF_TEST_DEADLINE;
    let (mut started, mut exited, mut errors) = (None, None, 0u32);
    let (mut seen, mut own_seen) = (0u64, false);
    while started.is_none() || exited.is_none() {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else { break };
        match rx.recv_timeout(left) {
            Ok((Ok(kind), raw)) => match &kind {
                ObservationKind::ProcessStarted { process, .. } if *process == key => {
                    println!("{}", json!({"matched": "start", "observation": kind, "event": raw}));
                    started = Some(kind);
                }
                ObservationKind::ProcessExited { process, .. } if *process == key => {
                    println!("{}", json!({"matched": "exit", "observation": kind, "event": raw}));
                    exited = Some(kind);
                }
                ObservationKind::ProcessSeen { process, .. } => {
                    seen += 1;
                    if *process == own {
                        own_seen = true;
                        println!("{}", json!({"matched": "this process in the rundown", "observation": kind}));
                    }
                }
                _ => {}
            },
            Ok((Err(error), raw)) => {
                errors += 1;
                eprintln!("adapter error: {error}; event: {raw}");
            }
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
        }
    }
    let start_ok = matches!(
        &started,
        Some(ObservationKind::ProcessStarted { parent: Some(parent), .. }) if parent.pid == own.pid
    );
    let parent_exact = matches!(
        &started,
        Some(ObservationKind::ProcessStarted { parent: Some(parent), .. }) if *parent == own
    );
    let creator_exact = matches!(
        &started,
        Some(ObservationKind::ProcessStarted { creator: Some(creator), .. }) if *creator == own
    );
    let exit_ok =
        matches!(&exited, Some(ObservationKind::ProcessExited { exit_code: Some(code), .. }) if *code == EXIT_CODE);
    println!(
        "{}",
        json!({
            "process_probe": {
                "passed": start_ok && exit_ok && errors == 0,
                "start_seen_with_this_process_as_parent": start_ok,
                "parent_key_exact": parent_exact,
                "creator_key_exact": creator_exact,
                "exit_seen_with_code": exit_ok,
                "adapter_errors": errors,
                "rundown_events_seen": rundown.load(Ordering::Relaxed),
                "process_seen_observations": seen,
                "this_process_seen_in_rundown": own_seen,
            }
        })
    );
    let ended = finish(consumer, &mut session, dropped.load(Ordering::Relaxed));
    Ok(start_ok && exit_ok && errors == 0 && ended)
}

/// Collects the steps of the error probe.
#[derive(Default)]
struct Probe {
    steps: Vec<serde_json::Value>,
    failed: u32,
}

impl Probe {
    fn push(&mut self, step: &str, error: Option<(String, String, &'static str)>, as_documented: bool) {
        if !as_documented {
            self.failed += 1;
        }
        let (typed, message, reason_code) = match error {
            Some((typed, message, reason_code)) => (Some(typed), Some(message), Some(reason_code)),
            None => (None, None, None),
        };
        self.steps.push(json!({
            "step": step,
            "ok": typed.is_none(),
            "error": typed,
            "message": message,
            "reason_code": reason_code,
            "as_documented": as_documented,
        }));
    }

    fn session<T>(&mut self, step: &str, result: &Result<T, SessionError>, as_documented: bool) {
        let error = result.as_ref().err().map(|e| (format!("{e:?}"), e.to_string(), e.reason_code()));
        self.push(step, error, as_documented);
    }

    fn consumer<T>(&mut self, step: &str, result: &Result<T, ConsumerError>, as_documented: bool) {
        let error = result.as_ref().err().map(|e| (format!("{e:?}"), e.to_string(), e.reason_code()));
        self.push(step, error, as_documented);
    }
}

/// Provokes the documented failures and prints what the library answered.
fn error_probe() -> bool {
    let name = session_name("errprobe");
    let missing = session_name("errprobe-missing");
    let mut probe = Probe::default();

    // Argument errors: decided before any system call, so the same with or without elevation.
    let result = TraceSession::start("", &SessionConfig::default());
    probe.session("start with an empty name", &result, matches!(result, Err(SessionError::InvalidName { .. })));
    let result = TraceSession::start(&name, &SessionConfig { min_buffers: 0, ..Default::default() });
    probe.session("start with min_buffers = 0", &result, matches!(result, Err(SessionError::InvalidConfig { .. })));
    let result = Consumer::spawn("", |_| {});
    probe.consumer(
        "consumer with an empty session name",
        &result,
        matches!(result, Err(ConsumerError::InvalidName { .. })),
    );

    let first = TraceSession::start(&name, &SessionConfig::default());
    let elevated = first.is_ok();
    match first {
        Err(error) => {
            // Without elevation every ETW control call must end in the typed elevation error.
            let result: Result<(), SessionError> = Err(error);
            probe.session("start a session", &result, matches!(result, Err(SessionError::ElevationRequired { .. })));
            let result = session_exists(&missing);
            probe.session(
                "session_exists for a name that is not running",
                &result,
                matches!(result, Ok(false) | Err(SessionError::ElevationRequired { .. })),
            );
            let result = stop_session_by_name(&missing);
            probe.session(
                "stop_session_by_name for a name that is not running",
                &result,
                matches!(result, Ok(false) | Err(SessionError::ElevationRequired { .. })),
            );
            let result = Consumer::spawn(&missing, |_| {});
            probe.consumer(
                "consumer for a session that does not exist",
                &result,
                matches!(result, Err(ConsumerError::ElevationRequired | ConsumerError::SessionNotFound { .. })),
            );
        }
        Ok(mut first) => {
            probe.session("start a session", &Ok::<(), SessionError>(()), true);

            let refuse = SessionConfig { on_existing: OnExisting::Fail, ..Default::default() };
            let result = TraceSession::start(&name, &refuse);
            probe.session(
                "start the same name again, OnExisting::Fail",
                &result,
                matches!(result, Err(SessionError::AlreadyExists { .. })),
            );
            drop(result);

            let result = first.enable_provider(win32k::PROVIDER, win32k::LEVEL, win32k::KEYWORDS_KEYBOARD, Some(&[]));
            probe.session(
                "enable a provider with an empty event-id list",
                &result,
                matches!(result, Err(SessionError::InvalidEventIds { .. })),
            );

            let replacement = TraceSession::start(&name, &SessionConfig::default());
            let replaced = matches!(&replacement, Ok(session) if session.replaced_existing());
            probe.session(
                "start the same name again, OnExisting::Replace (replaced_existing = true)",
                &replacement,
                replaced,
            );

            let result = first.stats();
            probe.session(
                "stats through the owner that was replaced",
                &result,
                matches!(result, Err(SessionError::SessionGone { .. })),
            );
            let result = first.stop();
            probe.session(
                "stop through the owner that was replaced",
                &result,
                matches!(result, Err(SessionError::SessionGone { .. })),
            );
            let result = first.stop();
            probe.session("stop a second time", &result, matches!(result, Err(SessionError::Stopped)));
            let result = session_exists(&name);
            probe.session("the replacement is still running after that stop", &result, result == Ok(true));
            if let Ok(mut replacement) = replacement {
                let result = replacement.stop();
                probe.session("stop the replacement", &result, result.is_ok());
            }

            let result = Consumer::spawn(&missing, |_| {});
            probe.consumer(
                "consumer for a session that does not exist",
                &result,
                matches!(result, Err(ConsumerError::SessionNotFound { .. })),
            );
            drop(result);
            let result = session_exists(&missing);
            probe.session("session_exists for a name that is not running", &result, result == Ok(false));
            let result = stop_session_by_name(&missing);
            probe.session("stop_session_by_name for a name that is not running", &result, result == Ok(false));
        }
    }
    println!("{}", json!({"error_probe": {"elevated": elevated, "passed": probe.failed == 0, "steps": probe.steps}}));
    probe.failed == 0
}
