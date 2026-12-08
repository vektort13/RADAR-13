//! A tiny stand-in for the RADAR-13 service, for live tests of the host.
//!
//! It creates one pipe, accepts one client and plays a [`Script`]:
//!
//! 1. answer `Hello` with `Welcome` (protocol and challenge echo as the
//!    script says; beat 1 of a fixed generation);
//! 2. the timeline starts at the `Welcome`, or with
//!    [`Script::start_on_first_status`] at the first `GetStatus` (which the
//!    host sends when a page becomes ready);
//! 3. while active ([`Script::active_for`]): push a heartbeat every
//!    [`Script::heartbeat_every`], answer `GetStatus` with `Status` (echoing
//!    the challenge and the request, a new beat each), `GetApps` with an
//!    empty `Apps` list (`total` 0) and `GetRules` with an empty last page
//!    (`more` false) for the same request, anything else with an `internal`
//!    error for its request; push one `Event` at [`Script::event_after`]
//!    and, with [`Script::prompts`], right after it the prompt sequence of
//!    [`PROMPT_SEQUENCE`];
//! 4. then silence: frames are read and discarded, nothing is sent;
//! 5. after [`Script::close_after_silence`] the connection and the server
//!    are dropped, so the pipe name disappears.
//!
//! Every client message type received is recorded, in order, in the
//! [`FakeReport`]. Nothing is written to disk; the pipe exists only while
//! the fake runs.

#![allow(dead_code)]

use std::io::Read;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use r13_model::{
    BootId, ClientMessage, Heartbeat, IpcError, IpcErrorCode, JOURNAL_SCHEMA, JournalRecord, Mode, Prompt,
    PromptClosedReason, RecordBody, ServerMessage, Timestamp,
};
use r13_policy::frame::{FrameDecoder, decode_client_message, encode};
use r13_winsec::pipe::PipePolicy;
use r13_winsec::pipe::server::{PipeServer, PipeShutdown};

/// Generation of the fake service.
pub const FAKE_GENERATION: u64 = 4_242_424_242;

/// What [`Script::prompts`] pushes, in order: prompt 10 (one offer, one
/// withheld choice), prompt 11, prompt 10 again with a new nonce (a
/// replacement), `prompt_closed` 11 (answered). Afterwards exactly one
/// prompt (seq 10, nonce `fake-nonce-0010-b`) is open. Every prompt expires
/// 10 minutes after the moment it is built (wall clock), like a real one.
pub const PROMPT_SEQUENCE: &str = "prompt 10, prompt 11, prompt 10 (replaced), prompt_closed 11";

/// What the fake does; see the module documentation.
#[derive(Clone, Debug)]
pub struct Script {
    pub protocol: u32,
    pub echo_challenge: bool,
    pub heartbeat_every: Duration,
    pub event_after: Option<Duration>,
    pub active_for: Duration,
    pub close_after_silence: Duration,
    pub start_on_first_status: bool,
    /// Push [`PROMPT_SEQUENCE`] right after the event.
    pub prompts: bool,
}

impl Script {
    /// Welcome, heartbeats every second, one event after 1 s, silence after
    /// `active_for`, close `close_after_silence` later.
    pub fn welcome_heartbeats_event_silence(active_for: Duration, close_after_silence: Duration) -> Self {
        Self {
            protocol: r13_model::PROTOCOL_VERSION,
            echo_challenge: true,
            heartbeat_every: Duration::from_millis(1_000),
            event_after: Some(Duration::from_millis(1_000)),
            active_for,
            close_after_silence,
            start_on_first_status: false,
            prompts: false,
        }
    }
}

/// A prompt about a sample program (no real data). `withheld` names the
/// network restriction as unavailable, as a service without WFP would.
fn prompt(seq: u64, nonce: &str) -> Prompt {
    let mut prompt: Prompt = serde_json::from_str(
        r#"{"seq":0,"nonce":"","expires_utc_ms":4102444800000,"policy_version":1,"timing":"after",
        "capability":"clip.read",
        "app":{"key":"c:\\program files\\example\\example.exe",
               "path":"C:\\Program Files\\Example\\example.exe","path_class":"program_files",
               "sha256":"9eaf351d1cf1091fbb851ab8a9e943fc6837f02d11412d566844bdec173b7326","signature":"unsigned",
               "signer":null,"package_family":null,"service":null,"file_version":"1.0.0"},
        "subject":{"app":"c:\\program files\\example\\example.exe",
               "sha256":"9eaf351d1cf1091fbb851ab8a9e943fc6837f02d11412d566844bdec173b7326","signer":null,"service":null},
        "risk":{"score":55,"level":"attention","reasons":[],"alternatives":[]},
        "offers":[{"capability":"clip.read","decision":"allow","term":{"type":"forever"}}],
        "withheld":[{"capability":"net","decision":"deny","reason":"wfp.engine_unavailable"}],
        "on_timeout":"ask"}"#,
    )
    .unwrap_or_else(|error| panic!("the fake prompt no longer matches the model: {error}"));
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0));
    prompt.seq = seq;
    prompt.nonce = nonce.to_string();
    prompt.expires_utc_ms = now_ms + 600_000;
    prompt
}

/// The messages of [`PROMPT_SEQUENCE`].
pub fn prompt_sequence() -> Vec<ServerMessage> {
    vec![
        ServerMessage::Prompt { prompt: prompt(10, "fake-nonce-0010-a") },
        ServerMessage::Prompt { prompt: prompt(11, "fake-nonce-0011-a") },
        ServerMessage::Prompt { prompt: prompt(10, "fake-nonce-0010-b") },
        ServerMessage::PromptClosed { seq: 11, reason: PromptClosedReason::Answered },
    ]
}

/// What the fake saw.
#[derive(Clone, Debug, Default)]
pub struct FakeReport {
    pub accepted: bool,
    pub received: Vec<String>,
    pub error: Option<String>,
}

/// A running fake service.
#[derive(Debug)]
pub struct FakeService {
    shutdown: PipeShutdown,
    thread: Option<JoinHandle<()>>,
    report: Arc<Mutex<FakeReport>>,
}

impl FakeService {
    /// Creates the pipe `name` under `policy` and starts the script on a thread.
    pub fn start(name: &str, policy: &PipePolicy, script: Script) -> Result<Self, String> {
        let server = PipeServer::create(name, policy).map_err(|error| format!("create {name}: {error}"))?;
        let shutdown = server.shutdown_handle();
        let report = Arc::new(Mutex::new(FakeReport::default()));
        let shared = Arc::clone(&report);
        let thread = std::thread::Builder::new()
            .name("fake-service".to_string())
            .spawn(move || {
                let result = play(&server, &script, &shared);
                if let Err(error) = result {
                    shared.lock().unwrap_or_else(PoisonError::into_inner).error = Some(error);
                }
                server.shutdown_all();
                drop(server);
            })
            .map_err(|error| error.to_string())?;
        Ok(Self { shutdown, thread: Some(thread), report })
    }

    /// Whether the script has ended (and the pipe is gone).
    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(|thread| thread.is_finished())
    }

    /// Stops the fake (if it still runs) and returns what it saw.
    pub fn finish(mut self) -> FakeReport {
        self.stop();
        self.report.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn stop(&mut self) {
        self.shutdown.shutdown_all();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for FakeService {
    fn drop(&mut self) {
        self.stop();
    }
}

fn heartbeat(beat: u64) -> Heartbeat {
    Heartbeat {
        generation: FAKE_GENERATION,
        beat,
        utc_ms: 1_796_515_200_000 + i64::try_from(beat).unwrap_or(0) * 1_000,
        boot: BootId("fake-boot".to_string()),
        journal_seq: 1,
        journal_head: "0".repeat(64),
        policy_version: 1,
        mode: Mode::Ask,
        sources: Vec::new(),
        capabilities: Vec::new(),
        os_security: Default::default(),
    }
}

fn event(seq: u64) -> ServerMessage {
    ServerMessage::Event {
        record: JournalRecord {
            schema: JOURNAL_SCHEMA,
            seq,
            boot: BootId("fake-boot".to_string()),
            generation: FAKE_GENERATION,
            at: Timestamp::new(1_796_515_200_000, 1),
            policy_version: 1,
            body: RecordBody::ServiceStart {
                version: "0.0.0-fake".to_string(),
                previous_run_closed_cleanly: true,
                gap_from_utc_ms: None,
                reason: None,
            },
            prev: "0".repeat(64),
            hash: "0".repeat(64),
        },
    }
}

fn type_of(message: &ClientMessage) -> String {
    serde_json::to_value(message)
        .ok()
        .and_then(|value| value.get("type").and_then(|t| t.as_str()).map(str::to_string))
        .unwrap_or_default()
}

fn play(server: &PipeServer, script: &Script, report: &Mutex<FakeReport>) -> Result<(), String> {
    let connection = server.accept().map_err(|error| format!("accept: {error}"))?;
    report.lock().unwrap_or_else(PoisonError::into_inner).accepted = true;
    connection.set_read_timeout(Some(Duration::from_millis(50)));
    let send = |message: &ServerMessage| -> Result<(), String> {
        let frame = encode(message).map_err(|error| error.to_string())?;
        connection.send(&[&frame], Duration::from_secs(2)).map_err(|error| format!("send: {error}"))
    };

    let mut decoder = FrameDecoder::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut beat = 0u64;
    let next_beat = |beat: &mut u64| {
        *beat += 1;
        *beat
    };
    let mut timeline_start: Option<Instant> = None;
    let mut last_heartbeat = Instant::now();
    let mut event_sent = false;
    loop {
        let now = Instant::now();
        let elapsed = timeline_start.map(|start| now.duration_since(start));
        let active = elapsed.is_none_or(|elapsed| elapsed < script.active_for);
        if elapsed.is_some_and(|elapsed| elapsed >= script.active_for + script.close_after_silence) {
            return Ok(());
        }
        if server.is_shut_down() {
            return Ok(());
        }

        // Read what is there.
        let mut reader = &connection;
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(read) => decoder.push(buffer.get(..read).unwrap_or_default()),
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {}
            Err(error) => return Err(format!("read: {error}")),
        }
        while let Some(body) = decoder.next_frame().map_err(|error| error.to_string())? {
            let message = decode_client_message(&body).map_err(|error| error.to_string())?;
            report.lock().unwrap_or_else(PoisonError::into_inner).received.push(type_of(&message));
            if !active {
                continue;
            }
            match message {
                ClientMessage::Hello { challenge, .. } => {
                    let challenge = if script.echo_challenge { challenge } else { format!("{challenge}0") };
                    send(&ServerMessage::Welcome {
                        protocol: script.protocol,
                        service_version: "0.0.0-fake".to_string(),
                        challenge,
                        heartbeat: heartbeat(next_beat(&mut beat)),
                        session: 1,
                        dev_mode: true,
                    })?;
                    last_heartbeat = Instant::now();
                    if !script.start_on_first_status {
                        timeline_start = Some(Instant::now());
                    }
                }
                ClientMessage::GetStatus { request, challenge } => {
                    send(&ServerMessage::Status {
                        request,
                        challenge,
                        heartbeat: heartbeat(next_beat(&mut beat)),
                        digest_pending: 0,
                        counters: None,
                    })?;
                    if timeline_start.is_none() {
                        timeline_start = Some(Instant::now());
                    }
                }
                ClientMessage::GetApps { request } => {
                    send(&ServerMessage::Apps { request, apps: Vec::new(), total: 0 })?
                }
                ClientMessage::GetRules { request, .. } => send(&ServerMessage::Rules {
                    request,
                    policy_version: 1,
                    mode: Mode::Ask,
                    rules: Vec::new(),
                    more: false,
                })?,
                ClientMessage::GetEvents { request, .. }
                | ClientMessage::GetActivity { request, .. }
                | ClientMessage::GetSessions { request }
                | ClientMessage::Decide { request, .. }
                | ClientMessage::RevokeRule { request, .. } => send(&ServerMessage::Error {
                    request: Some(request),
                    error: IpcError { code: IpcErrorCode::Internal, message: "fake service".to_string() },
                })?,
            }
        }

        // Push what is due.
        let welcomed = beat > 0;
        if welcomed && active && last_heartbeat.elapsed() >= script.heartbeat_every {
            send(&ServerMessage::Heartbeat { heartbeat: heartbeat(next_beat(&mut beat)) })?;
            last_heartbeat = Instant::now();
        }
        if let (Some(after), Some(elapsed), false) = (script.event_after, elapsed, event_sent)
            && active
            && elapsed >= after
        {
            send(&event(2))?;
            event_sent = true;
            if script.prompts {
                for message in prompt_sequence() {
                    send(&message)?;
                }
            }
        }
    }
}
