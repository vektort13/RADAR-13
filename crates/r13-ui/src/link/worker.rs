//! The I/O shell around [`LinkCore`]: the worker thread, one reader thread
//! per connection, the pipe client and the queues.
//!
//! # Threads
//!
//! * **Worker** (`r13-ui-link`): owns the [`LinkCore`] and the back-off; it
//!   connects, verifies, writes, runs the timers and hands events to the
//!   window side. It never blocks longer than [`CONNECT_TIMEOUT`] (300 ms,
//!   one connect attempt), [`WRITE_TIMEOUT`] (2 s, one frame) or [`TICK`]
//!   (250 ms, waiting for input).
//! * **Reader** (`r13-ui-reader`, one per connection): reads the pipe in
//!   chunks of 64 KiB, splits frames with `r13_policy::FrameDecoder` and
//!   decodes each body as a `ServerMessage`. It ends when the pipe ends, a
//!   read fails or the framing breaks, and says how ([`Inbound::Ended`]).
//!
//! # Queues
//!
//! 1. **Inbox** (to the worker): one bounded channel of
//!    [`INBOX_CAPACITY`] (1024) items. The reader blocks when it is full, so
//!    a flooding service is slowed down by its own pipe buffer instead of
//!    growing this process. The window side never blocks on it: a page
//!    request that does not fit is refused at once
//!    ([`LinkHandle::page_request`] returns it and the window side answers
//!    the page `unavailable`, [`crate::bridge::Refusal::busy`]), a status
//!    request that does not fit is dropped (the next periodic one follows
//!    within 4 s).
//! 2. **Events** (to the window side): a channel with a counter. At most
//!    [`TO_UI_CAPACITY`] (4096) events may wait. When the window side stops
//!    draining: a `msg` that does not fit closes the connection
//!    (`lost` / `link.ui_backlog`, the page would otherwise miss messages
//!    silently), a verdict that does not fit is skipped (the next one
//!    follows within 1 s), a `link` change is always queued (at most one per
//!    connection attempt, so this cannot grow without bound while the
//!    back-off runs).
//! 3. **Wake-up**: after queuing, the worker calls the waker (in the product
//!    `PostMessageW` to the main window) once until the window side has
//!    drained the queue ([`LinkHandle::drain`]).
//!
//! # One connection
//!
//! 1. Announce `connecting` (unless the last failure was `untrusted_service`
//!    or `protocol_mismatch`, see [`super::failure::announces_connecting`]).
//! 2. `PipeClient::connect(name, 300 ms)`; failures map through
//!    [`super::failure::connect_failure`].
//! 3. `verify_server(&ServerExpectation::privileged_service())`; failures map
//!    through [`super::failure::rejection_failure`]. Nothing has been sent yet.
//! 4. Start the reader; [`LinkCore::start`] sends `Hello`.
//! 5. Loop: feed the core with what arrives, tick it every 250 ms, perform
//!    its actions, until it says `Close`, the reader ends, a write fails or
//!    the host stops.
//! 6. Cancel the pipe (`PipeCanceller::cancel`), wait for the reader for at
//!    most [`READER_JOIN_TIMEOUT`] (2 s) while draining the inbox (page
//!    requests that arrive meanwhile are refused `unavailable`), then
//!    [`LinkCore::on_closed`] (`unavailable` for requests in flight), the
//!    `link` failure, the `fresh` verdict `disconnected`.
//! 7. Wait out the back-off ([`super::failure::Backoff`]; reset by a
//!    verified `Welcome`), refusing page requests meanwhile (`unavailable`),
//!    and start over.
//!
//! Every failure is built with a constructor of
//! [`super::failure::Failure`], so its detail is a reason code of the model.
//!
//! # Developer mode
//!
//! With `--dev` the host connects to [`r13_model::DEV_PIPE_NAME`]
//! (`\\.\pipe\radar13-dev-v1`) instead of [`r13_model::PIPE_NAME`], with
//! the same owner rule (an elevated developer console creates its pipe with
//! the owner `BUILTIN\Administrators`).
//!
//! # Limits
//!
//! * A reader blocked in the kernel that does not notice the cancel within
//!   2 s is left to finish on its own (detached); it holds only the pipe it
//!   was cancelled on.
//! * The service's messages are decoded on the reader thread, one frame
//!   (at most 1 MiB) at a time; the inbox holds at most 1024 decoded
//!   messages, so the memory bound is about 1 GiB in theory for a hostile
//!   peer sending maximal frames. A verified service sends small frames.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use r13_journal::FreshnessConfig;
use r13_model::{ClientMessage, ServerMessage};
use r13_policy::frame::{FrameDecoder, FrameError, decode, encode};
use r13_winsec::pipe::client::{PipeClient, ServerExpectation};

use super::failure::{
    Backoff, Failure, ReadEnd, announces_connecting, connect_failure, read_failure, rejection_failure,
};
use super::session::{Action, LinkCore};
use super::{HostEvent, PageAddr};
use crate::bridge::{LinkState, LinkUpdate};

/// Longest single connect attempt.
pub const CONNECT_TIMEOUT: Duration = Duration::from_millis(300);
/// Longest write of one frame.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// Timer resolution of the worker.
pub const TICK: Duration = Duration::from_millis(250);
/// Capacity of the worker's inbox.
pub const INBOX_CAPACITY: usize = 1024;
/// Events that may wait for the window side.
pub const TO_UI_CAPACITY: usize = 4096;
/// Longest wait for a cancelled reader.
pub const READER_JOIN_TIMEOUT: Duration = Duration::from_secs(2);
/// Bytes of a challenge (from the system CSPRNG).
pub const CHALLENGE_BYTES: usize = 16;
/// Size of one pipe read.
const READ_CHUNK_BYTES: usize = 64 * 1024;

/// A source of challenges for the worker: in the product the system CSPRNG.
pub type ChallengeSource = Box<dyn FnMut() -> Option<String> + Send>;

/// Wakes the window side up; called from the worker thread.
pub type Waker = Box<dyn Fn() + Send>;

/// The challenge source of the product: 16 bytes of `BCryptGenRandom` as hex.
pub fn system_challenges() -> ChallengeSource {
    Box::new(|| r13_winsec::random::nonce_hex(CHALLENGE_BYTES).ok())
}

/// What the worker needs to know.
#[derive(Clone, Debug)]
pub struct WorkerConfig {
    pub pipe_name: String,
    pub expectation: ServerExpectation,
    pub freshness: FreshnessConfig,
}

impl WorkerConfig {
    /// The service at `pipe_name` (the host's choice: `args::Options::pipe_name`,
    /// the installed service's pipe or, with `--dev`, the developer one); it
    /// must be owned by LocalSystem or Administrators.
    pub fn for_pipe(pipe_name: &str) -> Self {
        Self {
            pipe_name: pipe_name.to_string(),
            expectation: ServerExpectation::privileged_service(),
            freshness: FreshnessConfig::default(),
        }
    }
}

/// Input of the worker.
#[derive(Debug)]
enum Inbound {
    Message { connection: u64, message: Box<ServerMessage> },
    Undecodable { connection: u64 },
    Ended { connection: u64, end: ReadEnd },
    PageRequest { addr: PageAddr, page_request: u64, message: ClientMessage },
    StatusNow,
    Stop,
}

/// A page request was not queued: the worker's inbox
/// ([`INBOX_CAPACITY`]) is full, or the worker has ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InboxFull;

/// Counters of the queues, for the self-check report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueueStats {
    pub events_queued: u64,
    pub verdicts_skipped: u64,
    pub connections: u64,
    pub undecodable_frames: u64,
}

/// The events side shared by the worker and the window side.
#[derive(Debug)]
struct Outbox {
    pending: AtomicUsize,
    wake_armed: AtomicBool,
    stats: Mutex<QueueStats>,
}

struct EventSink {
    tx: Sender<HostEvent>,
    outbox: Arc<Outbox>,
    waker: Waker,
    announced: Option<LinkUpdate>,
}

impl EventSink {
    /// Queues `event`; `false` when a `msg` did not fit.
    fn deliver(&mut self, event: HostEvent) -> bool {
        let full = self.outbox.pending.load(Ordering::Acquire) >= TO_UI_CAPACITY;
        match &event {
            HostEvent::Link(update) => {
                if self.announced.as_ref() == Some(update) {
                    return true;
                }
                self.announced = Some(update.clone());
            }
            HostEvent::Fresh(_) if full => {
                self.stats(|stats| stats.verdicts_skipped = stats.verdicts_skipped.saturating_add(1));
                return true;
            }
            HostEvent::Message { .. } if full => return false,
            HostEvent::Fresh(_) | HostEvent::Message { .. } => {}
        }
        self.outbox.pending.fetch_add(1, Ordering::AcqRel);
        if self.tx.send(event).is_err() {
            // The window side is gone; the worker is about to be stopped.
            self.outbox.pending.fetch_sub(1, Ordering::AcqRel);
            return true;
        }
        self.stats(|stats| stats.events_queued = stats.events_queued.saturating_add(1));
        if !self.outbox.wake_armed.swap(true, Ordering::AcqRel) {
            (self.waker)();
        }
        true
    }

    fn stats(&self, update: impl FnOnce(&mut QueueStats)) {
        update(&mut self.outbox.stats.lock().unwrap_or_else(PoisonError::into_inner));
    }
}

/// The window side's handle on the worker.
pub struct LinkHandle {
    inbox: SyncSender<Inbound>,
    events: Receiver<HostEvent>,
    outbox: Arc<Outbox>,
    thread: Option<JoinHandle<()>>,
    stop_requested: Arc<AtomicBool>,
}

impl std::fmt::Debug for LinkHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkHandle").field("pending", &self.outbox.pending.load(Ordering::Relaxed)).finish()
    }
}

impl LinkHandle {
    /// Starts the worker thread.
    pub fn spawn(config: WorkerConfig, challenges: ChallengeSource, waker: Waker) -> std::io::Result<Self> {
        let (inbox, inbox_rx) = mpsc::sync_channel(INBOX_CAPACITY);
        let (events_tx, events) = mpsc::channel();
        let outbox = Arc::new(Outbox {
            pending: AtomicUsize::new(0),
            wake_armed: AtomicBool::new(false),
            stats: Mutex::new(QueueStats::default()),
        });
        let sink = EventSink { tx: events_tx, outbox: Arc::clone(&outbox), waker, announced: None };
        let stop_requested = Arc::new(AtomicBool::new(false));
        let worker = Worker {
            core: LinkCore::new(config.freshness),
            config,
            challenges,
            sink,
            inbox: inbox_rx,
            inbox_tx: inbox.clone(),
            epoch: Instant::now(),
            connection: 0,
            stop: false,
            stop_requested: Arc::clone(&stop_requested),
        };
        let thread = std::thread::Builder::new().name("r13-ui-link".to_string()).spawn(move || worker.run())?;
        Ok(Self { inbox, events, outbox, thread: Some(thread), stop_requested })
    }

    /// Queues a page request. When the inbox is full (or the worker has
    /// ended) the request is dropped and the caller answers the page itself,
    /// with `unavailable` ([`crate::bridge::Refusal::busy`]).
    pub fn page_request(&self, addr: PageAddr, page_request: u64, message: ClientMessage) -> Result<(), InboxFull> {
        if self.stop_requested.load(Ordering::Acquire) {
            return Err(InboxFull);
        }
        self.inbox.try_send(Inbound::PageRequest { addr, page_request, message }).map_err(|_| InboxFull)
    }

    /// Asks for a `GetStatus` now (rate-limited by the core).
    pub fn status_now(&self) {
        let _ = self.inbox.try_send(Inbound::StatusNow);
    }

    /// Takes every waiting event and re-arms the wake-up.
    pub fn drain(&self) -> Vec<HostEvent> {
        self.outbox.wake_armed.store(false, Ordering::Release);
        let mut out = Vec::new();
        while let Ok(event) = self.events.try_recv() {
            self.outbox.pending.fetch_sub(1, Ordering::AcqRel);
            out.push(event);
        }
        out
    }

    pub fn stats(&self) -> QueueStats {
        *self.outbox.stats.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Stops the worker and waits for it for at most `timeout`. The worker
    /// notices within one tick or one connect attempt.
    pub fn shutdown(&mut self, timeout: Duration) -> bool {
        // The worker and reader keep their own senders, so dropping this
        // sender cannot stop a worker whose inbox was full. The atomic flag
        // cannot be displaced by page requests or a flooding peer.
        self.stop_requested.store(true, Ordering::Release);
        let _ = self.inbox.try_send(Inbound::Stop);
        let Some(thread) = self.thread.take() else {
            return true;
        };
        let deadline = Instant::now() + timeout;
        while !thread.is_finished() {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
            // Keep the event queue short so a blocked worker can move on.
            while self.events.try_recv().is_ok() {
                self.outbox.pending.fetch_sub(1, Ordering::AcqRel);
            }
        }
        thread.join().is_ok()
    }
}

impl Drop for LinkHandle {
    fn drop(&mut self) {
        self.shutdown(Duration::from_secs(3));
    }
}

struct Worker {
    config: WorkerConfig,
    core: LinkCore,
    challenges: ChallengeSource,
    sink: EventSink,
    inbox: Receiver<Inbound>,
    /// Handed to readers.
    inbox_tx: SyncSender<Inbound>,
    epoch: Instant,
    connection: u64,
    stop: bool,
    stop_requested: Arc<AtomicBool>,
}

/// How a connection ended.
enum Ended {
    Failed(Failure),
    Stopped,
}

impl Worker {
    fn stopping(&self) -> bool {
        self.stop || self.stop_requested.load(Ordering::Acquire)
    }

    fn now(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn run(mut self) {
        let mut backoff = Backoff::default();
        let mut last_state: Option<LinkState> = None;
        self.perform_idle_tick();
        while !self.stopping() {
            if announces_connecting(last_state) {
                self.sink.deliver(HostEvent::Link(LinkUpdate::new(LinkState::Connecting, None)));
            }
            let failure = match PipeClient::connect(&self.config.pipe_name, CONNECT_TIMEOUT) {
                Err(error) => connect_failure(&error),
                Ok(client) => match client.verify_server(&self.config.expectation) {
                    Err(rejected) => rejection_failure(&rejected),
                    Ok(_) => match self.run_connection(client, &mut backoff) {
                        Ended::Failed(failure) => failure,
                        Ended::Stopped => break,
                    },
                },
            };
            self.sink.deliver(HostEvent::Link(failure.update()));
            last_state = Some(failure.state);
            self.perform_idle_tick();
            let delay = backoff.next(failure.retry);
            self.wait_disconnected(delay);
        }
    }

    /// Waits `delay` while not connected: refuses page requests, keeps the
    /// verdict going, notices a stop.
    fn wait_disconnected(&mut self, delay: Duration) {
        let deadline = Instant::now() + delay;
        while !self.stopping() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            match self.inbox.recv_timeout(left.min(TICK)) {
                Ok(inbound) => self.handle_while_disconnected(inbound),
                Err(RecvTimeoutError::Timeout) => self.perform_idle_tick(),
                Err(RecvTimeoutError::Disconnected) => self.stop = true,
            }
        }
    }

    fn handle_while_disconnected(&mut self, inbound: Inbound) {
        match inbound {
            Inbound::PageRequest { addr, page_request, message } => {
                let now = self.now();
                let actions = self.core.on_page_request(addr, page_request, message, now);
                self.perform_events_only(actions);
            }
            Inbound::Stop => self.stop = true,
            // Late input of an ended connection, or nothing to do.
            Inbound::Message { .. } | Inbound::Undecodable { .. } | Inbound::Ended { .. } | Inbound::StatusNow => {}
        }
    }

    fn perform_idle_tick(&mut self) {
        let now = self.now();
        let challenges = &mut self.challenges;
        let actions = self.core.tick(now, &mut || challenges());
        self.perform_events_only(actions);
    }

    /// Performs actions when there is no pipe to send on.
    fn perform_events_only(&mut self, actions: Vec<Action>) {
        for action in actions {
            if let Action::Event(event) = action {
                self.sink.deliver(event);
            }
        }
    }

    fn run_connection(&mut self, client: PipeClient, backoff: &mut Backoff) -> Ended {
        self.connection = self.connection.wrapping_add(1);
        let connection = self.connection;
        self.sink.stats(|stats| stats.connections = stats.connections.saturating_add(1));
        let client = Arc::new(client);
        let reader = {
            let client = Arc::clone(&client);
            let inbox = self.inbox_tx.clone();
            std::thread::Builder::new()
                .name("r13-ui-reader".to_string())
                .spawn(move || read_connection(&client, connection, &inbox))
        };
        let reader = match reader {
            Ok(reader) => reader,
            Err(error) => return Ended::Failed(Failure::read_failed(error)),
        };

        let now = self.now();
        let first = self.core.start(now, (self.challenges)());
        let mut outcome = self.perform(&client, first);
        let mut last_tick = Instant::now();
        while outcome.is_none() {
            if self.core.is_connected() {
                backoff.reset();
            }
            if self.stopping() {
                outcome = Some(Ended::Stopped);
                break;
            }
            let wait = TICK.saturating_sub(last_tick.elapsed());
            let actions = match self.inbox.recv_timeout(wait) {
                Ok(inbound) => self.handle_connected(inbound, connection, &mut outcome),
                Err(RecvTimeoutError::Timeout) => Vec::new(),
                Err(RecvTimeoutError::Disconnected) => {
                    outcome = Some(Ended::Stopped);
                    Vec::new()
                }
            };
            if outcome.is_none() {
                outcome = self.perform(&client, actions);
            }
            if outcome.is_none() && last_tick.elapsed() >= TICK {
                last_tick = Instant::now();
                let now = self.now();
                let challenges = &mut self.challenges;
                let actions = self.core.tick(now, &mut || challenges());
                outcome = self.perform(&client, actions);
            }
        }

        // Close: cancel the pipe, wait for the reader, answer what is in flight.
        client.canceller().cancel();
        let deadline = Instant::now() + READER_JOIN_TIMEOUT;
        while !reader.is_finished() && Instant::now() < deadline {
            match self.inbox.recv_timeout(Duration::from_millis(20)) {
                Ok(Inbound::Stop) => self.stop = true,
                Ok(Inbound::PageRequest { addr, page_request, message }) => {
                    // The core is closing: this is refused.
                    let now = self.now();
                    let actions = self.core.on_page_request(addr, page_request, message, now);
                    self.perform_events_only(actions);
                }
                Ok(_) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => self.stop = true,
            }
        }
        if reader.is_finished() {
            let _ = reader.join();
        }
        let closing = self.core.on_closed();
        self.perform_events_only(closing);
        self.sink.stats(|stats| {
            stats.undecodable_frames = self.core.stats().undecodable_frames;
        });
        outcome.unwrap_or(Ended::Stopped)
    }

    fn handle_connected(&mut self, inbound: Inbound, connection: u64, outcome: &mut Option<Ended>) -> Vec<Action> {
        let now = self.now();
        match inbound {
            Inbound::Message { connection: from, message } if from == connection => {
                let challenges = &mut self.challenges;
                self.core.on_message(*message, now, &mut || challenges())
            }
            Inbound::Undecodable { connection: from } if from == connection => self.core.on_undecodable(),
            Inbound::Ended { connection: from, end } if from == connection => {
                *outcome = Some(Ended::Failed(read_failure(&end)));
                Vec::new()
            }
            Inbound::PageRequest { addr, page_request, message } => {
                self.core.on_page_request(addr, page_request, message, now)
            }
            Inbound::StatusNow => {
                let challenges = &mut self.challenges;
                self.core.status_now(now, &mut || challenges())
            }
            Inbound::Stop => {
                *outcome = Some(Ended::Stopped);
                Vec::new()
            }
            Inbound::Message { .. } | Inbound::Undecodable { .. } | Inbound::Ended { .. } => Vec::new(),
        }
    }

    /// Performs the core's actions; `Some` when the connection must end.
    fn perform(&mut self, client: &PipeClient, actions: Vec<Action>) -> Option<Ended> {
        if self.stopping() {
            return Some(Ended::Stopped);
        }
        for action in actions {
            if self.stopping() {
                return Some(Ended::Stopped);
            }
            match action {
                Action::Send(message) => {
                    let frame = match encode(&message) {
                        Ok(frame) => frame,
                        Err(_) => return Some(Ended::Failed(Failure::encode_failed())),
                    };
                    if client.send(&[&frame], WRITE_TIMEOUT).is_err() {
                        return Some(Ended::Failed(Failure::write_failed()));
                    }
                }
                Action::Event(event) => {
                    if !self.sink.deliver(event) {
                        return Some(Ended::Failed(Failure::ui_backlog()));
                    }
                }
                Action::Close(failure) => return Some(Ended::Failed(failure)),
            }
        }
        None
    }
}

/// The reader thread of one connection.
fn read_connection(client: &PipeClient, connection: u64, inbox: &SyncSender<Inbound>) {
    let end = read_frames(client, connection, inbox);
    let _ = inbox.send(Inbound::Ended { connection, end });
}

fn read_frames(mut client: &PipeClient, connection: u64, inbox: &SyncSender<Inbound>) -> ReadEnd {
    use std::io::Read;
    let mut decoder = FrameDecoder::new();
    let mut buffer = vec![0u8; READ_CHUNK_BYTES];
    loop {
        let read = match client.read(&mut buffer) {
            Ok(0) => return ReadEnd::Closed,
            Ok(read) => read,
            Err(error) => return ReadEnd::Failed(error.kind().to_string()),
        };
        decoder.push(buffer.get(..read).unwrap_or_default());
        loop {
            let body = match decoder.next_frame() {
                Ok(Some(body)) => body,
                Ok(None) => break,
                Err(_) => return ReadEnd::BadFrame,
            };
            let inbound = match decode::<ServerMessage>(&body) {
                Ok(message) => Inbound::Message { connection, message: Box::new(message) },
                Err(
                    FrameError::InvalidUtf8 { .. } | FrameError::InvalidJson { .. } | FrameError::InvalidMessage { .. },
                ) => Inbound::Undecodable { connection },
                Err(_) => return ReadEnd::BadFrame,
            };
            if inbox.send(inbound).is_err() {
                return ReadEnd::Closed;
            }
        }
    }
}

#[cfg(test)]
mod tests;
