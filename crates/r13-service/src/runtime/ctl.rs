//! `radar13-service ctl`: a command-line client of the service pipe.
//!
//! # Steps
//!
//! 1. Connect to the pipe (at most [`CONNECT_TIMEOUT`] = 5 s) and verify the
//!    server with `ServerExpectation::privileged_service`: the pipe object
//!    must be owned by `SYSTEM` or `BUILTIN\Administrators`. A pipe created
//!    by an ordinary program under the same name is refused before anything
//!    is sent.
//! 2. `Hello { protocol: 1, challenge }` with a fresh 16-byte random
//!    challenge; the `Welcome` must echo it ([`REPLY_TIMEOUT`] = 10 s).
//! 3. The action: one request and its reply, or (`watch`) reading for the
//!    given time.
//! 4. Every message received is printed as one JSON line, exactly as the
//!    service sent it (pushed heartbeats, events and prompts included). ctl's
//!    own lines carry a `type` that no service message uses: `ctl_connected`,
//!    `ctl_error`, `ctl_shutdown`, `ctl_scan_events`.
//!
//! `decide --seq N --offer K`: the service re-sends its open prompts after
//! `Welcome`; ctl waits for the prompt about record `N` (at most
//! [`PROMPT_WAIT`] = 2 s), takes its offer number `K` (0-based) and sends a
//! `Decide` with the prompt's nonce and subject and the newest policy version
//! it has seen. A `StalePolicy` answer is retried once after a `GetStatus`.
//!
//! `revoke --rule ID` sends the policy version of the newest heartbeat.
//!
//! `activity --minutes M` asks for the `M` whole minutes that end with the
//! current minute: `to` is the end of the current minute, `from` is `M`
//! minutes earlier (both on a minute, as the protocol requires; `M` one-minute
//! buckets).
//!
//! `rules [--limit N]` reads every page: `GetRules { after, limit: N }`
//! starting with `after: None`, then with `after` = the last id received
//! while the reply says `more`. It stops with an error when a page that says
//! `more` does not move past the previous one, or after [`MAX_RULE_PAGES`]
//! pages (the store holds at most `r13_policy::store::MAX_RULES` = 10 000
//! rules, so with `N` = 1 that many pages plus one can be needed). Every page
//! is printed as the service sent it.
//!
//! `shutdown`, `scan-events status|enable|disable` and `wfp purge` go to the
//! control pipe `<pipe>-control` (same server verification): one request
//! frame, one answer frame, printed as `ctl_shutdown`, `ctl_scan_events`
//! (with the service's `scan_events` report: outcome or error, keywords and
//! saved original as hex, the change and its journal record, the state of
//! `wfp_inbound`) or `ctl_wfp_purge` (with the service's `wfp_purge` report,
//! or the reason and `detail` of a refusal). `scan-events enable` and
//! `disable` change a setting of the whole computer; what is decided, saved
//! and journaled is in the core's `settings` module. `wfp purge` is answered
//! only by the installed service (`dev_mode` by the developer console); what
//! it deletes and withdraws is in the service's `wfp` module.
//!
//! Frames are read with the incremental decoder, so a read timeout between
//! or inside frames loses nothing. Exit code 0 on success, 1 when the service
//! could not be reached or verified, or refused the request.

use std::io::Read;
use std::time::{Duration, Instant};

use r13_model::{
    ClientMessage, DecisionCommand, EventFilter, IpcErrorCode, PROTOCOL_VERSION, Prompt, RuleId, ServerMessage,
};
use r13_policy::frame::{self, FrameDecoder};
use r13_winsec::pipe::client::{PipeClient, ServerExpectation};
use serde_json::json;

use super::cli::{CtlAction, control_pipe_name};
use super::pipe::{ControlReply, ControlRequest};
use super::print_json_line;
use crate::core::ScanEventsAction;

/// Longest wait for the pipe.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest wait for a reply.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest wait for a re-sent prompt before `decide` gives up.
pub const PROMPT_WAIT: Duration = Duration::from_secs(2);
/// Deadline of one frame write.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest single blocking read.
pub const READ_SLICE: Duration = Duration::from_millis(200);
/// Read buffer.
pub const READ_CHUNK: usize = 64 * 1024;
/// Open prompts remembered (the core keeps at most 64 open as well).
pub const MAX_PROMPTS_KEPT: usize = 64;
/// Bytes of a challenge.
pub const CHALLENGE_BYTES: usize = 16;
/// Most `GetRules` pages one `ctl rules` reads.
pub const MAX_RULE_PAGES: usize = r13_policy::store::MAX_RULES + 1;
/// One minute in milliseconds.
const MINUTE_MS: i64 = 60_000;
/// Exit code: done.
pub const EXIT_OK: i32 = 0;
/// Exit code: not reached, not verified, or refused.
pub const EXIT_FAILED: i32 = 1;

/// The request id of a reply, if the message is one.
pub fn reply_to(message: &ServerMessage) -> Option<u64> {
    match message {
        ServerMessage::Status { request, .. }
        | ServerMessage::Events { request, .. }
        | ServerMessage::Activity { request, .. }
        | ServerMessage::Apps { request, .. }
        | ServerMessage::Rules { request, .. }
        | ServerMessage::Sessions { request, .. }
        | ServerMessage::DecisionResult { request, .. } => Some(*request),
        ServerMessage::Error { request, .. } => *request,
        ServerMessage::Welcome { .. }
        | ServerMessage::Heartbeat { .. }
        | ServerMessage::Event { .. }
        | ServerMessage::Prompt { .. }
        | ServerMessage::PromptClosed { .. } => None,
    }
}

/// Adds `item` to `items`, replacing an equal one; at [`MAX_PROMPTS_KEPT`]
/// the oldest is dropped first.
fn remember<T>(items: &mut Vec<T>, item: T, same: impl Fn(&T, &T) -> bool) {
    items.retain(|known| !same(known, &item));
    if items.len() >= MAX_PROMPTS_KEPT {
        items.remove(0);
    }
    items.push(item);
}

/// What the client has learned from the messages so far.
#[derive(Debug, Default)]
struct View {
    policy_version: u64,
    prompts: Vec<Prompt>,
}

impl View {
    fn observe(&mut self, message: &ServerMessage) {
        match message {
            ServerMessage::Welcome { heartbeat, .. }
            | ServerMessage::Status { heartbeat, .. }
            | ServerMessage::Heartbeat { heartbeat } => self.policy_version = heartbeat.policy_version,
            ServerMessage::Rules { policy_version, .. } | ServerMessage::DecisionResult { policy_version, .. } => {
                self.policy_version = *policy_version;
            }
            ServerMessage::Prompt { prompt } => {
                remember(&mut self.prompts, prompt.clone(), |a, b| a.seq == b.seq);
            }
            ServerMessage::PromptClosed { seq, .. } => self.prompts.retain(|known| known.seq != *seq),
            _ => {}
        }
    }
}

/// A verified connection.
struct Session {
    client: PipeClient,
    decoder: FrameDecoder,
    buffer: Vec<u8>,
    next_request: u64,
    view: View,
}

fn deadline(after: Duration) -> Instant {
    Instant::now() + after
}

fn connect(pipe: &str) -> Result<PipeClient, String> {
    let client = PipeClient::connect(pipe, CONNECT_TIMEOUT).map_err(|error| format!("connect {pipe}: {error}"))?;
    let server = client
        .verify_server(&ServerExpectation::privileged_service())
        .map_err(|error| format!("server verification of {pipe} failed: {error}"))?;
    print_json_line(&json!({
        "type": "ctl_connected",
        "pipe": pipe,
        "server_owner_sid": server.owner_sid,
        "server_pid": server.process.pid,
    }));
    client.set_read_timeout(Some(READ_SLICE));
    Ok(client)
}

impl Session {
    fn new(client: PipeClient) -> Self {
        Self {
            client,
            decoder: FrameDecoder::new(),
            buffer: vec![0; READ_CHUNK],
            next_request: 1,
            view: View::default(),
        }
    }

    fn send(&self, message: &ClientMessage) -> Result<(), String> {
        let frame = frame::encode(message).map_err(|error| format!("encode: {error}"))?;
        self.client.send(&[&frame], SEND_TIMEOUT).map_err(|error| format!("send: {error}"))
    }

    fn request_id(&mut self) -> u64 {
        let id = self.next_request;
        self.next_request = self.next_request.saturating_add(1);
        id
    }

    /// Reads, prints and observes messages until one satisfies `wanted`
    /// (returned) or the deadline passes (`Ok(None)`).
    fn read_until(
        &mut self,
        until: Instant,
        mut wanted: impl FnMut(&ServerMessage) -> bool,
    ) -> Result<Option<ServerMessage>, String> {
        loop {
            while let Some(body) = self.decoder.next_frame().map_err(|error| format!("framing: {error}"))? {
                match frame::decode::<ServerMessage>(&body) {
                    Ok(message) => {
                        print_json_line(&message);
                        self.view.observe(&message);
                        if wanted(&message) {
                            return Ok(Some(message));
                        }
                    }
                    Err(error) => print_json_line(&json!({ "type": "ctl_error", "error": format!("decode: {error}") })),
                }
            }
            if Instant::now() >= until {
                return Ok(None);
            }
            let mut reader = &self.client;
            match reader.read(&mut self.buffer) {
                Ok(0) => return Err("the service closed the connection".to_string()),
                Ok(count) => self.decoder.push(self.buffer.get(..count).unwrap_or_default()),
                Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {}
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(format!("read: {error}")),
            }
        }
    }

    /// Sends a request and waits for its reply.
    fn request(&mut self, build: impl FnOnce(u64) -> ClientMessage) -> Result<ServerMessage, String> {
        let id = self.request_id();
        self.send(&build(id))?;
        self.read_until(deadline(REPLY_TIMEOUT), |message| reply_to(message) == Some(id))?
            .ok_or_else(|| format!("no reply to request {id} within {} s", REPLY_TIMEOUT.as_secs()))
    }

    fn hello(&mut self) -> Result<(), String> {
        let challenge = r13_winsec::random::nonce_hex(CHALLENGE_BYTES).map_err(|error| format!("random: {error}"))?;
        self.send(&ClientMessage::Hello { protocol: PROTOCOL_VERSION, challenge: challenge.clone() })?;
        let reply = self.read_until(deadline(REPLY_TIMEOUT), |message| {
            matches!(message, ServerMessage::Welcome { .. } | ServerMessage::Error { .. })
        })?;
        match reply {
            Some(ServerMessage::Welcome { challenge: echo, .. }) if echo == challenge => Ok(()),
            Some(ServerMessage::Welcome { .. }) => Err("the Welcome did not echo the challenge".to_string()),
            Some(ServerMessage::Error { error, .. }) => Err(format!("refused: {:?} {}", error.code, error.message)),
            _ => Err("no Welcome".to_string()),
        }
    }

    fn status(&mut self) -> Result<ServerMessage, String> {
        let challenge = r13_winsec::random::nonce_hex(CHALLENGE_BYTES).map_err(|error| format!("random: {error}"))?;
        let expected = challenge.clone();
        let reply = self.request(|request| ClientMessage::GetStatus { request, challenge })?;
        match &reply {
            ServerMessage::Status { challenge, .. } if *challenge != expected => {
                Err("the Status did not echo the challenge".to_string())
            }
            _ => Ok(reply),
        }
    }
}

fn refused(reply: &ServerMessage) -> Option<String> {
    match reply {
        ServerMessage::Error { error, .. } | ServerMessage::DecisionResult { error: Some(error), .. } => {
            Some(format!("{:?}: {}", error.code, error.message))
        }
        _ => None,
    }
}

fn decide(session: &mut Session, seq: u64, offer: usize) -> Result<ServerMessage, String> {
    if !session.view.prompts.iter().any(|prompt| prompt.seq == seq) {
        session.read_until(
            deadline(PROMPT_WAIT),
            |message| matches!(message, ServerMessage::Prompt { prompt } if prompt.seq == seq),
        )?;
    }
    let prompt = session
        .view
        .prompts
        .iter()
        .find(|prompt| prompt.seq == seq)
        .cloned()
        .ok_or_else(|| format!("no open prompt about record {seq} was shown to this client"))?;
    let chosen =
        prompt.offers.get(offer).cloned().ok_or_else(|| {
            format!("the prompt about record {seq} has {} offers; --offer {offer}", prompt.offers.len())
        })?;
    let mut retried = false;
    loop {
        let command = DecisionCommand {
            seq,
            nonce: prompt.nonce.clone(),
            policy_version: session.view.policy_version,
            subject: prompt.subject.clone(),
            capability: chosen.capability,
            decision: chosen.decision,
            term: chosen.term.clone(),
        };
        let reply = session.request(|request| ClientMessage::Decide { request, command })?;
        let stale = matches!(
            &reply,
            ServerMessage::DecisionResult { error: Some(error), .. } if error.code == IpcErrorCode::StalePolicy
        );
        if stale && !retried {
            retried = true;
            session.status()?;
            continue;
        }
        return Ok(reply);
    }
}

/// The range of `activity --minutes`: `minutes` whole minutes ending with
/// the minute of `now_utc_ms` (module documentation).
pub fn activity_range(now_utc_ms: i64, minutes: u32) -> (i64, i64) {
    let start_of_minute = now_utc_ms.saturating_sub(now_utc_ms.rem_euclid(MINUTE_MS));
    let to = start_of_minute.saturating_add(MINUTE_MS);
    let from = to.saturating_sub(i64::from(minutes).saturating_mul(MINUTE_MS));
    (from, to)
}

/// Where the next page of rules starts: `None` after the last page (`more`
/// false), else the id of the last rule received (`last`). `Err` when the
/// page says `more` but does not move past `after`.
fn next_rules_page(more: bool, last: Option<RuleId>, after: Option<RuleId>) -> Result<Option<RuleId>, String> {
    if !more {
        return Ok(None);
    }
    match last {
        Some(last) if after.is_none_or(|after| last > after) => Ok(Some(last)),
        _ => Err("the service said more rules follow, but the page did not move forward".to_string()),
    }
}

/// `rules`: every page (module documentation). Returns the last reply (a
/// refusal ends the paging and is returned).
fn all_rules(session: &mut Session, limit: u32) -> Result<ServerMessage, String> {
    let mut after = None;
    for _ in 0..MAX_RULE_PAGES {
        let reply = session.request(|request| ClientMessage::GetRules { request, after, limit })?;
        let (more, last) = match &reply {
            ServerMessage::Rules { rules, more, .. } => (*more, rules.last().map(|rule| rule.id)),
            _ => (false, None),
        };
        match next_rules_page(more, last, after)? {
            Some(next) => after = Some(next),
            None => return Ok(reply),
        }
    }
    Err(format!("more than {MAX_RULE_PAGES} pages of rules"))
}

fn act(session: &mut Session, action: &CtlAction) -> Result<i32, String> {
    let reply = match action {
        CtlAction::Status => session.status()?,
        CtlAction::Events { limit } => session.request(|request| ClientMessage::GetEvents {
            request,
            before_seq: None,
            limit: *limit,
            filter: EventFilter::default(),
        })?,
        CtlAction::Activity { minutes } => {
            let (from, to) = activity_range(r13_winsec::clock::now().utc_ms, *minutes);
            session.request(|request| ClientMessage::GetActivity {
                request,
                from_utc_ms: from,
                to_utc_ms: to,
                bucket_ms: 60_000,
                category: None,
            })?
        }
        CtlAction::Apps => session.request(|request| ClientMessage::GetApps { request })?,
        CtlAction::Rules { limit } => all_rules(session, *limit)?,
        CtlAction::Sessions => session.request(|request| ClientMessage::GetSessions { request })?,
        CtlAction::Watch { seconds } => {
            session.read_until(deadline(Duration::from_secs(*seconds)), |_| false)?;
            return Ok(EXIT_OK);
        }
        CtlAction::Decide { seq, offer } => decide(session, *seq, *offer)?,
        CtlAction::Revoke { rule } => {
            let policy_version = session.view.policy_version;
            session.request(|request| ClientMessage::RevokeRule { request, rule: RuleId(*rule), policy_version })?
        }
        CtlAction::Shutdown | CtlAction::ScanEvents(_) | CtlAction::WfpPurge => {
            return Err("this action goes to the control pipe".to_string());
        }
    };
    match refused(&reply) {
        Some(reason) => {
            print_json_line(&json!({ "type": "ctl_error", "error": format!("refused: {reason}") }));
            Ok(EXIT_FAILED)
        }
        None => Ok(EXIT_OK),
    }
}

fn shutdown(pipe: &str) -> Result<i32, String> {
    let reply = control(pipe, &ControlRequest::Shutdown)?;
    print_json_line(&json!({ "type": "ctl_shutdown", "ok": reply.ok, "reason": reply.reason }));
    Ok(if reply.ok { EXIT_OK } else { EXIT_FAILED })
}

fn scan_events(pipe: &str, action: ScanEventsAction) -> Result<i32, String> {
    let reply = control(pipe, &ControlRequest::ScanEvents { action })?;
    print_json_line(&json!({
        "type": "ctl_scan_events",
        "ok": reply.ok,
        "reason": reply.reason,
        "scan_events": reply.scan_events,
    }));
    Ok(if reply.ok { EXIT_OK } else { EXIT_FAILED })
}

fn wfp_purge(pipe: &str) -> Result<i32, String> {
    let reply = control(pipe, &ControlRequest::WfpPurge)?;
    print_json_line(&json!({
        "type": "ctl_wfp_purge",
        "ok": reply.ok,
        "reason": reply.reason,
        "detail": reply.detail,
        "wfp_purge": reply.wfp_purge,
    }));
    Ok(if reply.ok { EXIT_OK } else { EXIT_FAILED })
}

/// Sends one request to the control pipe and reads its one answer.
fn control(pipe: &str, request: &ControlRequest) -> Result<ControlReply, String> {
    let name = control_pipe_name(pipe);
    let client = connect(&name)?;
    let request = frame::encode(request).map_err(|error| format!("encode: {error}"))?;
    client.send(&[&request], SEND_TIMEOUT).map_err(|error| format!("send: {error}"))?;
    let mut decoder = FrameDecoder::new();
    let mut buffer = vec![0; 4096];
    let until = deadline(REPLY_TIMEOUT);
    let body = loop {
        if let Some(body) = decoder.next_frame().map_err(|error| format!("framing: {error}"))? {
            break body;
        }
        if Instant::now() >= until {
            return Err("no answer from the control pipe".to_string());
        }
        let mut reader = &client;
        match reader.read(&mut buffer) {
            Ok(0) => return Err("the control pipe closed without an answer".to_string()),
            Ok(count) => decoder.push(buffer.get(..count).unwrap_or_default()),
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {}
            Err(error) => return Err(format!("read: {error}")),
        }
    };
    frame::decode(&body).map_err(|error| format!("decode: {error}"))
}

/// Runs `ctl` and returns the exit code.
pub fn run(pipe: &str, action: &CtlAction) -> i32 {
    let outcome = match action {
        CtlAction::Shutdown => shutdown(pipe),
        CtlAction::ScanEvents(scan) => scan_events(pipe, *scan),
        CtlAction::WfpPurge => wfp_purge(pipe),
        _ => connect(pipe).and_then(|client| {
            let mut session = Session::new(client);
            session.hello()?;
            act(&mut session, action)
        }),
    };
    match outcome {
        Ok(code) => code,
        Err(error) => {
            print_json_line(&json!({ "type": "ctl_error", "error": error }));
            eprintln!("radar13-service ctl: {error}");
            EXIT_FAILED
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "read-only requests to the installed privileged service"]
    fn installed_activity_categories_partition_the_same_closed_minutes() {
        let mut session = Session::new(connect(r13_model::PIPE_NAME).expect("installed service"));
        session.hello().unwrap();
        let end = r13_winsec::clock::now().utc_ms.div_euclid(MINUTE_MS) * MINUTE_MS - 2 * MINUTE_MS;
        let mut query = |category| {
            let reply = session
                .request(|request| ClientMessage::GetActivity {
                    request,
                    from_utc_ms: end - 60 * MINUTE_MS,
                    to_utc_ms: end,
                    bucket_ms: 60_000,
                    category,
                })
                .unwrap();
            let ServerMessage::Activity { category: echoed, from_utc_ms, buckets, .. } = reply else {
                panic!("activity reply expected")
            };
            assert_eq!(echoed, category);
            (from_utc_ms, buckets)
        };
        let (from, all) = query(None);
        let groups: Vec<_> = r13_model::AppCategory::ALL
            .into_iter()
            .map(|category| {
                let (group_from, buckets) = query(Some(category));
                assert_eq!(group_from, from);
                assert_eq!(buckets.len(), all.len());
                buckets
            })
            .collect();
        for (index, bucket) in all.iter().enumerate() {
            assert_eq!(groups.iter().map(|group| group[index].attention).sum::<u32>(), bucket.attention);
            assert_eq!(groups.iter().map(|group| group[index].suspicious).sum::<u32>(), bucket.suspicious);
            for cap in r13_model::Capability::ALL {
                let count = |bucket: &r13_model::ActivityBucket| {
                    bucket.counts.iter().find(|item| item.capability == cap).map_or(0, |item| item.count)
                };
                assert_eq!(groups.iter().map(|group| count(&group[index])).sum::<u32>(), count(bucket));
            }
        }
        println!("Installed service: {} closed-minute buckets, six category partitions verified", all.len());
    }
    use r13_model::{IpcError, PromptClosedReason};

    #[test]
    fn replies_are_matched_by_request_id() {
        let reply = ServerMessage::Apps { request: 4, apps: Vec::new(), total: 0 };
        assert_eq!(reply_to(&reply), Some(4));
        let error = ServerMessage::Error {
            request: None,
            error: IpcError { code: IpcErrorCode::BadFrame, message: String::new() },
        };
        assert_eq!(reply_to(&error), None);
        assert_eq!(reply_to(&ServerMessage::PromptClosed { seq: 3, reason: PromptClosedReason::Expired }), None);
    }

    #[test]
    fn the_policy_version_follows_the_newest_message() {
        let mut view = View::default();
        view.observe(&ServerMessage::PromptClosed { seq: 1, reason: PromptClosedReason::Answered });
        assert!(view.prompts.is_empty());
        view.observe(&ServerMessage::DecisionResult {
            request: 1,
            policy_version: 7,
            rule: None,
            error: None,
            scope: None,
        });
        assert_eq!(view.policy_version, 7);
    }

    #[test]
    fn remembered_prompts_replace_equal_ones_and_stop_at_the_cap() {
        let mut items: Vec<(u64, u8)> = Vec::new();
        for seq in 0..MAX_PROMPTS_KEPT as u64 {
            remember(&mut items, (seq, 0), |a, b| a.0 == b.0);
        }
        remember(&mut items, (3, 1), |a, b| a.0 == b.0);
        assert_eq!(items.len(), MAX_PROMPTS_KEPT);
        assert_eq!(items.last(), Some(&(3, 1)));
        remember(&mut items, (1_000, 0), |a, b| a.0 == b.0);
        assert_eq!(items.len(), MAX_PROMPTS_KEPT, "the oldest was dropped");
        assert_eq!(items.first().map(|item| item.0), Some(1));
    }

    #[test]
    fn the_activity_range_is_whole_minutes_ending_with_the_current_one() {
        let (from, to) = activity_range(1_700_000_012_345, 60);
        assert_eq!(to, 1_700_000_040_000);
        assert_eq!(to - from, 60 * MINUTE_MS);
        assert_eq!(from.rem_euclid(MINUTE_MS), 0);
        // On a minute boundary the current minute is the one starting now.
        let (from, to) = activity_range(1_700_000_040_000, 1);
        assert_eq!((from, to), (1_700_000_040_000, 1_700_000_100_000));
        // The protocol's cap fits exactly.
        let (from, to) = activity_range(5, r13_model::MAX_ACTIVITY_BUCKETS);
        assert_eq!((to - from) / MINUTE_MS, i64::from(r13_model::MAX_ACTIVITY_BUCKETS));
    }

    #[test]
    fn rule_pages_follow_more_and_must_move_forward() {
        assert_eq!(next_rules_page(false, Some(RuleId(2)), None), Ok(None));
        assert_eq!(next_rules_page(true, Some(RuleId(2)), None), Ok(Some(RuleId(2))));
        assert_eq!(next_rules_page(true, Some(RuleId(5)), Some(RuleId(2))), Ok(Some(RuleId(5))));
        assert!(next_rules_page(true, Some(RuleId(2)), Some(RuleId(2))).is_err(), "no progress");
        assert!(next_rules_page(true, None, None).is_err(), "empty page with more");
        assert_eq!(next_rules_page(false, None, Some(RuleId(9))), Ok(None), "an empty last page");
    }

    #[test]
    fn refusals_are_recognised() {
        let refused = refused(&ServerMessage::DecisionResult {
            request: 1,
            policy_version: 1,
            rule: None,
            error: Some(IpcError { code: IpcErrorCode::StalePolicy, message: "x".into() }),
            scope: None,
        });
        assert!(refused.is_some_and(|text| text.starts_with("StalePolicy")));
    }
}
