//! Live tests of the worker against the fake service of
//! `tests/common/fake_service.rs`. They create named pipes, so they are
//! ignored by default; run them with `-- --ignored` from an elevated
//! developer shell (the built-in pipe policies need an elevated creator).
//! Every pipe exists only while its test runs.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use r13_model::{ClientMessage, IpcErrorCode, LinkFreshness, ServerMessage};
use r13_winsec::pipe::PipePolicy;

use super::{LinkHandle, WorkerConfig, system_challenges};
use crate::bridge::LinkState;
use crate::link::{Audience, HostEvent, PageAddr, PageId};

#[path = "../../../tests/common/fake_service.rs"]
mod fake_service;

use fake_service::{FakeService, Script};

fn unique_pipe(label: &str) -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    format!(r"\\.\pipe\radar13-test-{label}-{}-{}-{nanos}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed))
}

/// Drains the worker every 20 ms until `done` says so or `limit` passes.
fn collect(
    handle: &LinkHandle,
    limit: Duration,
    mut on_event: impl FnMut(&HostEvent),
    mut done: impl FnMut(&[(Duration, HostEvent)]) -> bool,
) -> Vec<(Duration, HostEvent)> {
    let start = Instant::now();
    let mut seen = Vec::new();
    while start.elapsed() < limit {
        for event in handle.drain() {
            on_event(&event);
            seen.push((start.elapsed(), event));
        }
        if done(&seen) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    seen
}

fn link_of(event: &HostEvent) -> Option<(LinkState, Option<&str>)> {
    match event {
        HostEvent::Link(update) => Some((update.state, update.detail.as_deref())),
        _ => None,
    }
}

fn describe(events: &[(Duration, HostEvent)]) -> String {
    events
        .iter()
        .map(|(at, event)| {
            let what = match event {
                HostEvent::Link(update) => format!("link {} {:?}", update.state.as_str(), update.detail),
                HostEvent::Fresh(summary) => format!("fresh {} {:?}", summary.reason.as_str(), summary.age_ms),
                HostEvent::Message { message, to } => {
                    let kind = serde_json::to_value(message)
                        .ok()
                        .and_then(|v| v.get("type").and_then(|t| t.as_str()).map(str::to_string))
                        .unwrap_or_default();
                    format!("msg {kind} {to:?}")
                }
            };
            format!("{:>6} ms  {what}", at.as_millis())
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn position(events: &[(Duration, HostEvent)], from: usize, test: impl Fn(&HostEvent) -> bool) -> Option<usize> {
    events.iter().skip(from).position(|(_, event)| test(event)).map(|index| index + from)
}

const MAIN: PageAddr = PageAddr { page: PageId::Main, epoch: 1 };

#[test]
fn a_full_inbox_cannot_drop_the_shutdown_signal() {
    use std::sync::{Arc, Barrier, mpsc};

    let (entered, first_wake) = mpsc::sync_channel(1);
    let release = Arc::new(Barrier::new(2));
    let gate = Arc::clone(&release);
    let mut handle = LinkHandle::spawn(
        WorkerConfig::for_pipe(&unique_pipe("shutdown")),
        system_challenges(),
        Box::new(move || {
            let _ = entered.try_send(());
            gate.wait();
        }),
    )
    .expect("worker");
    first_wake.recv_timeout(Duration::from_secs(2)).expect("worker reached its first wake");
    for _ in 0..super::INBOX_CAPACITY {
        handle.inbox.try_send(super::Inbound::StatusNow).expect("fill the blocked worker's inbox");
    }
    assert!(handle.inbox.try_send(super::Inbound::Stop).is_err(), "the ordinary stop message cannot fit");
    let unblock = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(30));
        release.wait();
    });
    assert!(handle.shutdown(Duration::from_secs(1)), "shutdown must not depend on space in the inbox");
    unblock.join().expect("release thread");
    assert!(handle.page_request(MAIN, 1, ClientMessage::GetRules { request: 1, after: None, limit: 1 }).is_err());
}

#[test]
#[ignore = "live: creates a named pipe; needs an elevated shell"]
fn live_welcome_heartbeats_event_then_stale_then_lost() {
    let name = unique_pipe("seq");
    let policy = PipePolicy::developer_for_current_user().expect("developer policy");
    let script = Script::welcome_heartbeats_event_silence(Duration::from_millis(2_500), Duration::from_millis(6_500));
    let fake = FakeService::start(&name, &policy, script).expect("fake service");
    let mut handle =
        LinkHandle::spawn(WorkerConfig::for_pipe(&name), system_challenges(), Box::new(|| {})).expect("worker");

    let mut asked = false;
    let mut asked_in_silence = false;
    let events = collect(
        &handle,
        Duration::from_secs(16),
        |event| {
            if !asked && link_of(event).is_some_and(|(state, _)| state == LinkState::Connected) {
                asked = true;
                handle.page_request(MAIN, 7, ClientMessage::GetApps { request: 7 }).expect("inbox has room");
            }
            // The silent service never answers this one; the loss does.
            if !asked_in_silence && matches!(event, HostEvent::Fresh(s) if s.reason == LinkFreshness::StaleHeartbeat) {
                asked_in_silence = true;
                handle.page_request(MAIN, 8, ClientMessage::GetSessions { request: 8 }).expect("inbox has room");
            }
        },
        |seen| {
            // Until the fresh verdict after the loss, plus the retry that finds no pipe.
            seen.iter().any(|(_, e)| link_of(e).is_some_and(|(s, _)| s == LinkState::Lost))
                && seen.iter().any(|(_, e)| link_of(e).is_some_and(|(s, _)| s == LinkState::NoService))
        },
    );
    assert!(handle.shutdown(Duration::from_secs(3)), "worker stops");
    let report = fake.finish();
    let trace = describe(&events);
    println!("{trace}");
    assert!(report.error.is_none(), "fake: {:?}", report.error);

    // 1. The start, in order.
    let connecting = position(&events, 0, |e| link_of(e) == Some((LinkState::Connecting, None))).expect(&trace);
    let connected = position(&events, connecting, |e| link_of(e) == Some((LinkState::Connected, None))).expect(&trace);
    let welcome = connected + 1;
    assert!(
        matches!(&events[welcome].1, HostEvent::Message { message: ServerMessage::Welcome { .. }, to: Audience::All }),
        "{trace}"
    );
    assert!(
        matches!(&events[welcome + 1].1, HostEvent::Fresh(summary) if summary.fresh && summary.age_ms == Some(0)),
        "{trace}"
    );

    // 2. The reply to the page request, with the page's own id, to that page only.
    let reply = position(&events, connected, |e| {
        matches!(e, HostEvent::Message { message: ServerMessage::Apps { request: 7, .. }, to: Audience::Page(MAIN) })
    });
    assert!(reply.is_some(), "{trace}");

    // 3. The event, then stale, then lost, then disconnected.
    let event =
        position(&events, connected, |e| matches!(e, HostEvent::Message { message: ServerMessage::Event { .. }, .. }))
            .expect(&trace);
    let stale =
        position(&events, event, |e| matches!(e, HostEvent::Fresh(s) if s.reason == LinkFreshness::StaleHeartbeat))
            .expect(&trace);
    let lost = position(&events, stale, |e| link_of(e) == Some((LinkState::Lost, Some("pipe.closed")))).expect(&trace);
    let disconnected = position(
        &events,
        lost,
        |e| matches!(e, HostEvent::Fresh(s) if s.reason == LinkFreshness::Disconnected && !s.fresh),
    )
    .expect(&trace);
    assert_eq!(disconnected, lost + 1, "{trace}");

    // 3b. The request in flight when the pipe closed is answered
    //     `unavailable` before the `lost` state, to its page only.
    let in_flight = position(&events, stale, |e| {
        matches!(
            e,
            HostEvent::Message { message: ServerMessage::Error { request: Some(8), error }, to: Audience::Page(MAIN) }
                if error.code == IpcErrorCode::Unavailable && error.message == crate::link::session::LINK_LOST_TEXT
        )
    })
    .expect(&trace);
    assert!(in_flight < lost, "{trace}");

    // 4. Between connected and lost: every verdict from the guard's rules, no
    //    other link state, no message after the loss.
    for (_, event) in &events[connected + 1..lost] {
        assert!(link_of(event).is_none(), "{trace}");
    }
    assert!(events[lost..].iter().all(|(_, e)| !matches!(e, HostEvent::Message { .. })), "no msg after lost\n{trace}");
    // Stale comes about 5 s after the last accepted message.
    let last_fresh_ok = events[..stale]
        .iter()
        .rev()
        .find_map(|(at, e)| match e {
            HostEvent::Fresh(s) if s.fresh => Some(*at),
            _ => None,
        })
        .expect(&trace);
    assert!(events[stale].0 > last_fresh_ok, "{trace}");

    // 5. While connected the verdict comes at least once per second (the
    //    times are taken by this test's 20 ms polling).
    let fresh_times: Vec<Duration> =
        events[connected..=lost].iter().filter(|(_, e)| matches!(e, HostEvent::Fresh(_))).map(|(at, _)| *at).collect();
    let largest_gap = fresh_times.windows(2).map(|w| w[1] - w[0]).max().unwrap_or_default();
    assert!(largest_gap <= Duration::from_millis(1_000), "largest gap {largest_gap:?}\n{trace}");

    // 6. The fake saw the handshake first and the host's status requests.
    assert_eq!(report.received.first().map(String::as_str), Some("hello"), "{:?}", report.received);
    assert!(report.received.iter().any(|t| t == "get_status"), "{:?}", report.received);
    assert!(report.received.iter().any(|t| t == "get_apps"), "{:?}", report.received);
    assert!(report.received.iter().any(|t| t == "get_sessions"), "{:?}", report.received);
}

/// Runs one connection against a fake and returns the events until the
/// first state other than `connecting`.
fn first_failure(
    name: &str,
    policy: &PipePolicy,
    script: Script,
) -> (Vec<(Duration, HostEvent)>, fake_service::FakeReport) {
    let fake = FakeService::start(name, policy, script).expect("fake service");
    let mut handle =
        LinkHandle::spawn(WorkerConfig::for_pipe(name), system_challenges(), Box::new(|| {})).expect("worker");
    let events = collect(
        &handle,
        Duration::from_secs(8),
        |_| {},
        |seen| seen.iter().any(|(_, e)| link_of(e).is_some_and(|(s, _)| s != LinkState::Connecting)),
    );
    assert!(handle.shutdown(Duration::from_secs(3)));
    (events, fake.finish())
}

fn settled(events: &[(Duration, HostEvent)]) -> Option<(LinkState, Option<String>)> {
    events.iter().find_map(|(_, e)| match e {
        HostEvent::Link(update) if update.state != LinkState::Connecting => Some((update.state, update.detail.clone())),
        _ => None,
    })
}

#[test]
#[ignore = "live: creates a named pipe; needs an elevated shell"]
fn live_a_pipe_owned_by_the_user_is_untrusted_and_gets_no_hello() {
    let name = unique_pipe("owner");
    let user = r13_winsec::token::TokenInfo::current_process().expect("token").user_sid;
    let policy = PipePolicy::from_sddl(&format!("O:{user}D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{user})"));
    let script = Script::welcome_heartbeats_event_silence(Duration::from_secs(5), Duration::from_secs(1));
    let (events, report) = first_failure(&name, &policy, script);
    let trace = describe(&events);
    assert_eq!(
        settled(&events),
        Some((LinkState::UntrustedService, Some("pipe.server_identity".to_string()))),
        "{trace}"
    );
    assert!(report.received.is_empty(), "nothing is sent to an unverified server: {:?}", report.received);
    assert!(events.iter().all(|(_, e)| !matches!(e, HostEvent::Message { .. })), "{trace}");
}

#[test]
#[ignore = "live: creates a named pipe; needs an elevated shell"]
fn live_another_protocol_is_a_mismatch() {
    let name = unique_pipe("protocol");
    let policy = PipePolicy::developer_for_current_user().expect("developer policy");
    let mut script = Script::welcome_heartbeats_event_silence(Duration::from_secs(5), Duration::from_secs(1));
    script.protocol = 2;
    let (events, report) = first_failure(&name, &policy, script);
    let trace = describe(&events);
    assert_eq!(
        settled(&events),
        Some((LinkState::ProtocolMismatch, Some("service 2, interface 1".to_string()))),
        "{trace}"
    );
    assert_eq!(report.received, vec!["hello".to_string()]);
    assert!(events.iter().all(|(_, e)| !matches!(e, HostEvent::Message { .. })), "{trace}");
}

#[test]
#[ignore = "live: creates a named pipe; needs an elevated shell"]
fn live_a_wrong_challenge_is_untrusted() {
    let name = unique_pipe("challenge");
    let policy = PipePolicy::developer_for_current_user().expect("developer policy");
    let mut script = Script::welcome_heartbeats_event_silence(Duration::from_secs(5), Duration::from_secs(1));
    script.echo_challenge = false;
    let (events, _) = first_failure(&name, &policy, script);
    let trace = describe(&events);
    assert_eq!(
        settled(&events),
        Some((LinkState::UntrustedService, Some("link.challenge_mismatch".to_string()))),
        "{trace}"
    );
    assert!(events.iter().all(|(_, e)| !matches!(e, HostEvent::Message { .. })), "{trace}");
}

#[test]
#[ignore = "live: probes a pipe name that does not exist"]
fn live_no_pipe_is_no_service_and_page_requests_are_refused() {
    let name = unique_pipe("absent");
    let mut handle =
        LinkHandle::spawn(WorkerConfig::for_pipe(&name), system_challenges(), Box::new(|| {})).expect("worker");
    let mut sent = false;
    let events = collect(
        &handle,
        Duration::from_secs(5),
        |event| {
            if !sent && link_of(event).is_some_and(|(s, _)| s == LinkState::NoService) {
                sent = true;
                handle
                    .page_request(MAIN, 3, ClientMessage::GetRules { request: 3, after: None, limit: 10 })
                    .expect("room");
            }
        },
        |seen| seen.iter().any(|(_, e)| matches!(e, HostEvent::Message { .. })),
    );
    assert!(handle.shutdown(Duration::from_secs(3)));
    let trace = describe(&events);
    assert_eq!(settled(&events), Some((LinkState::NoService, Some("pipe.not_found".to_string()))), "{trace}");
    assert!(
        events.iter().any(|(_, e)| matches!(
            e,
            HostEvent::Message { message: ServerMessage::Error { request: Some(3), error }, to: Audience::Page(MAIN) }
                if error.code == IpcErrorCode::Unavailable
        )),
        "the request is refused `unavailable`\n{trace}"
    );
}
