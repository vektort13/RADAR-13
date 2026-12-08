//! Client connections and requests.
//!
//! # Order of checks for one frame
//!
//! 1. Unknown connection: ignored.
//! 2. Rate limit ([`super::CLIENT_BURST`], [`super::CLIENT_REFILL_PER_SEC`]):
//!    `Error { RateLimited }`, nothing else is done.
//! 3. Decoding (`r13_policy::decode_client_message`): `Error` with the code
//!    of the frame error (`BadFrame`).
//! 4. `Hello`: refused with `BadFrame` when the client was already greeted or
//!    the challenge is empty or longer than [`super::MAX_CHALLENGE_BYTES`];
//!    with `UnsupportedProtocol` and a disconnect when the protocol differs.
//!    Otherwise `Welcome` (with a fresh heartbeat) and then the open prompts
//!    the client may see and decide.
//! 5. Any other message before `Hello`: `BadFrame`.
//! 6. `GetStatus`: `Status` with a fresh heartbeat (challenge as for
//!    `Hello`), the client's `digest_pending` (the `decide` module, *The
//!    digest*) and the service's `counters` ([`super::Core::service_counters`]).
//! 7. A client that may only read its status (AppContainer, integrity below
//!    medium): `Unauthorized` (`DecisionResult` for `Decide` and
//!    `RevokeRule`, `Error` otherwise).
//! 8. The request itself.
//!
//! # Replies that are lists
//!
//! `Events` follows `r13_journal::PageLimit::for_events_reply`: at most
//! `MAX_EVENTS_PER_REPLY` records and a byte budget that keeps the frame
//! under `MAX_FRAME_BYTES`; it is served from the ring of recent records and,
//! for older records, from the [`super::RecordSource`]. Visibility of a
//! journal record read on demand comes from its stored `session`
//! ([`super::History::scope_of`]). Every record is sent as the client's
//! account may see it: an actor of another account (the creator of an added
//! rule, who revoked a rule, changed the mode or a system setting) carries
//! `r13_model::ANOTHER_USER` instead of its SID. Such a copy can be a few
//! bytes longer than the stored record, so a page that holds one is cut
//! again to the byte budget (`more` is then `true`). The same holds for a
//! pushed `Event`, and for the creator of every rule of a `Rules` page.
//!
//! `Rules` is paged:
//!
//! 1. `limit` 0 is refused with `InvalidRequest`.
//! 2. The rules with an id greater than `after` (every rule when `None`)
//!    that the client's account may see are taken in ascending id order, at
//!    most `min(limit, MAX_RULES_PER_REPLY)` (500) of them. A rule of the
//!    user scope that another account created is seen by elevated
//!    administrators only (its subject path may name that account's
//!    profile); so is the `RuleAdded` record of such a rule, in `Events`
//!    and pushed `Event`s.
//! 3. That page is cut at [`MAX_LIST_REPLY_BYTES`] of encoded rules (the
//!    frame budget); such a cut is counted in `CoreStats::rules_truncated`.
//! 4. `more` is `true` exactly when rules with a greater id than the last one
//!    sent exist. A rule added or revoked between two pages may be missed or
//!    seen in the new state; `policy_version` of each page tells the client
//!    that the store changed in between.
//!
//! `Apps` and `Sessions` are cut at [`MAX_LIST_REPLY_BYTES`] of encoded
//! items; `Sessions.more` is `true` exactly when that cut left sessions
//! out. `Apps.total` is the number of applications the service knows for
//! the viewer: every dossier for an administrator, the dossiers of the
//! applications seen in the viewer's session otherwise; `apps` are the first
//! `MAX_APP_SUMMARIES` of them in the documented order (risk level
//! descending, last seen descending, key ascending), cut by the frame budget.
//!
//! # Activity requests
//!
//! `GetActivity` is refused with `InvalidRequest` unless `to_utc_ms >
//! from_utc_ms` and the activity index accepts the parameters (bucket a
//! non-zero whole number of minutes, `from_utc_ms` on a minute, at most
//! `MAX_ACTIVITY_BUCKETS` buckets: every `ActivityQueryError` of those kinds
//! maps to `InvalidRequest`). A range that starts before the retained
//! history is clipped by whole buckets (`ActivityIndex::first_answerable_start`)
//! and the reply's `from_utc_ms` is the clipped start; a range wholly before
//! retention gets no buckets. An index that was never fed (no record yet in
//! the viewer's scope) answers zero buckets for the whole range; the
//! coverage spans of the reply say what was not observed.

use r13_analytics::activity::{ActivityIndex, ActivityQueryError};
use r13_analytics::dossier::MAX_APP_SUMMARIES;
use r13_journal::{PageLimit, store::MIN_GUARANTEED_PAGE_BYTES};
use r13_model::{
    ActivityBucket, AppSummary, ClientMessage, EventFilter, IpcErrorCode, JournalRecord, MAX_FRAME_BYTES,
    MAX_RULES_PER_REPLY, PROTOCOL_VERSION, RecordBody, RiskLevel, Rule, RuleId, ServerMessage, Timestamp,
};
use r13_policy::decode_client_message;
use r13_winsec::TokenInfo;
use serde::Serialize;

use super::clients::Admission;
use super::history::{History, Scope, Viewer};
use super::io::{ClientId, DisconnectReason, Effect};
use super::{Core, MAX_CHALLENGE_BYTES, ipc_error, send};

/// Largest encoded size of the items of an `Apps`, `Rules` or `Sessions`
/// reply: a frame minus 4 KiB for the envelope.
pub const MAX_LIST_REPLY_BYTES: usize = MAX_FRAME_BYTES - 4096;

/// Length of the compact JSON of a value; `None` when it cannot be encoded.
fn json_len<T: Serialize>(value: &T) -> Option<usize> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(buf.len());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value).ok().map(|()| count.0)
}

/// The longest prefix of `items` whose encoded size, with one comma between
/// neighbours, is at most `budget`. Returns the prefix and whether items
/// were left out.
pub(super) fn take_within<T: Serialize>(items: Vec<T>, budget: usize) -> (Vec<T>, bool) {
    let total = items.len();
    let mut used = 0usize;
    let mut kept = Vec::new();
    for item in items {
        let Some(len) = json_len(&item) else { break };
        let cost = len.saturating_add(usize::from(!kept.is_empty()));
        if used.saturating_add(cost) > budget {
            break;
        }
        used = used.saturating_add(cost);
        kept.push(item);
    }
    let cut = kept.len() < total;
    (kept, cut)
}

/// The records of an `Events` reply as a client of the account `viewer_sid`
/// may see them (`super::record_as_seen_by`), newest first. When a copy
/// replaced a record, the page is cut again to `budget` encoded bytes (with
/// one comma between neighbours), because a copy can be longer than the
/// stored record; the flag says whether records were left out.
fn as_seen_by(records: Vec<JournalRecord>, viewer_sid: &str, budget: usize) -> (Vec<JournalRecord>, bool) {
    let mut copied = false;
    let records: Vec<JournalRecord> = records
        .into_iter()
        .map(|record| match super::record_as_seen_by(&record, viewer_sid) {
            Some(copy) => {
                copied = true;
                copy
            }
            None => record,
        })
        .collect();
    if copied { take_within(records, budget) } else { (records, false) }
}

/// Whether a record matches a client's filter. An empty filter matches every
/// record; a non-empty one matches observation records only. A record
/// without a risk summary counts as `info`.
pub(super) fn matches_filter(record: &JournalRecord, filter: &EventFilter) -> bool {
    if filter.capability.is_none()
        && filter.app.is_none()
        && filter.min_level.is_none()
        && !filter.security_only
        && filter.security_family.is_none()
    {
        return true;
    }
    let RecordBody::Observation { observation, app, risk, .. } = &record.body else {
        return false;
    };
    let level = risk.as_ref().map_or(RiskLevel::Info, |risk| risk.level);
    if filter.security_only || filter.security_family.is_some() {
        let r13_model::ObservationKind::Security { event } = &observation.kind else {
            return false;
        };
        if filter.security_family.is_some_and(|family| event.family != family) {
            return false;
        }
    }
    filter.capability.is_none_or(|capability| observation.kind.capability() == Some(capability))
        && filter.app.as_ref().is_none_or(|key| app.as_ref().is_some_and(|app| &app.key == key))
        && filter.min_level.is_none_or(|min| level >= min)
}

/// The request number of a message, if it has one.
const fn request_of(message: &ClientMessage) -> Option<u64> {
    match message {
        ClientMessage::Hello { .. } => None,
        ClientMessage::GetStatus { request, .. }
        | ClientMessage::GetEvents { request, .. }
        | ClientMessage::GetActivity { request, .. }
        | ClientMessage::GetApps { request }
        | ClientMessage::GetRules { request, .. }
        | ClientMessage::GetSessions { request }
        | ClientMessage::Decide { request, .. }
        | ClientMessage::RevokeRule { request, .. } => Some(*request),
    }
}

fn challenge_ok(challenge: &str) -> bool {
    !challenge.is_empty() && challenge.len() <= MAX_CHALLENGE_BYTES
}

fn error(fx: &mut Vec<Effect>, client: ClientId, request: Option<u64>, code: IpcErrorCode, message: &str) {
    send(fx, client, ServerMessage::Error { request, error: ipc_error(code, message) });
}

impl Core {
    pub(super) fn on_connected(&mut self, client: ClientId, token: &TokenInfo, now: Timestamp, fx: &mut Vec<Effect>) {
        match self.clients.connect(client, token, now.mono_ns) {
            Admission::Admitted => {}
            Admission::Full => {
                self.stats.clients_refused = self.stats.clients_refused.saturating_add(1);
                fx.push(Effect::Disconnect { client, reason: DisconnectReason::TooManyClients });
            }
            // Ids are never reused; a second connection event for a live id is
            // a runtime fault and changes nothing.
            Admission::Duplicate => self.stats.clients_refused = self.stats.clients_refused.saturating_add(1),
        }
    }

    pub(super) fn on_client_message(&mut self, client: ClientId, body: &[u8], now: Timestamp, fx: &mut Vec<Effect>) {
        if self.clients.get(client).is_none() {
            return;
        }
        if !self.clients.take_token(client, now.mono_ns) {
            self.stats.rate_limited = self.stats.rate_limited.saturating_add(1);
            error(fx, client, None, IpcErrorCode::RateLimited, "too many requests");
            return;
        }
        let message = match decode_client_message(body) {
            Ok(message) => message,
            Err(frame) => {
                self.stats.bad_frames = self.stats.bad_frames.saturating_add(1);
                error(fx, client, None, frame.ipc_code(), &frame.to_string());
                return;
            }
        };
        let Some(entry) = self.clients.get(client) else { return };
        let greeted = entry.greeted;
        let may_command = entry.may_command();
        let viewer = entry.viewer();
        let request = request_of(&message);

        let message = match message {
            ClientMessage::Hello { protocol, challenge } => {
                self.on_hello(client, greeted, protocol, challenge, now, fx);
                return;
            }
            _ if !greeted => {
                error(fx, client, request, IpcErrorCode::BadFrame, "the first message must be hello");
                return;
            }
            ClientMessage::GetStatus { request, challenge } => {
                if !challenge_ok(&challenge) {
                    error(fx, client, Some(request), IpcErrorCode::BadFrame, "the challenge is empty or too long");
                    return;
                }
                let heartbeat = self.heartbeat(now);
                let digest_pending = self.digest_pending(viewer, now);
                let counters = Some(self.service_counters());
                send(fx, client, ServerMessage::Status { request, challenge, heartbeat, digest_pending, counters });
                return;
            }
            message if !may_command => {
                let refusal = ipc_error(IpcErrorCode::Unauthorized, "this client may only read its status");
                match message {
                    ClientMessage::Decide { request, .. } | ClientMessage::RevokeRule { request, .. } => {
                        let policy_version = self.store.version();
                        let reply = ServerMessage::DecisionResult {
                            request,
                            policy_version,
                            rule: None,
                            error: Some(refusal),
                            scope: None,
                        };
                        send(fx, client, reply);
                    }
                    _ => send(fx, client, ServerMessage::Error { request, error: refusal }),
                }
                return;
            }
            message => message,
        };

        match message {
            ClientMessage::GetEvents { request, before_seq, limit, filter } => {
                self.on_get_events(client, request, before_seq, limit, &filter, viewer, fx);
            }
            ClientMessage::GetActivity { request, from_utc_ms, to_utc_ms, bucket_ms, category } => {
                self.on_get_activity(client, request, from_utc_ms, to_utc_ms, bucket_ms, category, viewer, now, fx);
            }
            ClientMessage::GetApps { request } => self.on_get_apps(client, request, viewer, now, fx),
            ClientMessage::GetRules { request, after, limit } => self.on_get_rules(client, request, after, limit, fx),
            ClientMessage::GetSessions { request } => {
                let sessions: Vec<_> = self
                    .sessions
                    .values()
                    .filter(|info| viewer.admin || info.session == viewer.session)
                    .cloned()
                    .collect();
                let (sessions, more) = take_within(sessions, MAX_LIST_REPLY_BYTES);
                send(fx, client, ServerMessage::Sessions { request, sessions, more });
            }
            ClientMessage::Decide { request, command } => self.on_decide(client, request, &command, now, fx),
            ClientMessage::RevokeRule { request, rule, policy_version } => {
                self.on_revoke(client, request, rule, policy_version, now, fx);
            }
            // Handled above.
            ClientMessage::Hello { .. } | ClientMessage::GetStatus { .. } => {}
        }
    }

    fn on_hello(
        &mut self,
        client: ClientId,
        greeted: bool,
        protocol: u32,
        challenge: String,
        now: Timestamp,
        fx: &mut Vec<Effect>,
    ) {
        if greeted {
            error(fx, client, None, IpcErrorCode::BadFrame, "hello was already accepted on this connection");
            return;
        }
        if protocol != PROTOCOL_VERSION {
            error(fx, client, None, IpcErrorCode::UnsupportedProtocol, "the service speaks another protocol version");
            self.drop_client(client);
            fx.push(Effect::Disconnect { client, reason: DisconnectReason::UnsupportedProtocol });
            return;
        }
        if !challenge_ok(&challenge) {
            error(fx, client, None, IpcErrorCode::BadFrame, "the challenge is empty or too long");
            return;
        }
        let Some(entry) = self.clients.get_mut(client) else { return };
        entry.greeted = true;
        let session = entry.actor.session;
        let heartbeat = self.heartbeat(now);
        let welcome = ServerMessage::Welcome {
            protocol: PROTOCOL_VERSION,
            service_version: self.config.service_version.clone(),
            challenge,
            heartbeat,
            session,
            dev_mode: self.config.dev_mode,
        };
        send(fx, client, welcome);
        self.show_open_prompts(client, fx);
    }

    #[allow(clippy::too_many_arguments)]
    fn on_get_events(
        &mut self,
        client: ClientId,
        request: u64,
        before_seq: Option<u64>,
        limit: u32,
        filter: &EventFilter,
        viewer: Viewer,
        fx: &mut Vec<Effect>,
    ) {
        let page_limit = PageLimit::for_events_reply(limit);
        if page_limit.records == 0 {
            let more = before_seq.map_or(self.head.seq > 0, |before| before > 1 && self.head.seq > 0);
            send(fx, client, ServerMessage::Events { request, records: Vec::new(), more });
            return;
        }
        let budget = page_limit.encoded_bytes;
        // Every reply carries the records as the client's account may see
        // them (`record_as_seen_by`); a copy can be a few bytes longer than
        // the stored record, so a page with copies is cut again to the budget.
        let viewer_sid = self.clients.get(client).map(|entry| entry.actor.sid.clone()).unwrap_or_default();
        let reply = |fx: &mut Vec<Effect>, records: Vec<JournalRecord>, more: bool| {
            let (records, cut) = as_seen_by(records, &viewer_sid, budget);
            send(fx, client, ServerMessage::Events { request, records, more: more || cut });
        };
        let wanted = |record: &JournalRecord, scope: Scope| {
            before_seq.is_none_or(|before| record.seq < before)
                && scope.visible_to(viewer)
                && super::record_visible_to(record, viewer, &viewer_sid)
                && matches_filter(record, filter)
        };

        // From the ring, newest first. Every record costs its length plus
        // one comma; the allowance has one extra byte for the comma that is
        // not there. The first record is taken whatever its size.
        let mut records = Vec::new();
        let mut cost = 0usize;
        let mut full = false;
        for entry in self.history.ring().iter().rev() {
            if !wanted(&entry.record, entry.scope) {
                continue;
            }
            let next = entry.encoded_len.saturating_add(1);
            if records.len() >= page_limit.records || (!records.is_empty() && cost.saturating_add(next) > budget + 1) {
                full = true;
                break;
            }
            cost = cost.saturating_add(next);
            records.push(entry.record.clone());
        }
        if full || self.history.ring_is_complete() {
            reply(fx, records, full);
            return;
        }

        // Older records come from the journal.
        let oldest_in_ring = self.history.ring().front().map(|entry| entry.record.seq);
        let before = match (before_seq, oldest_in_ring) {
            (Some(before), Some(oldest)) => Some(before.min(oldest)),
            (Some(before), None) => Some(before),
            (None, oldest) => oldest,
        };
        if before == Some(1) || before == Some(0) {
            reply(fx, records, false);
            return;
        }
        let rest_records = page_limit.records.saturating_sub(records.len());
        // Bytes left for the journal page: its own commas are inside its
        // `encoded_bytes`; one more comma joins it to what the ring gave.
        let rest_bytes = (budget + 1).saturating_sub(cost).saturating_sub(1);
        if !records.is_empty() && rest_bytes < MIN_GUARANTEED_PAGE_BYTES {
            reply(fx, records, true);
            return;
        }
        let mut predicate = |record: &JournalRecord| {
            let scope = History::scope_of(record);
            scope.visible_to(viewer)
                && super::record_visible_to(record, viewer, &viewer_sid)
                && matches_filter(record, filter)
        };
        match self.source.page(before, PageLimit::new(rest_records, rest_bytes), &mut predicate) {
            Ok(page) => {
                let more = page.more;
                records.extend(page.records.into_iter().take(rest_records));
                reply(fx, records, more);
            }
            Err(failure) => {
                self.stats.source_errors = self.stats.source_errors.saturating_add(1);
                if records.is_empty() {
                    error(fx, client, Some(request), IpcErrorCode::Internal, &failure.to_string());
                } else {
                    reply(fx, records, true);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_get_activity(
        &mut self,
        client: ClientId,
        request: u64,
        from_utc_ms: i64,
        to_utc_ms: i64,
        bucket_ms: u32,
        category: Option<r13_model::AppCategory>,
        viewer: Viewer,
        now: Timestamp,
        fx: &mut Vec<Effect>,
    ) {
        if to_utc_ms <= from_utc_ms {
            error(
                fx,
                client,
                Some(request),
                IpcErrorCode::InvalidRequest,
                "the end of the range must be after its start",
            );
            return;
        }
        let empty_index;
        let index: &ActivityIndex = if viewer.admin {
            &self.history.activity
        } else if let Some(session) = self.history.session(viewer.session) {
            &session.activity
        } else {
            empty_index = ActivityIndex::new();
            &empty_index
        };
        let answer = match index.query_category(from_utc_ms, to_utc_ms, bucket_ms, category) {
            Err(ActivityQueryError::BeforeRetention { .. }) => {
                // Clipped by whole buckets; a range wholly before retention gets none.
                let start = index.first_answerable_start(from_utc_ms, bucket_ms).unwrap_or(from_utc_ms);
                index.query_category(start, to_utc_ms.max(start), bucket_ms, category).map(|buckets| (start, buckets))
            }
            Err(ActivityQueryError::Empty) => {
                // Valid parameters (checked before `Empty`), nothing fed: zero buckets.
                let width = i128::from(bucket_ms.max(1));
                let needed = (i128::from(to_utc_ms) - i128::from(from_utc_ms) + width - 1) / width;
                let count = usize::try_from(needed).unwrap_or(0).min(r13_model::MAX_ACTIVITY_BUCKETS as usize);
                Ok((from_utc_ms, vec![ActivityBucket::default(); count]))
            }
            other => other.map(|buckets| (from_utc_ms, buckets)),
        };
        let (from, buckets) = match answer {
            Ok(answer) => answer,
            Err(refused) => {
                error(fx, client, Some(request), activity_refusal(refused), &refused.to_string());
                return;
            }
        };
        let count = i64::try_from(buckets.len()).unwrap_or(i64::MAX);
        let end = from.saturating_add(count.saturating_mul(i64::from(bucket_ms)));
        self.coverage.advance(now.utc_ms);
        let coverage = self.coverage.query(from, end);
        let journal_start = self.history.journal_start();
        let downtime = self.history.downtime_within(from, end);
        let reply = ServerMessage::Activity {
            request,
            category,
            from_utc_ms: from,
            bucket_ms,
            buckets,
            coverage,
            journal_start,
            downtime,
        };
        send(fx, client, reply);
    }

    /// One page of rules (module documentation, steps 1–4).
    fn on_get_rules(
        &mut self,
        client: ClientId,
        request: u64,
        after: Option<RuleId>,
        limit: u32,
        fx: &mut Vec<Effect>,
    ) {
        if limit == 0 {
            error(fx, client, Some(request), IpcErrorCode::InvalidRequest, "the limit must be at least 1");
            return;
        }
        let rules = self.store.rules();
        // The store keeps its rules in ascending id order.
        let first = after.map_or(0, |after| rules.partition_point(|rule| rule.id <= after));
        let wanted = usize::try_from(limit.min(MAX_RULES_PER_REPLY)).unwrap_or(usize::MAX);
        // Only the rules the client's account may see (`rule_visible_to`),
        // each with the creator's SID only for that account itself
        // (`rule_as_seen_by`).
        let Some((viewer, viewer_sid)) =
            self.clients.get(client).map(|entry| (entry.viewer(), entry.actor.sid.clone()))
        else {
            return;
        };
        let rest: Vec<&Rule> = rules
            .get(first..)
            .unwrap_or_default()
            .iter()
            .filter(|rule| super::rule_visible_to(rule, viewer, &viewer_sid))
            .collect();
        let page: Vec<_> = rest.iter().take(wanted).map(|rule| super::rule_as_seen_by(rule, &viewer_sid)).collect();
        let (page, cut) = take_within(page, MAX_LIST_REPLY_BYTES);
        if cut {
            self.stats.rules_truncated = self.stats.rules_truncated.saturating_add(1);
        }
        let more = page.len() < rest.len();
        let reply = ServerMessage::Rules {
            request,
            policy_version: self.store.version(),
            mode: self.mode(),
            rules: page,
            more,
        };
        send(fx, client, reply);
    }

    fn on_get_apps(&mut self, client: ClientId, request: u64, viewer: Viewer, now: Timestamp, fx: &mut Vec<Effect>) {
        let (mut apps, mut total): (Vec<AppSummary>, usize) = if viewer.admin {
            let rows = self.dossier.summaries(now.utc_ms, MAX_APP_SUMMARIES);
            (rows.rows, rows.total)
        } else {
            let mut rows: Vec<AppSummary> = self
                .history
                .session(viewer.session)
                .map(|session| {
                    session.apps.iter().filter_map(|key| self.dossier.get(key)).map(|d| d.summary(now.utc_ms)).collect()
                })
                .unwrap_or_default();
            let total = rows.len();
            rows.sort_by(|a, b| {
                let level = |row: &AppSummary| row.risk.as_ref().map(|risk| risk.level);
                level(b)
                    .cmp(&level(a))
                    .then_with(|| b.last_seen_utc_ms.cmp(&a.last_seen_utc_ms))
                    .then_with(|| a.app.key.cmp(&b.app.key))
            });
            rows.truncate(MAX_APP_SUMMARIES);
            (rows, total)
        };
        // Driver registrations have no account-specific process data.
        for row in &self.components {
            if !apps.iter().any(|known| known.app.key == row.app.key) {
                apps.push(row.clone());
                total += 1;
            }
        }
        let viewer_sid = self.clients.get(client).map(|entry| entry.actor.sid.as_str());
        let users = self.processes.execution_accounts(
            (!viewer.admin).then_some(viewer.session),
            if viewer.admin { None } else { viewer_sid },
        );
        for row in &mut apps {
            row.running_users = users.get(&row.app.key).cloned().unwrap_or_default();
            // A global dossier's last account may belong to a different session.
            if !viewer.admin {
                row.app.run_as = row.running_users.first().cloned();
            }
        }
        let (apps, _) = take_within(apps, MAX_LIST_REPLY_BYTES);
        let total = u32::try_from(total).unwrap_or(u32::MAX);
        send(fx, client, ServerMessage::Apps { request, apps, total });
    }
}

/// The error code for a refused activity query: every refusal of the
/// parameters is `InvalidRequest`. `Empty` and `BeforeRetention` are answered
/// by the caller and cannot reach here; they map to `Internal` should they.
const fn activity_refusal(refused: ActivityQueryError) -> IpcErrorCode {
    match refused {
        ActivityQueryError::BucketTooSmall { .. }
        | ActivityQueryError::BucketNotWholeMinutes { .. }
        | ActivityQueryError::StartNotOnMinute { .. }
        | ActivityQueryError::ReversedRange
        | ActivityQueryError::TooManyBuckets { .. } => IpcErrorCode::InvalidRequest,
        ActivityQueryError::Empty | ActivityQueryError::BeforeRetention { .. } => IpcErrorCode::Internal,
    }
}

/// Encoded length of a record, for tests of the reply budget.
#[cfg(test)]
pub(super) fn record_len(record: &JournalRecord) -> usize {
    super::history::encoded_len(record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_model::{Capability, Evidence, Observation, ObservationKind, ProcessKey, SourceId};

    fn record(body: RecordBody) -> JournalRecord {
        JournalRecord {
            schema: r13_model::JOURNAL_SCHEMA,
            seq: 1,
            boot: r13_model::BootId("b".to_string()),
            generation: 1,
            at: Timestamp::new(0, 0),
            policy_version: 1,
            body,
            prev: r13_model::GENESIS_HASH.to_string(),
            hash: r13_model::GENESIS_HASH.to_string(),
        }
    }

    fn read(level: Option<RiskLevel>) -> JournalRecord {
        record(RecordBody::Observation {
            observation: Observation {
                at: Timestamp::new(0, 0),
                source: SourceId::Win32kClipboard,
                evidence: Evidence::Observed,
                kind: ObservationKind::ClipboardRead {
                    caller: ProcessKey::new(1, 1),
                    owner: None,
                    sequence: 1,
                    calls: 1,
                },
            },
            app: None,
            session: None,
            verdict: None,
            risk: level.map(|level| r13_model::RiskSummary {
                score: 0,
                level,
                reasons: Vec::new(),
                alternatives: Vec::new(),
            }),
        })
    }

    #[test]
    fn empty_filter_matches_everything_and_others_only_observations() {
        let stop = record(RecordBody::ServiceStop { reason: "x".to_string() });
        assert!(matches_filter(&stop, &EventFilter::default()));
        let filter = EventFilter { capability: Some(Capability::ClipRead), ..EventFilter::default() };
        assert!(!matches_filter(&stop, &filter));
        assert!(matches_filter(&read(None), &filter));
        let filter = EventFilter { capability: Some(Capability::Net), ..EventFilter::default() };
        assert!(!matches_filter(&read(None), &filter));
    }

    #[test]
    fn min_level_is_inclusive_and_missing_risk_is_info() {
        let at_least = |min| EventFilter { min_level: Some(min), ..EventFilter::default() };
        assert!(matches_filter(&read(None), &at_least(RiskLevel::Info)));
        assert!(!matches_filter(&read(None), &at_least(RiskLevel::Attention)));
        assert!(matches_filter(&read(Some(RiskLevel::Attention)), &at_least(RiskLevel::Attention)));
        assert!(!matches_filter(&read(Some(RiskLevel::Attention)), &at_least(RiskLevel::Suspicious)));
        assert!(matches_filter(&read(Some(RiskLevel::Suspicious)), &at_least(RiskLevel::Attention)));
    }

    #[test]
    fn security_filters_compose_with_level_and_capability() {
        use r13_model::{SecurityEvent, SecurityEventKind, SecurityFamily, SecurityOrigin};
        let mut r = read(Some(RiskLevel::Suspicious));
        let RecordBody::Observation { observation, .. } = &mut r.body else { unreachable!() };
        observation.kind = ObservationKind::Security {
            event: SecurityEvent::new(SecurityEventKind::PersistenceChanged, "Run", SecurityOrigin::RegistrySnapshot),
        };
        let filter = EventFilter { security_only: true, ..EventFilter::default() };
        assert!(matches_filter(&r, &filter));
        assert!(!matches_filter(&read(Some(RiskLevel::Suspicious)), &filter));
        assert!(matches_filter(
            &r,
            &EventFilter {
                security_family: Some(SecurityFamily::Persistence),
                capability: Some(Capability::Autorun),
                min_level: Some(RiskLevel::Suspicious),
                ..EventFilter::default()
            }
        ));
        assert!(!matches_filter(
            &r,
            &EventFilter { security_family: Some(SecurityFamily::Protection), ..EventFilter::default() }
        ));
        assert!(!matches_filter(
            &r,
            &EventFilter { security_only: true, capability: Some(Capability::Net), ..EventFilter::default() }
        ));
    }

    #[test]
    fn take_within_keeps_the_longest_prefix_that_fits_exactly() {
        let items = vec![1u32, 22, 333];
        // "1","22","333" with commas: 1 + 3 + 4 = 8 bytes.
        assert_eq!(take_within(items.clone(), 8), (vec![1, 22, 333], false));
        assert_eq!(take_within(items.clone(), 7), (vec![1, 22], true));
        assert_eq!(take_within(items.clone(), 4), (vec![1, 22], true));
        assert_eq!(take_within(items.clone(), 3), (vec![1], true));
        assert_eq!(take_within(items, 0), (Vec::new(), true));
    }

    #[test]
    fn challenge_bounds_are_inclusive() {
        assert!(!challenge_ok(""));
        assert!(challenge_ok("x"));
        assert!(challenge_ok(&"x".repeat(MAX_CHALLENGE_BYTES)));
        assert!(!challenge_ok(&"x".repeat(MAX_CHALLENGE_BYTES + 1)));
    }

    #[test]
    fn record_len_is_the_compact_json_length() {
        let r = read(None);
        assert_eq!(record_len(&r), serde_json::to_string(&r).map(|s| s.len()).unwrap_or(0));
    }
}
