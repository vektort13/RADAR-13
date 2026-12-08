use serde::{Deserialize, Serialize};

use crate::{
    AppIdentity, AppKey, Capability, Decision, Heartbeat, JournalRecord, Mode, RiskLevel, RiskSummary, Rule, RuleId,
    RuleScope, SessionState, SourceId, SourceState, SubjectMatch, Term,
};

/// Version of the service <-> UI protocol. A peer that speaks another version is refused.
pub const PROTOCOL_VERSION: u32 = 1;

/// Largest accepted frame body. A frame is a little-endian `u32` length
/// followed by that many bytes of UTF-8 JSON holding exactly one JSON object.
pub const MAX_FRAME_BYTES: usize = 1 << 20;

/// Name of the control pipe of the installed service.
pub const PIPE_NAME: &str = r"\\.\pipe\radar13-v1";

/// Name of the pipe of the developer console service (`radar13-service run
/// --dev`). Same protocol as [`PIPE_NAME`]; a client must accept the pipe
/// only when its owner is an elevated Administrators token. The UI host in
/// developer mode and the service runtime both use this constant.
pub const DEV_PIPE_NAME: &str = r"\\.\pipe\radar13-dev-v1";

/// Largest number of journal records returned by one `GetEvents`. A reply is
/// also cut short when its encoded size would exceed [`MAX_FRAME_BYTES`].
pub const MAX_EVENTS_PER_REPLY: u32 = 500;

/// Largest number of rules returned by one `GetRules`. A reply is also cut
/// short when its encoded size would exceed [`MAX_FRAME_BYTES`]; in both
/// cases `Rules.more` is `true`.
pub const MAX_RULES_PER_REPLY: u32 = 500;

/// Largest number of buckets in one `Activity` reply (24 hours of minutes).
pub const MAX_ACTIVITY_BUCKETS: u32 = 1440;

/// Smallest bucket width accepted by `GetActivity`: one minute. The service
/// counts activity per wall-clock minute, so every bucket width must be a
/// whole number of minutes (a multiple of this value) and every range must
/// start on a minute.
pub const MIN_ACTIVITY_BUCKET_MS: u32 = 60_000;

/// Which records a client wants. All present conditions must hold.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventFilter {
    pub capability: Option<Capability>,
    pub app: Option<AppKey>,
    pub min_level: Option<RiskLevel>,
    /// Restrict to operating-system security observations.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub security_only: bool,
    /// Restrict security observations to a single family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_family: Option<crate::SecurityFamily>,
}

/// When, relative to the action, the user is being told about it. Determines
/// the wording and which buttons may exist at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptTiming {
    /// The operation was stopped by a restriction installed in advance. Allowing it lets a retry succeed.
    Before,
    /// The action already happened. Nothing offered may claim to forbid it.
    After,
    /// A hypothesis with reasons and alternative explanations.
    Suspicion,
    /// The protection itself is degraded.
    ProtectionProblem,
}

impl PromptTiming {
    /// Every timing, in declaration order.
    pub const ALL: [PromptTiming; 4] =
        [PromptTiming::Before, PromptTiming::After, PromptTiming::Suspicion, PromptTiming::ProtectionProblem];
}

/// One choice offered in a prompt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    pub capability: Capability,
    pub decision: Decision,
    pub term: Term,
}

/// A choice the product would normally offer for this prompt's timing but
/// cannot honour right now. The UI shows it disabled, with the reason, so
/// that a missing button is explained instead of silently absent.
///
/// It says nothing about the program; it says what the product cannot do
/// at this moment (for example: the network restriction is unavailable
/// because the filtering platform could not be opened). A withheld choice is
/// not among the offers, so a `Decide` naming it is refused with
/// `NotOffered`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithheldOffer {
    pub capability: Capability,
    pub decision: Decision,
    /// Reason code from [`crate::reason`]: the failed source's own code
    /// when a source is the cause (for example `wfp.engine_unavailable`),
    /// otherwise `offer.not_enforceable`.
    pub reason: String,
}

/// A question from the service to the user about one journal record.
///
/// The `nonce` is single-use and bound by the service to everything else in
/// the prompt. It protects the protocol against replayed or altered answers.
/// It does NOT prove that a human pressed the button: a program in the same
/// session can click the real UI. Weakening actions in strict mode therefore
/// go through a separate elevated path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prompt {
    /// Journal sequence number of the record the prompt is about.
    pub seq: u64,
    pub nonce: String,
    pub expires_utc_ms: i64,
    pub policy_version: u64,
    pub timing: PromptTiming,
    /// The capability the record is about. Offers may concern another one:
    /// after a clipboard read the only restriction on offer is the network.
    pub capability: Capability,
    pub app: AppIdentity,
    pub subject: SubjectMatch,
    pub risk: Option<RiskSummary>,
    pub offers: Vec<Offer>,
    /// Choices that would normally be offered for this timing but cannot be
    /// honoured now, each with its reason. Empty when nothing was withheld.
    pub withheld: Vec<WithheldOffer>,
    /// What stays in force if nobody answers before `expires_utc_ms`. Never `Allow`.
    pub on_timeout: Decision,
    /// Whose processes the rule created by this client's answer will apply
    /// to, whichever offer is chosen: `machine` for an elevated
    /// administrator, `user` (this client's own account) for every other
    /// client. Set by the service for each client it sends the prompt to;
    /// `None` (not written) only where no client is addressed, for example
    /// in the prompt book of `r13-policy`. Since model v5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<RuleScope>,
}

/// Why a prompt is no longer open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptClosedReason {
    /// A valid answer was accepted (from this or another window).
    Answered,
    /// Nobody answered in time; `on_timeout` stays in force.
    Expired,
    /// The service took the question back: a rule now decides it (one made
    /// from another prompt, for example), or the service is stopping. The
    /// exit of the program does not withdraw a prompt.
    Withdrawn,
    /// Too many prompts were open; the oldest was closed.
    Evicted,
    /// An answer with the right nonce but altered content arrived; the prompt was closed.
    Rejected,
}

impl PromptClosedReason {
    /// Every reason, in declaration order.
    pub const ALL: [PromptClosedReason; 5] = [
        PromptClosedReason::Answered,
        PromptClosedReason::Expired,
        PromptClosedReason::Withdrawn,
        PromptClosedReason::Evicted,
        PromptClosedReason::Rejected,
    ];
}

/// The user's answer to a [`Prompt`]. Every field is checked by the service
/// against what it issued; nothing is trusted because the client says so.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionCommand {
    pub seq: u64,
    pub nonce: String,
    /// Policy version the client saw when the user decided.
    pub policy_version: u64,
    pub subject: SubjectMatch,
    pub capability: Capability,
    pub decision: Decision,
    pub term: Term,
}

/// Why a request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcErrorCode {
    /// Frame too large, not JSON, or not a known message. The UI host also
    /// answers with this when the page sends a message type the host owns.
    BadFrame,
    /// A well-formed message whose values the service will not answer: a
    /// reversed or too wide range, a bucket that is not a whole number of
    /// minutes, a start not on a minute, a `limit` of 0 where more than 0
    /// is required.
    InvalidRequest,
    UnsupportedProtocol,
    /// The client token is not allowed to do this.
    Unauthorized,
    /// The nonce was already used or was never issued.
    Replay,
    /// The prompt or request is past its expiry time.
    Expired,
    /// The policy changed since the client looked at it.
    StalePolicy,
    /// The referenced journal record or rule does not exist.
    UnknownReference,
    /// The command does not match what the nonce was issued for.
    Mismatch,
    /// The offered choice was not among the offers, or the product cannot do it.
    NotOffered,
    /// The action needs the elevated confirmation path.
    ElevationRequired,
    /// The policy refuses the rule itself: for example permanent trust for a
    /// program in a location any program can write to, in strict mode.
    PolicyRefused,
    /// The rule store is full.
    StoreFull,
    RateLimited,
    /// The request could not be delivered or answered right now: the UI
    /// host is not connected to the service, or its queue to the service is
    /// full. Retrying later may succeed. Produced by the UI host, never by
    /// the service.
    Unavailable,
    Internal,
}

impl IpcErrorCode {
    /// Every code, in declaration order.
    pub const ALL: [IpcErrorCode; 16] = [
        IpcErrorCode::BadFrame,
        IpcErrorCode::InvalidRequest,
        IpcErrorCode::UnsupportedProtocol,
        IpcErrorCode::Unauthorized,
        IpcErrorCode::Replay,
        IpcErrorCode::Expired,
        IpcErrorCode::StalePolicy,
        IpcErrorCode::UnknownReference,
        IpcErrorCode::Mismatch,
        IpcErrorCode::NotOffered,
        IpcErrorCode::ElevationRequired,
        IpcErrorCode::PolicyRefused,
        IpcErrorCode::StoreFull,
        IpcErrorCode::RateLimited,
        IpcErrorCode::Unavailable,
        IpcErrorCode::Internal,
    ];
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcError {
    pub code: IpcErrorCode,
    /// Diagnostic text for logs. The UI localises by `code`.
    pub message: String,
}

/// Number of observations of one capability for an application.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityCount {
    pub capability: Capability,
    pub count: u64,
    pub last_utc_ms: i64,
}

/// One row of the "Applications and rules" view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSummary {
    pub app: AppIdentity,
    pub first_seen_utc_ms: i64,
    pub last_seen_utc_ms: i64,
    pub running_instances: u32,
    /// Accounts of visible live instances, resolved from their process tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub running_users: Vec<String>,
    pub activity: Vec<CapabilityCount>,
    /// Highest risk among recent records of this application.
    pub risk: Option<RiskSummary>,
}

/// One Terminal Services session for the "Remote access" view.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub session: u32,
    pub state: SessionState,
    /// The session's protocol is a remote one. True for a listener too on
    /// some configurations: "someone is connected remotely" needs
    /// `remote && state == Active`.
    pub remote: bool,
    /// Window station name, e.g. `Console` or `RDP-Tcp#0`.
    pub station: String,
    pub user: Option<String>,
    pub client_name: Option<String>,
    pub client_address: Option<String>,
}

/// Number of observations of one capability inside one activity bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketCount {
    pub capability: Capability,
    pub count: u32,
}

/// One interval of the activity chart.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityBucket {
    /// Observations per capability; capabilities with no observation are omitted.
    pub counts: Vec<BucketCount>,
    /// Records of level `attention` in the bucket.
    pub attention: u32,
    /// Records of level `suspicious` in the bucket.
    pub suspicious: u32,
}

/// An interval in which a source was not in the `working` state. The time
/// before the service started is reported as `unavailable` for every source.
/// An interval that no span covers was observed normally.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageSpan {
    pub source: SourceId,
    pub from_utc_ms: i64,
    pub to_utc_ms: i64,
    pub state: SourceState,
}

/// Largest number of [`ServiceDowntime`]s the service remembers, and so the
/// largest number one `Activity` reply carries: the newest ones. Since
/// model v5.
pub const MAX_DOWNTIMES: usize = 512;

/// The first record the journal still holds: nothing was recorded before
/// it, by this installation or since retention removed older records.
/// Since model v5.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalStart {
    /// Its sequence number.
    pub seq: u64,
    /// Its time (`at.utc_ms`).
    pub utc_ms: i64,
}

/// An interval in which the service did not run, as the journal shows it:
/// from the end of one run to the `ServiceStart` of the next. Since model v5.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDowntime {
    /// When the earlier run ended: the time of its `ServiceStop` record when
    /// it wrote one, otherwise the time of its last record
    /// (`ServiceStart.gap_from_utc_ms`).
    pub from_utc_ms: i64,
    /// The time of the `ServiceStart` record of the next run.
    pub to_utc_ms: i64,
    /// The earlier run ended with a `ServiceStop` record whose reason is not
    /// `service.stop_fatal`: the service was stopped on purpose, and the
    /// time is known and deliberate. `false` after an unclean end (no
    /// `ServiceStop`) and after a fatal stop.
    pub clean: bool,
    /// The `ServiceStop` reason (`service.stop_*`) when the earlier run wrote
    /// one; otherwise the `ServiceStart` reason (`service.unclean_stop`), or
    /// `None` when the start names none.
    pub reason: Option<String>,
}

/// Counters of things the service refused or could not do since it
/// started, which the window must be honest about. Since model v5.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceCounters {
    /// Records the journal refused (not stored, not shown).
    pub lost_records: u64,
    /// Observations the per-application history could not attribute to a
    /// program; their risk was scored without that history.
    pub dossier_skipped: u64,
    /// Prompts the service meant to show and could not issue.
    pub prompts_refused: u64,
    /// Incidents that left the digest unshown because it was full: the
    /// digest is incomplete by this many.
    pub digest_evicted: u64,
    /// Process starts the process table refused because it was full.
    pub processes_refused: u64,
}

/// Messages from the UI to the service. `request` values are chosen by the
/// client and echoed in the reply. Unknown fields are refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientMessage {
    /// First message on a connection. `challenge` is a fresh random string the
    /// server must echo, proving the reply was produced for this connection.
    Hello {
        protocol: u32,
        challenge: String,
    },
    /// Ask for a fresh heartbeat. `challenge` must be new for every call.
    GetStatus {
        request: u64,
        challenge: String,
    },
    /// Records older than `before_seq` (or the newest when `None`), newest first.
    GetEvents {
        request: u64,
        before_seq: Option<u64>,
        limit: u32,
        filter: EventFilter,
    },
    /// Counts for a chart: `[from_utc_ms, to_utc_ms)` cut into buckets of
    /// `bucket_ms`; there are `ceil((to_utc_ms - from_utc_ms) / bucket_ms)`
    /// buckets and the last one has the full width.
    ///
    /// The request is refused with [`IpcErrorCode::InvalidRequest`] unless
    /// all of these hold:
    ///
    /// 1. `bucket_ms` is a whole number of minutes: a non-zero multiple of
    ///    [`MIN_ACTIVITY_BUCKET_MS`] (60 000);
    /// 2. `from_utc_ms` is a multiple of 60 000 (the start of a minute);
    /// 3. `to_utc_ms > from_utc_ms`;
    /// 4. the range needs at most [`MAX_ACTIVITY_BUCKETS`] buckets.
    ///
    /// A range that starts before the retained history is not refused: it is
    /// clipped by whole buckets, and the reply's `from_utc_ms` says where it
    /// actually starts.
    GetActivity {
        request: u64,
        from_utc_ms: i64,
        to_utc_ms: i64,
        bucket_ms: u32,
        /// One primary application group; absent means all groups.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        category: Option<crate::AppCategory>,
    },
    GetApps {
        request: u64,
    },
    /// Rules in ascending id order, starting with the first rule whose id is
    /// greater than `after` (from the lowest id when `None`), at most
    /// `limit` of them and at most [`MAX_RULES_PER_REPLY`]. `limit` 0 is
    /// refused with [`IpcErrorCode::InvalidRequest`]. To read every rule,
    /// repeat with `after` set to the last id received while the reply says
    /// `more`.
    GetRules {
        request: u64,
        after: Option<RuleId>,
        limit: u32,
    },
    GetSessions {
        request: u64,
    },
    /// Answer a prompt.
    Decide {
        request: u64,
        command: DecisionCommand,
    },
    /// Remove a rule. Removing an `Allow` rule tightens policy and is accepted
    /// from the interactive user; removing a `Deny` rule weakens it and in
    /// strict mode returns `ElevationRequired`. The reply is
    /// `DecisionResult` with `rule` set to the revoked id on success.
    RevokeRule {
        request: u64,
        rule: RuleId,
        policy_version: u64,
    },
}

/// Messages from the service to the UI. Messages without `request` are pushed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[expect(
    clippy::large_enum_variant,
    reason = "wire events retain their owned journal record; boxing changes every producer without reducing queued frame storage"
)]
pub enum ServerMessage {
    /// Answer to `Hello`. Right after it the service sends a `Prompt` for
    /// every open prompt this client may see, so that a client that
    /// (re)connects shows the questions that are still open.
    Welcome {
        protocol: u32,
        service_version: String,
        /// Echo of the client's `Hello` challenge.
        challenge: String,
        heartbeat: Heartbeat,
        /// The client's Terminal Services session as established by the server.
        session: u32,
        /// The service runs as a developer console process, not as the installed service.
        dev_mode: bool,
    },
    /// The answer to `GetStatus`.
    Status {
        request: u64,
        challenge: String,
        heartbeat: Heartbeat,
        /// Incidents this client may see that wait in the digest: the
        /// per-minute prompt budget kept them from becoming a prompt and none
        /// has been shown since, and their latest occurrence lies within the
        /// last 24 hours. They are not dropped; their records are in the
        /// journal. Counted since the service started. Since model v5; read
        /// as 0 when absent.
        #[serde(default)]
        digest_pending: u32,
        /// What the service refused or could not do since it started.
        /// `None` (not written) only from a peer that does not report it.
        /// Since model v5.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        counters: Option<ServiceCounters>,
    },
    /// Pushed once per heartbeat interval.
    Heartbeat {
        heartbeat: Heartbeat,
    },
    Events {
        request: u64,
        records: Vec<JournalRecord>,
        more: bool,
    },
    /// Pushed when a record is appended.
    Event {
        record: JournalRecord,
    },
    /// Pushed when the service wants a decision, and after `Welcome` for
    /// every open prompt. A `Prompt` whose `seq` the client already shows
    /// replaces the one shown (same question, new content: for example a new
    /// nonce or other offers); no `PromptClosed` is sent for a replaced
    /// prompt.
    Prompt {
        prompt: Prompt,
    },
    /// Pushed when a prompt stops being open, to every client that was shown
    /// it. Keyed by `seq`: it closes whatever prompt with that `seq` the
    /// client shows.
    PromptClosed {
        seq: u64,
        reason: PromptClosedReason,
    },
    /// Bucket `i` covers `[from_utc_ms + i * bucket_ms, from_utc_ms + (i + 1) * bucket_ms)`.
    /// A bucket overlapped by a coverage span was not fully observed: its
    /// counts are a lower bound, never "nothing happened".
    ///
    /// `journal_start` and `downtime` (since model v5) say what the time
    /// that was not observed was: before `journal_start` nothing was
    /// recorded at all; a [`ServiceDowntime`] is an interval in which the
    /// service did not run, with how the run before it ended. `downtime`
    /// lists the intervals that overlap the reply's range, oldest first, at
    /// most [`MAX_DOWNTIMES`]. Neither is written when empty (`None`, no
    /// interval).
    Activity {
        request: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        category: Option<crate::AppCategory>,
        from_utc_ms: i64,
        bucket_ms: u32,
        buckets: Vec<ActivityBucket>,
        coverage: Vec<CoverageSpan>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        journal_start: Option<JournalStart>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        downtime: Vec<ServiceDowntime>,
    },
    /// `total` is the number of applications the service knows for this
    /// viewer; `apps` are the first of them in this order: risk level
    /// descending, then `last_seen_utc_ms` descending, then application key
    /// ascending. `apps.len() < total` when the reply was cut.
    Apps {
        request: u64,
        apps: Vec<AppSummary>,
        total: u32,
    },
    /// One page of rules (see `GetRules`). `more` is `true` when rules with
    /// greater ids exist that are not in this reply, because of the `limit`,
    /// [`MAX_RULES_PER_REPLY`] or [`MAX_FRAME_BYTES`].
    ///
    /// A rule created by another account than the client's carries
    /// [`crate::ANOTHER_USER`] in `created_by.sid` (since model v5).
    Rules {
        request: u64,
        policy_version: u64,
        mode: Mode,
        rules: Vec<Rule>,
        more: bool,
    },
    /// The sessions the client may see. `more` is `true` when the reply was
    /// cut to fit [`MAX_FRAME_BYTES`] and sessions are missing from it
    /// (since model v5; not written when `false`, read as `false` when
    /// absent).
    Sessions {
        request: u64,
        sessions: Vec<SessionInfo>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        more: bool,
    },
    /// The answer to `Decide` and `RevokeRule`. On success `scope` is the
    /// scope of the rule that was created or revoked (since model v5);
    /// `None` (not written) with an error.
    DecisionResult {
        request: u64,
        policy_version: u64,
        rule: Option<RuleId>,
        error: Option<IpcError>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<RuleScope>,
    },
    Error {
        request: Option<u64>,
        error: IpcError,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_message_json_shape() {
        let m = ClientMessage::GetEvents {
            request: 7,
            before_seq: None,
            limit: 50,
            filter: EventFilter { capability: Some(Capability::ClipRead), ..Default::default() },
        };
        let json = serde_json::to_value(&m).unwrap();
        assert_eq!(json["type"], "get_events");
        assert_eq!(json["filter"]["capability"], "clip.read");
        let back: ClientMessage = serde_json::from_value(json).unwrap();
        assert_eq!(back, m);
    }

    #[test]
    fn unknown_message_is_rejected() {
        assert!(serde_json::from_str::<ClientMessage>(r#"{"type":"run_command","cmd":"calc"}"#).is_err());
    }

    #[test]
    fn unknown_field_in_a_client_message_is_rejected() {
        assert!(serde_json::from_str::<ClientMessage>(r#"{"type":"get_apps","request":1}"#).is_ok());
        assert!(serde_json::from_str::<ClientMessage>(r#"{"type":"get_apps","request":1,"extra":true}"#).is_err());
        assert!(
            serde_json::from_str::<ClientMessage>(
                r#"{"type":"get_events","request":1,"before_seq":null,"limit":10,"filter":{"capability":null,"app":null,"min_level":null,"x":1}}"#
            )
            .is_err()
        );
    }

    #[test]
    fn activity_json_shape() {
        let m = ServerMessage::Activity {
            category: None,
            request: 3,
            from_utc_ms: 1_796_515_200_000,
            bucket_ms: 60_000,
            buckets: vec![ActivityBucket {
                counts: vec![BucketCount { capability: Capability::ClipRead, count: 3 }],
                attention: 0,
                suspicious: 1,
            }],
            coverage: vec![CoverageSpan {
                source: SourceId::Win32kClipboard,
                from_utc_ms: 1_796_515_200_000,
                to_utc_ms: 1_796_515_320_000,
                state: SourceState::Unavailable,
            }],
            journal_start: None,
            downtime: Vec::new(),
        };
        let json = serde_json::to_value(&m).unwrap();
        assert_eq!(json["type"], "activity");
        assert_eq!(json["buckets"][0]["counts"][0]["capability"], "clip.read");
        assert_eq!(json["coverage"][0]["source"], "win32k_clipboard");
        assert_eq!(json["coverage"][0]["state"], "unavailable");
        assert!(json.get("journal_start").is_none() && json.get("downtime").is_none(), "not written when empty");
        let back: ServerMessage = serde_json::from_value(json).unwrap();
        assert_eq!(back, m);
    }

    #[test]
    fn activity_says_where_the_journal_starts_and_when_the_service_did_not_run() {
        let m = ServerMessage::Activity {
            category: None,
            request: 3,
            from_utc_ms: 1_796_515_200_000,
            bucket_ms: 60_000,
            buckets: Vec::new(),
            coverage: Vec::new(),
            journal_start: Some(JournalStart { seq: 1, utc_ms: 1_796_515_000_000 }),
            downtime: vec![
                ServiceDowntime {
                    from_utc_ms: 1_796_515_210_000,
                    to_utc_ms: 1_796_515_270_000,
                    clean: true,
                    reason: Some(crate::reason::SERVICE_STOP_SCM.to_string()),
                },
                ServiceDowntime {
                    from_utc_ms: 1_796_515_300_000,
                    to_utc_ms: 1_796_515_360_000,
                    clean: false,
                    reason: Some(crate::reason::SERVICE_UNCLEAN_STOP.to_string()),
                },
            ],
        };
        let json = serde_json::to_string(&m).unwrap();
        assert!(json.contains(r#""journal_start":{"seq":1,"utc_ms":1796515000000}"#), "{json}");
        assert!(
            json.contains(
                r#"{"from_utc_ms":1796515210000,"to_utc_ms":1796515270000,"clean":true,"reason":"service.stop_scm"}"#
            ),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<ServerMessage>(&json).unwrap(), m);
        assert_eq!(MAX_DOWNTIMES, 512);
    }

    #[test]
    fn status_carries_the_digest_and_the_counters() {
        let heartbeat: Heartbeat = serde_json::from_str(
            r#"{"generation":7,"beat":2,"utc_ms":1796515200000,"boot":"b1","journal_seq":4,"journal_head":"00","policy_version":1,"mode":"ask","sources":[],"capabilities":[]}"#,
        )
        .unwrap();
        let counters = ServiceCounters {
            lost_records: 1,
            dossier_skipped: 2,
            prompts_refused: 3,
            digest_evicted: 4,
            processes_refused: 5,
        };
        let m = ServerMessage::Status {
            request: 1,
            challenge: "c".to_string(),
            heartbeat: heartbeat.clone(),
            digest_pending: 6,
            counters: Some(counters),
        };
        let json = serde_json::to_value(&m).unwrap();
        assert_eq!(json["digest_pending"], 6);
        assert_eq!(json["counters"]["digest_evicted"], 4);
        assert_eq!(serde_json::from_value::<ServerMessage>(json).unwrap(), m);
        // A status without the fields (an older peer) is read with 0 and None.
        let mut old = serde_json::to_value(&m).unwrap();
        let object = old.as_object_mut().unwrap();
        object.remove("digest_pending");
        object.remove("counters");
        let read: ServerMessage = serde_json::from_value(old).unwrap();
        assert_eq!(
            read,
            ServerMessage::Status {
                request: 1,
                challenge: "c".to_string(),
                heartbeat,
                digest_pending: 0,
                counters: None
            }
        );
    }

    #[test]
    fn sessions_say_when_they_were_cut_and_decisions_say_their_scope() {
        let whole = ServerMessage::Sessions { request: 2, sessions: Vec::new(), more: false };
        assert_eq!(serde_json::to_string(&whole).unwrap(), r#"{"type":"sessions","request":2,"sessions":[]}"#);
        assert_eq!(
            serde_json::from_str::<ServerMessage>(r#"{"type":"sessions","request":2,"sessions":[]}"#).unwrap(),
            whole
        );
        let cut = ServerMessage::Sessions { request: 2, sessions: Vec::new(), more: true };
        assert_eq!(
            serde_json::to_string(&cut).unwrap(),
            r#"{"type":"sessions","request":2,"sessions":[],"more":true}"#
        );

        let done = ServerMessage::DecisionResult {
            request: 3,
            policy_version: 4,
            rule: Some(RuleId(5)),
            error: None,
            scope: Some(RuleScope::User),
        };
        let json = serde_json::to_string(&done).unwrap();
        assert_eq!(
            json,
            r#"{"type":"decision_result","request":3,"policy_version":4,"rule":5,"error":null,"scope":"user"}"#
        );
        assert_eq!(serde_json::from_str::<ServerMessage>(&json).unwrap(), done);
        let refused = r#"{"type":"decision_result","request":3,"policy_version":4,"rule":null,"error":null}"#;
        assert!(matches!(serde_json::from_str(refused).unwrap(), ServerMessage::DecisionResult { scope: None, .. }));
    }

    #[test]
    fn prompt_closed_json_shape() {
        let json =
            serde_json::to_value(ServerMessage::PromptClosed { seq: 9, reason: PromptClosedReason::Expired }).unwrap();
        assert_eq!(json["type"], "prompt_closed");
        assert_eq!(json["reason"], "expired");
    }

    #[test]
    fn get_rules_paging_json_shape() {
        let first = ClientMessage::GetRules { request: 4, after: None, limit: 100 };
        assert_eq!(
            serde_json::to_string(&first).unwrap(),
            r#"{"type":"get_rules","request":4,"after":null,"limit":100}"#
        );
        let next = ClientMessage::GetRules { request: 5, after: Some(RuleId(42)), limit: MAX_RULES_PER_REPLY };
        let json = serde_json::to_value(&next).unwrap();
        assert_eq!(json["after"], 42);
        assert_eq!(json["limit"], 500);
        assert_eq!(serde_json::from_value::<ClientMessage>(json).unwrap(), next);
        // The old form without paging fields is no longer a complete message.
        assert!(serde_json::from_str::<ClientMessage>(r#"{"type":"get_rules","request":1}"#).is_err());
        assert!(
            serde_json::from_str::<ClientMessage>(r#"{"type":"get_rules","request":1,"after":null,"limit":1,"x":0}"#)
                .is_err()
        );

        let reply =
            ServerMessage::Rules { request: 5, policy_version: 9, mode: Mode::Ask, rules: Vec::new(), more: true };
        assert_eq!(
            serde_json::to_string(&reply).unwrap(),
            r#"{"type":"rules","request":5,"policy_version":9,"mode":"ask","rules":[],"more":true}"#
        );
        assert_eq!(MAX_RULES_PER_REPLY, 500);
    }

    #[test]
    fn apps_reply_carries_the_total() {
        let reply = ServerMessage::Apps { request: 6, apps: Vec::new(), total: 1234 };
        assert_eq!(serde_json::to_string(&reply).unwrap(), r#"{"type":"apps","request":6,"apps":[],"total":1234}"#);
        let back: ServerMessage =
            serde_json::from_str(r#"{"type":"apps","request":6,"apps":[],"total":1234}"#).unwrap();
        assert_eq!(back, reply);
    }

    #[test]
    fn new_error_codes_and_the_complete_list() {
        assert_eq!(serde_json::to_value(IpcErrorCode::InvalidRequest).unwrap(), "invalid_request");
        assert_eq!(serde_json::to_value(IpcErrorCode::Unavailable).unwrap(), "unavailable");
        let error = ServerMessage::Error {
            request: Some(3),
            error: IpcError { code: IpcErrorCode::InvalidRequest, message: "start not on a minute".to_string() },
        };
        let json = serde_json::to_value(&error).unwrap();
        assert_eq!(json["error"]["code"], "invalid_request");
        assert_eq!(serde_json::from_value::<ServerMessage>(json).unwrap(), error);
        for code in IpcErrorCode::ALL {
            // Exhaustive: a new code must be added to `ALL`.
            match code {
                IpcErrorCode::BadFrame
                | IpcErrorCode::InvalidRequest
                | IpcErrorCode::UnsupportedProtocol
                | IpcErrorCode::Unauthorized
                | IpcErrorCode::Replay
                | IpcErrorCode::Expired
                | IpcErrorCode::StalePolicy
                | IpcErrorCode::UnknownReference
                | IpcErrorCode::Mismatch
                | IpcErrorCode::NotOffered
                | IpcErrorCode::ElevationRequired
                | IpcErrorCode::PolicyRefused
                | IpcErrorCode::StoreFull
                | IpcErrorCode::RateLimited
                | IpcErrorCode::Unavailable
                | IpcErrorCode::Internal => {}
            }
        }
        let mut words: Vec<String> = IpcErrorCode::ALL.iter().map(|c| serde_json::to_string(c).unwrap()).collect();
        words.sort_unstable();
        words.dedup();
        assert_eq!(words.len(), IpcErrorCode::ALL.len());
    }

    #[test]
    fn prompt_with_a_withheld_offer() {
        use crate::{AppKey, PathClass};
        let app = AppIdentity::from_path_only(r"C:\Tools\x.exe", PathClass::Other);
        let prompt = Prompt {
            seq: 12,
            nonce: "n-1".to_string(),
            expires_utc_ms: 1_796_515_260_000,
            policy_version: 3,
            timing: PromptTiming::After,
            capability: Capability::ClipRead,
            app,
            subject: SubjectMatch::pinned(AppKey::from_path(r"C:\Tools\x.exe"), None),
            risk: None,
            offers: Vec::new(),
            withheld: vec![WithheldOffer {
                capability: Capability::Net,
                decision: Decision::Deny,
                reason: crate::reason::WFP_ENGINE_UNAVAILABLE.to_string(),
            }],
            on_timeout: Decision::Ask,
            scope: None,
        };
        let json = serde_json::to_value(ServerMessage::Prompt { prompt: prompt.clone() }).unwrap();
        assert_eq!(json["type"], "prompt");
        assert!(json["prompt"].get("scope").is_none(), "no scope is written for no client");
        let addressed = Prompt { scope: Some(RuleScope::Machine), ..prompt.clone() };
        assert_eq!(serde_json::to_value(&addressed).unwrap()["scope"], "machine");
        let withheld = &json["prompt"]["withheld"][0];
        assert_eq!(withheld["capability"], "net");
        assert_eq!(withheld["decision"], "deny");
        assert_eq!(withheld["reason"], "wfp.engine_unavailable");
        assert_eq!(withheld.as_object().map(|o| o.len()), Some(3));
        let back: ServerMessage = serde_json::from_value(json).unwrap();
        assert_eq!(back, ServerMessage::Prompt { prompt });

        let offer = WithheldOffer {
            capability: Capability::Net,
            decision: Decision::Deny,
            reason: crate::reason::OFFER_NOT_ENFORCEABLE.to_string(),
        };
        assert_eq!(
            serde_json::to_string(&offer).unwrap(),
            r#"{"capability":"net","decision":"deny","reason":"offer.not_enforceable"}"#
        );
    }

    #[test]
    fn activity_constants() {
        assert_eq!(MIN_ACTIVITY_BUCKET_MS, 60_000);
        assert_eq!(MAX_ACTIVITY_BUCKETS, 1440);
        assert_eq!(DEV_PIPE_NAME, r"\\.\pipe\radar13-dev-v1");
        assert_ne!(DEV_PIPE_NAME, PIPE_NAME);
    }
}
