use serde::{Deserialize, Serialize};

use crate::{Actor, AppIdentity, AppKey, BootId, Mode, Observation, Rule, RuleId, Timestamp, Verdict, VerdictReason};

/// Version of the journal record schema. Bumped on any incompatible change.
///
/// The serialised JSON text of a record is the input of its hash and its
/// canonical form on disk. A change to how any type reachable from
/// [`RecordBody`] serialises (a new, renamed, reordered or skipped field)
/// makes every stored journal fail verification, so it is an incompatible
/// change. The test `stored_form_is_pinned` below fails when that happens.
///
/// History: 1 = model v2; 2 = model v3 (`RecordBody::Observation.session`,
/// `ClipboardWrite.rewrite`, optional `NetworkAttempt` fields,
/// `SessionState::Ended`, `VerdictReason::SignerUnknown`). Model v4 added
/// variants only (`SourceId::WfpInbound`, `ObservationKind::PortScan`,
/// `ObservationKind::InboundSummary`, `RecordBody::SystemSettingChanged`)
/// and kept schema 2: every record a schema-2 journal already held
/// serialises exactly as before, so such a journal still verifies. Model
/// v4b added the field `InboundSummary.reply_shaped_drops`, which is not
/// written when it is 0 and is read as 0 when absent, so it keeps schema 2
/// for the same reason. Model v5 added the variant
/// `RecordBody::JournalPruned` and the field `ServiceStart.reason`, which is
/// not written when it is `None` and is read as `None` when absent: schema 2
/// again. Model v5 also added, on the same terms, `WindowsHook.repeats`
/// (written only on a summary of repeated hooks), the flags
/// `SessionChanged.seen_at_start`, `user_changed` and `client_name_changed`
/// (written only when `true`) and `Verdict.not_asked` (written only when
/// set), and made `KeyStatePolling.ms_since_last_key` optional (not written
/// when the event did not carry it). The second part of model v5 added the
/// variant `RecordBody::NetBlockChanged` and the field `Rule.scope` (not
/// written for the scope every earlier rule has, `machine`, and read as
/// `machine` when absent): schema 2 still. A journal of another schema is
/// not read: it fails verification with `journal.bad_schema`.
pub const JOURNAL_SCHEMA: u16 = 2;

/// Value of `prev` in the first record of a journal: 64 zeros.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// `RecordBody::SystemSettingChanged.setting` of the Windows Filtering
/// Platform engine option `FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS`: which
/// classes of net events the engine reports in addition to the default
/// ones. RADAR-13 sets or clears bit `0x20`
/// (`FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP`) and never another bit.
/// Values are written with [`setting_value_hex`]. Since model v4.
pub const SETTING_WFP_NET_EVENT_KEYWORDS: &str = "wfp.net_event_keywords";

/// The text form of a 32-bit setting value in
/// `RecordBody::SystemSettingChanged`: `0x` followed by exactly eight
/// lower-case hexadecimal digits, for example `0x00000020`. Since model v4.
pub fn setting_value_hex(value: u32) -> String {
    format!("{value:#010x}")
}

/// Level of attention an event deserves. Deliberately not a verdict about malice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Info,
    Attention,
    Suspicious,
}

/// One contribution to a risk score.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskReason {
    /// Stable code, e.g. `unsigned`, `temp_path`, `no_visible_window`,
    /// `kbd_hook_low_level`, `first_network_after_collection`.
    pub code: String,
    /// Points this reason added (negative for mitigating facts).
    pub weight: i16,
}

/// An explainable risk estimate: the score is always accompanied by the
/// reasons that produced it and by innocent explanations worth considering.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskSummary {
    /// 0..=100.
    pub score: u8,
    pub level: RiskLevel,
    pub reasons: Vec<RiskReason>,
    /// Codes of alternative, benign explanations, e.g. `password_manager`,
    /// `hotkey_utility`, `accessibility_tool`, `game_overlay`.
    pub alternatives: Vec<String>,
}

/// A change of policy, recorded in the journal with who made it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PolicyChange {
    RuleAdded { rule: Rule },
    RuleRevoked { id: RuleId, by: Actor },
    RuleExpired { id: RuleId },
    ModeChanged { from: Mode, to: Mode, by: Actor },
}

/// Payload of a journal record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[expect(clippy::large_enum_variant, reason = "nearly every record is an observation; boxing it saves nothing")]
pub enum RecordBody {
    /// A sensor fact with everything derived from it at the time.
    Observation {
        observation: Observation,
        /// The program behind the subject process, when it could be resolved.
        app: Option<AppIdentity>,
        /// The Terminal Services session of the subject process as the
        /// service established it when the record was written; `None` when
        /// it was unknown or the observation is not about a process. Who may
        /// see the record is decided from this field, so a replay of the
        /// journal gives the same answer as the live run.
        session: Option<u32>,
        verdict: Option<Verdict>,
        risk: Option<RiskSummary>,
    },
    Policy {
        change: PolicyChange,
    },
    /// The service started. `gap_from_utc_ms` is the time of the last record of
    /// the previous run when that run did not end with `ServiceStop`: the
    /// interval between the two is an unobserved gap.
    ServiceStart {
        version: String,
        previous_run_closed_cleanly: bool,
        gap_from_utc_ms: Option<i64>,
        /// Why the time before this start was not observed, when the start
        /// knows more than "not running": [`crate::reason::SERVICE_UNCLEAN_STOP`]
        /// when the previous run did not end with `ServiceStop` (then
        /// `previous_run_closed_cleanly` is false). `None` otherwise. Not
        /// written when `None` and read as `None` when absent, so the stored
        /// form of every earlier `ServiceStart` is unchanged. Since model v5.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// The service stopped cleanly. `reason` is one of the
    /// `reason::SERVICE_STOP_*` codes (`service.stop_requested`,
    /// `service.stop_console`, `service.stop_scm`,
    /// `service.stop_system_shutdown`, `service.stop_fatal`).
    ServiceStop {
        reason: String,
    },
    /// A periodic anchor: the number of records so far and the head hash.
    /// Exported checkpoints let a later verification detect tail truncation.
    Checkpoint {
        records: u64,
        head: String,
    },
    /// RADAR-13 changed a Windows setting that affects the whole computer,
    /// not only RADAR-13. Written after the change was made and read back;
    /// a request that changed nothing (the setting already had the asked
    /// value) writes no record. Not about a process: every authorised
    /// viewer may see it. Since model v4.
    SystemSettingChanged {
        /// Which setting: one of the `SETTING_*` constants, for example
        /// [`SETTING_WFP_NET_EVENT_KEYWORDS`].
        setting: String,
        /// The value read before the change, in the setting's text form
        /// ([`setting_value_hex`] for a 32-bit value).
        before: String,
        /// The value read back after the change, in the same form.
        after: String,
        /// Who asked for the change, as the service established it from the
        /// client token of the control request.
        by: Actor,
    },
    /// Retention removed the oldest records of the journal: whole segment
    /// files, oldest first, because the journal had grown above its size
    /// limit. Written by the service right after the removal. Not about a
    /// process: every authorised viewer may see it. Since model v5.
    ///
    /// The removed records can no longer be read or checked. What remains
    /// still verifies: the store keeps the last removed record's `seq` and
    /// `hash` as its prune anchor, and the first kept record names that hash
    /// as its `prev`.
    JournalPruned {
        /// Sequence number of the first removed record (by the name of the
        /// oldest removed segment file).
        from_seq: u64,
        /// Sequence number of the last removed record: the one before the
        /// first kept segment.
        to_seq: u64,
        /// Number of segment files removed.
        segments: u64,
        /// Their total size in bytes.
        bytes: u64,
        /// The first record that remains: its sequence number, `None` when
        /// that segment held no readable record at the time of the removal.
        first_kept_seq: Option<u64>,
        /// The `hash` of that record; the chain is verifiable from it on.
        first_kept_hash: Option<String>,
    },
    /// The network block of a program changed although the policy did not.
    /// A process of the program started (or was first seen) from a file
    /// whose content is not, or is again, the content an allow exception of
    /// the program is pinned to (a rule with a content hash), and the
    /// service recomputed its block list at once instead of waiting for the
    /// next policy change. Written right after the block list changed.
    /// Since model v5.
    ///
    /// `blocked` is said for the account the process runs as: the program's
    /// network is blocked for it from now on (`true`), or no longer
    /// (`false`). Files are hashed when a process starts, never in between,
    /// so a file replaced while no process of it starts is noticed at the
    /// next start.
    NetBlockChanged {
        /// The program.
        app: AppKey,
        /// The content hash of the file at that start; `None` when it could
        /// not be established.
        sha256: Option<String>,
        /// Whether the program's network is blocked from now on.
        blocked: bool,
        /// Why: `content_changed` or `content_unknown` when the exception no
        /// longer applies to the file, `rule` when it applies again.
        reason: VerdictReason,
        /// The allow exception whose content pin decided it.
        rule: RuleId,
        /// The Terminal Services session of the process, which decides who
        /// may see the record (as `Observation.session` does); `None` when it
        /// is unknown.
        session: Option<u32>,
    },
}

/// One entry of the append-only audit journal.
///
/// `hash` covers `prev` and every other field, so changing or reordering
/// stored records breaks the chain. The chain alone does not detect removal
/// of the newest records: that needs a checkpoint kept elsewhere.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalRecord {
    pub schema: u16,
    /// Strictly increasing by one, starting at 1, across service restarts.
    pub seq: u64,
    pub boot: BootId,
    /// Service start generation (see `Heartbeat::generation`).
    pub generation: u64,
    pub at: Timestamp,
    /// Policy version in force when the record was written.
    pub policy_version: u64,
    pub body: RecordBody,
    /// `hash` of the previous record, or [`GENESIS_HASH`].
    pub prev: String,
    /// Lower-case hex SHA-256; see the `r13-journal` crate for the exact input.
    pub hash: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AppIdentity, AppKey, Capability, ClipboardWriteClass, Decision, Enforcement, Evidence, NetScope,
        ObservationKind, PathClass, ProcessKey, RewriteBasis, ScannerFinding, SessionState, Signer, SourceId,
        SubjectMatch, Term, VerdictReason,
    };

    fn record(seq: u64, body: RecordBody) -> JournalRecord {
        JournalRecord {
            schema: JOURNAL_SCHEMA,
            seq,
            boot: BootId("01dd7d7682335cc0".to_string()),
            generation: 4_503_599_627_370_497,
            at: Timestamp::new(1_796_515_200_000, 42),
            policy_version: 3,
            body,
            prev: GENESIS_HASH.to_string(),
            hash: GENESIS_HASH.to_string(),
        }
    }

    fn actor() -> Actor {
        Actor { sid: "S-1-5-21-1-2-3-1001".to_string(), session: 1, elevated: false }
    }

    /// One record of every body type, exactly as stored. If this test fails,
    /// existing journals no longer verify: either undo the change or bump
    /// `JOURNAL_SCHEMA` and decide what happens to old journals.
    #[test]
    fn stored_form_is_pinned() {
        let mut app = AppIdentity::from_path_only(r"C:\Tools\x.exe", PathClass::Other);
        app.sha256 = Some("ab".repeat(32));
        app.set_checked_signer(Some(Signer { subject: "Example Corp".to_string(), trusted: true }));
        let observation = record(
            1,
            RecordBody::Observation {
                observation: Observation {
                    at: Timestamp::new(1_796_515_199_990, 41),
                    source: SourceId::Win32kClipboard,
                    evidence: Evidence::Observed,
                    kind: ObservationKind::ClipboardRead {
                        caller: ProcessKey::new(29116, 134_000_000_000_000_000),
                        owner: None,
                        sequence: 7174,
                        calls: 2,
                    },
                },
                app: Some(app),
                session: Some(1),
                verdict: Some(Verdict {
                    decision: Decision::Ask,
                    rule: None,
                    reason: VerdictReason::ModeDefault,
                    enforcement: Enforcement::Warn,
                    not_asked: None,
                }),
                risk: Some(RiskSummary {
                    score: 35,
                    level: RiskLevel::Attention,
                    reasons: vec![RiskReason { code: "no_visible_window".to_string(), weight: 15 }],
                    alternatives: vec!["password_manager".to_string()],
                }),
            },
        );
        let policy = record(
            2,
            RecordBody::Policy {
                change: PolicyChange::RuleAdded {
                    rule: Rule {
                        id: RuleId(7),
                        subject: SubjectMatch::pinned(AppKey::from_path(r"C:\Tools\x.exe"), None),
                        capability: Capability::Net,
                        decision: Decision::Deny,
                        term: Term::Until { utc_ms: 1_796_515_800_000 },
                        created_utc_ms: 1_796_515_200_000,
                        created_by: actor(),
                        origin_seq: Some(1),
                        note: None,
                        scope: crate::RuleScope::Machine,
                    },
                },
            },
        );
        let start = record(
            3,
            RecordBody::ServiceStart {
                version: "0.1.0".to_string(),
                previous_run_closed_cleanly: false,
                gap_from_utc_ms: Some(1_796_515_100_000),
                reason: None,
            },
        );
        let stop = record(4, RecordBody::ServiceStop { reason: crate::reason::SERVICE_STOP_REQUESTED.to_string() });
        let checkpoint = record(5, RecordBody::Checkpoint { records: 4, head: GENESIS_HASH.to_string() });

        // The shapes model v3 added: a suspected rewrite with its basis, a
        // network attempt whose fields the platform did not report and a
        // verdict the signer of which could not be checked, an ended session.
        let rewrite = record(
            6,
            RecordBody::Observation {
                observation: Observation {
                    at: Timestamp::new(1_796_515_199_991, 43),
                    source: SourceId::Win32kClipboard,
                    evidence: Evidence::Hypothesis,
                    kind: ObservationKind::ClipboardWrite {
                        writer: ProcessKey::new(29116, 134_000_000_000_000_000),
                        class: ClipboardWriteClass::SuspectedRewrite,
                        calls: 1,
                        rewrite: Some(RewriteBasis {
                            judged_by: ProcessKey::new(26140, 133_999_999_000_000_000),
                            sequence_before: 7174,
                            sequence_after: 7175,
                        }),
                    },
                },
                app: None,
                session: Some(1),
                verdict: None,
                risk: None,
            },
        );
        let attempt = record(
            7,
            RecordBody::Observation {
                observation: Observation {
                    at: Timestamp::new(1_796_515_199_992, 44),
                    source: SourceId::Wfp,
                    evidence: Evidence::Observed,
                    kind: ObservationKind::NetworkAttempt {
                        process: None,
                        image: Some(r"\device\harddiskvolume4\tools\x.exe".to_string()),
                        direction: None,
                        protocol: Some(6),
                        remote_address: None,
                        remote_port: None,
                        local_port: None,
                        blocked: true,
                        existing_connection: false,
                    },
                },
                app: None,
                session: None,
                verdict: Some(Verdict {
                    decision: Decision::Ask,
                    rule: None,
                    reason: VerdictReason::SignerUnknown,
                    enforcement: Enforcement::RestrictAfter,
                    not_asked: None,
                }),
                risk: None,
            },
        );
        let ended = record(
            8,
            RecordBody::Observation {
                observation: Observation {
                    at: Timestamp::new(1_796_515_199_993, 45),
                    source: SourceId::Wts,
                    evidence: Evidence::Derived,
                    kind: ObservationKind::SessionChanged {
                        session: 2,
                        state: SessionState::Ended,
                        remote: true,
                        client_address: None,
                        seen_at_start: false,
                        user_changed: false,
                        client_name_changed: false,
                    },
                },
                app: None,
                session: None,
                verdict: None,
                risk: None,
            },
        );

        // The shapes model v4 added (schema unchanged): a change of a
        // system-wide setting, a port scan and a minute of inbound drops.
        let setting = record(
            9,
            RecordBody::SystemSettingChanged {
                setting: SETTING_WFP_NET_EVENT_KEYWORDS.to_string(),
                before: setting_value_hex(0),
                after: setting_value_hex(0x20),
                by: Actor { elevated: true, ..actor() },
            },
        );
        let scan = record(
            10,
            RecordBody::Observation {
                observation: Observation {
                    at: Timestamp::new(1_796_515_199_994, 46),
                    source: SourceId::WfpInbound,
                    evidence: Evidence::Derived,
                    kind: ObservationKind::PortScan {
                        remote_address: "fe80::1".to_string(),
                        scope: NetScope::Lan,
                        protocols: vec![6, 17],
                        local_ports: vec![22, 135, 139, 445],
                        port_sweep: None,
                        scanner: Some(ScannerFinding { failed: 4, succeeded: 0, span_ms: 1500 }),
                    },
                },
                app: None,
                session: None,
                verdict: None,
                risk: Some(RiskSummary {
                    score: 60,
                    level: RiskLevel::Suspicious,
                    reasons: vec![RiskReason { code: "net.scan_lan".to_string(), weight: 60 }],
                    alternatives: vec!["device_discovery".to_string()],
                }),
            },
        );
        let summary = record(
            11,
            RecordBody::Observation {
                observation: Observation {
                    at: Timestamp::new(1_796_515_260_000, 47),
                    source: SourceId::WfpInbound,
                    evidence: Evidence::Observed,
                    kind: ObservationKind::InboundSummary {
                        from_utc_ms: 1_796_515_200_000,
                        to_utc_ms: 1_796_515_260_000,
                        drops: 40,
                        remotes: 2,
                        lan_drops: 0,
                        internet_drops: 40,
                        scan_prevention_drops: 31,
                        firewall_drops: 9,
                        suppressed_alerts: 0,
                        reply_shaped_drops: 0,
                    },
                },
                app: None,
                session: None,
                verdict: None,
                risk: Some(RiskSummary { score: 0, level: RiskLevel::Info, reasons: vec![], alternatives: vec![] }),
            },
        );

        let actual: Vec<String> =
            [observation, policy, start, stop, checkpoint, rewrite, attempt, ended, setting, scan, summary]
                .iter()
                .map(|r| serde_json::to_string(r).unwrap())
                .collect();
        for line in &actual {
            println!("{line}");
        }
        assert_eq!(actual, PINNED);
        // Every pinned line reads back to the record it was written from.
        for line in PINNED {
            let back: JournalRecord = serde_json::from_str(line).unwrap();
            assert_eq!(serde_json::to_string(&back).unwrap(), line);
        }
    }

    #[test]
    fn setting_values_are_eight_lower_case_hex_digits() {
        assert_eq!(setting_value_hex(0), "0x00000000");
        assert_eq!(setting_value_hex(0x20), "0x00000020");
        assert_eq!(setting_value_hex(0xFFFF_FFFF), "0xffffffff");
        assert_eq!(setting_value_hex(0x0000_00A1), "0x000000a1");
        assert_eq!(SETTING_WFP_NET_EVENT_KEYWORDS, "wfp.net_event_keywords");
        for value in [0, 1, 0x20, 0x21, 0x8000_0000, u32::MAX] {
            assert_eq!(setting_value_hex(value).len(), 10);
        }
    }

    #[test]
    fn system_setting_changed_json_shape() {
        let body = RecordBody::SystemSettingChanged {
            setting: SETTING_WFP_NET_EVENT_KEYWORDS.to_string(),
            before: "0x00000020".to_string(),
            after: "0x00000000".to_string(),
            by: actor(),
        };
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(json["type"], "system_setting_changed");
        assert_eq!(json["setting"], "wfp.net_event_keywords");
        assert_eq!(json["before"], "0x00000020");
        assert_eq!(json["after"], "0x00000000");
        assert_eq!(json["by"]["sid"], "S-1-5-21-1-2-3-1001");
        assert_eq!(json["by"]["elevated"], false);
        let back: RecordBody = serde_json::from_value(json).unwrap();
        assert_eq!(back, body);
    }

    /// Model v5: `ServiceStart.reason` is written only when set, so a start
    /// without it keeps the pinned form; with it, the line reads back to
    /// itself (the canonical form a stored line must have).
    #[test]
    fn service_start_reason_is_optional_and_canonical() {
        let unclean = RecordBody::ServiceStart {
            version: "0.1.0".to_string(),
            previous_run_closed_cleanly: false,
            gap_from_utc_ms: Some(1_796_515_100_000),
            reason: Some(crate::reason::SERVICE_UNCLEAN_STOP.to_string()),
        };
        let line = serde_json::to_string(&unclean).unwrap();
        assert_eq!(
            line,
            r#"{"type":"service_start","version":"0.1.0","previous_run_closed_cleanly":false,"gap_from_utc_ms":1796515100000,"reason":"service.unclean_stop"}"#
        );
        let back: RecordBody = serde_json::from_str(&line).unwrap();
        assert_eq!(back, unclean);
        assert_eq!(serde_json::to_string(&back).unwrap(), line);

        let old =
            r#"{"type":"service_start","version":"0.1.0","previous_run_closed_cleanly":true,"gap_from_utc_ms":null}"#;
        let read: RecordBody = serde_json::from_str(old).unwrap();
        assert!(matches!(read, RecordBody::ServiceStart { reason: None, .. }));
        assert_eq!(serde_json::to_string(&read).unwrap(), old, "an earlier start keeps its stored form");
    }

    #[test]
    fn journal_pruned_json_shape() {
        let body = RecordBody::JournalPruned {
            from_seq: 1,
            to_seq: 40_000,
            segments: 3,
            bytes: 50_331_648,
            first_kept_seq: Some(40_001),
            first_kept_hash: Some("ab".repeat(32)),
        };
        let line = serde_json::to_string(&body).unwrap();
        assert_eq!(
            line,
            format!(
                r#"{{"type":"journal_pruned","from_seq":1,"to_seq":40000,"segments":3,"bytes":50331648,"first_kept_seq":40001,"first_kept_hash":"{}"}}"#,
                "ab".repeat(32)
            )
        );
        let back: RecordBody = serde_json::from_str(&line).unwrap();
        assert_eq!(back, body);
        let unknown = RecordBody::JournalPruned {
            from_seq: 1,
            to_seq: 2,
            segments: 1,
            bytes: 10,
            first_kept_seq: None,
            first_kept_hash: None,
        };
        let line = serde_json::to_string(&unknown).unwrap();
        assert!(line.contains(r#""first_kept_seq":null,"first_kept_hash":null"#), "{line}");
        assert_eq!(serde_json::from_str::<RecordBody>(&line).unwrap(), unknown);
    }

    #[test]
    fn net_block_changed_json_shape() {
        let body = RecordBody::NetBlockChanged {
            app: AppKey::from_path(r"C:\Tools\x.exe"),
            sha256: Some("cd".repeat(32)),
            blocked: true,
            reason: VerdictReason::ContentChanged,
            rule: RuleId(9),
            session: Some(1),
        };
        let line = serde_json::to_string(&body).unwrap();
        assert_eq!(
            line,
            format!(
                r#"{{"type":"net_block_changed","app":"c:\\tools\\x.exe","sha256":"{}","blocked":true,"reason":"content_changed","rule":9,"session":1}}"#,
                "cd".repeat(32)
            )
        );
        let back: RecordBody = serde_json::from_str(&line).unwrap();
        assert_eq!(back, body);
        assert_eq!(serde_json::to_string(&back).unwrap(), line, "the stored form is canonical");
    }

    const PINNED: [&str; 11] = [
        r#"{"schema":2,"seq":1,"boot":"01dd7d7682335cc0","generation":4503599627370497,"at":{"utc_ms":1796515200000,"mono_ns":"42"},"policy_version":3,"body":{"type":"observation","observation":{"at":{"utc_ms":1796515199990,"mono_ns":"41"},"source":"win32k_clipboard","evidence":"observed","kind":{"type":"clipboard_read","caller":{"pid":29116,"created":"134000000000000000"},"owner":null,"sequence":7174,"calls":2}},"app":{"key":"c:\\tools\\x.exe","path":"C:\\Tools\\x.exe","path_class":"other","sha256":"abababababababababababababababababababababababababababababababab","signature":"trusted","signer":{"subject":"Example Corp","trusted":true},"package_family":null,"service":null,"file_version":null},"session":1,"verdict":{"decision":"ask","rule":null,"reason":"mode_default","enforcement":"warn"},"risk":{"score":35,"level":"attention","reasons":[{"code":"no_visible_window","weight":15}],"alternatives":["password_manager"]}},"prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        r#"{"schema":2,"seq":2,"boot":"01dd7d7682335cc0","generation":4503599627370497,"at":{"utc_ms":1796515200000,"mono_ns":"42"},"policy_version":3,"body":{"type":"policy","change":{"type":"rule_added","rule":{"id":7,"subject":{"app":"c:\\tools\\x.exe","sha256":null,"signer":null,"service":null},"capability":"net","decision":"deny","term":{"type":"until","utc_ms":1796515800000},"created_utc_ms":1796515200000,"created_by":{"sid":"S-1-5-21-1-2-3-1001","session":1,"elevated":false},"origin_seq":1,"note":null}}},"prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        r#"{"schema":2,"seq":3,"boot":"01dd7d7682335cc0","generation":4503599627370497,"at":{"utc_ms":1796515200000,"mono_ns":"42"},"policy_version":3,"body":{"type":"service_start","version":"0.1.0","previous_run_closed_cleanly":false,"gap_from_utc_ms":1796515100000},"prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        r#"{"schema":2,"seq":4,"boot":"01dd7d7682335cc0","generation":4503599627370497,"at":{"utc_ms":1796515200000,"mono_ns":"42"},"policy_version":3,"body":{"type":"service_stop","reason":"service.stop_requested"},"prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        r#"{"schema":2,"seq":5,"boot":"01dd7d7682335cc0","generation":4503599627370497,"at":{"utc_ms":1796515200000,"mono_ns":"42"},"policy_version":3,"body":{"type":"checkpoint","records":4,"head":"0000000000000000000000000000000000000000000000000000000000000000"},"prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        r#"{"schema":2,"seq":6,"boot":"01dd7d7682335cc0","generation":4503599627370497,"at":{"utc_ms":1796515200000,"mono_ns":"42"},"policy_version":3,"body":{"type":"observation","observation":{"at":{"utc_ms":1796515199991,"mono_ns":"43"},"source":"win32k_clipboard","evidence":"hypothesis","kind":{"type":"clipboard_write","writer":{"pid":29116,"created":"134000000000000000"},"class":"suspected_rewrite","calls":1,"rewrite":{"judged_by":{"pid":26140,"created":"133999999000000000"},"sequence_before":7174,"sequence_after":7175}}},"app":null,"session":1,"verdict":null,"risk":null},"prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        r#"{"schema":2,"seq":7,"boot":"01dd7d7682335cc0","generation":4503599627370497,"at":{"utc_ms":1796515200000,"mono_ns":"42"},"policy_version":3,"body":{"type":"observation","observation":{"at":{"utc_ms":1796515199992,"mono_ns":"44"},"source":"wfp","evidence":"observed","kind":{"type":"network_attempt","process":null,"image":"\\device\\harddiskvolume4\\tools\\x.exe","direction":null,"protocol":6,"remote_address":null,"remote_port":null,"local_port":null,"blocked":true,"existing_connection":false}},"app":null,"session":null,"verdict":{"decision":"ask","rule":null,"reason":"signer_unknown","enforcement":"restrict_after"},"risk":null},"prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        r#"{"schema":2,"seq":8,"boot":"01dd7d7682335cc0","generation":4503599627370497,"at":{"utc_ms":1796515200000,"mono_ns":"42"},"policy_version":3,"body":{"type":"observation","observation":{"at":{"utc_ms":1796515199993,"mono_ns":"45"},"source":"wts","evidence":"derived","kind":{"type":"session_changed","session":2,"state":"ended","remote":true,"client_address":null}},"app":null,"session":null,"verdict":null,"risk":null},"prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        r#"{"schema":2,"seq":9,"boot":"01dd7d7682335cc0","generation":4503599627370497,"at":{"utc_ms":1796515200000,"mono_ns":"42"},"policy_version":3,"body":{"type":"system_setting_changed","setting":"wfp.net_event_keywords","before":"0x00000000","after":"0x00000020","by":{"sid":"S-1-5-21-1-2-3-1001","session":1,"elevated":true}},"prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        r#"{"schema":2,"seq":10,"boot":"01dd7d7682335cc0","generation":4503599627370497,"at":{"utc_ms":1796515200000,"mono_ns":"42"},"policy_version":3,"body":{"type":"observation","observation":{"at":{"utc_ms":1796515199994,"mono_ns":"46"},"source":"wfp_inbound","evidence":"derived","kind":{"type":"port_scan","remote_address":"fe80::1","scope":"lan","protocols":[6,17],"local_ports":[22,135,139,445],"port_sweep":null,"scanner":{"failed":4,"succeeded":0,"span_ms":1500}}},"app":null,"session":null,"verdict":null,"risk":{"score":60,"level":"suspicious","reasons":[{"code":"net.scan_lan","weight":60}],"alternatives":["device_discovery"]}},"prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        r#"{"schema":2,"seq":11,"boot":"01dd7d7682335cc0","generation":4503599627370497,"at":{"utc_ms":1796515200000,"mono_ns":"42"},"policy_version":3,"body":{"type":"observation","observation":{"at":{"utc_ms":1796515260000,"mono_ns":"47"},"source":"wfp_inbound","evidence":"observed","kind":{"type":"inbound_summary","from_utc_ms":1796515200000,"to_utc_ms":1796515260000,"drops":40,"remotes":2,"lan_drops":0,"internet_drops":40,"scan_prevention_drops":31,"firewall_drops":9,"suppressed_alerts":0}},"app":null,"session":null,"verdict":null,"risk":{"score":0,"level":"info","reasons":[],"alternatives":[]}},"prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
    ];
}
