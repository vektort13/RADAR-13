//! Structured operating-system security metadata. No file, credential or script contents.

use serde::{Deserialize, Serialize};

use crate::ProcessKey;

/// The security area to which a finding belongs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityFamily {
    /// Antivirus, firewall and audit protection changes.
    Protection,
    /// Services, tasks, registry and WMI startup entries.
    Persistence,
    /// Administrative membership and remote authentication.
    Access,
    /// Kernel drivers.
    Driver,
    /// Access to credential-bearing processes.
    Credentials,
    /// Related process execution.
    Execution,
    /// Recovery interference and destructive file activity.
    Ransomware,
}

/// A reported action, rather than a claim that an application is malicious.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityEventKind {
    /// A protection setting changed.
    ProtectionChanged,
    /// A startup entry was added, removed or changed.
    PersistenceChanged,
    /// Membership of a privileged local group changed.
    AdminGroupChanged,
    /// Remote authentication succeeded.
    RemoteLogon,
    /// An audit log was cleared.
    LogCleared,
    /// A kernel driver appeared or was loaded.
    DriverLoaded,
    /// A process was granted access to another process.
    ProcessAccess,
    /// A process launch has relevant execution metadata.
    ProcessLaunch,
    /// Recovery interference was observed or requested (see `Requested`).
    RecoveryChanged,
    /// A group of file mutations was observed.
    FileMutation,
    /// A product-owned control file changed unexpectedly.
    CanaryChanged,
    /// A telemetry source reported process image tampering.
    ProcessTampering,
}

impl SecurityEventKind {
    /// The fixed family of this action.
    pub const fn family(self) -> SecurityFamily {
        match self {
            Self::ProtectionChanged | Self::LogCleared => SecurityFamily::Protection,
            Self::PersistenceChanged => SecurityFamily::Persistence,
            Self::AdminGroupChanged | Self::RemoteLogon => SecurityFamily::Access,
            Self::DriverLoaded => SecurityFamily::Driver,
            Self::ProcessAccess => SecurityFamily::Credentials,
            Self::ProcessLaunch | Self::ProcessTampering => SecurityFamily::Execution,
            Self::RecoveryChanged | Self::FileMutation | Self::CanaryChanged => SecurityFamily::Ransomware,
        }
    }
}

/// How the metadata was obtained; sampled observations retain their sampling origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityOrigin {
    /// A structured Windows event log record.
    EventLog,
    /// Comparison of registry snapshots.
    RegistrySnapshot,
    /// Comparison of service manager snapshots.
    ServiceSnapshot,
    /// Comparison of scheduled task snapshots.
    TaskSnapshot,
    /// Comparison of WMI subscription snapshots.
    WmiSnapshot,
    /// A sample of existing process handles, not a complete access trace.
    HandleSample,
    /// Directory change notifications; actor can be unknown.
    FileWatch,
    /// Process creation telemetry.
    ProcessTelemetry,
    /// Comparison of registered driver snapshots.
    DriverSnapshot,
}

/// Bounded categorical facts used by the deterministic detector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityFlag {
    /// A feature was disabled.
    Disabled,
    /// A feature was enabled.
    Enabled,
    /// An entry was added.
    Added,
    /// An entry was removed.
    Removed,
    /// An existing entry changed.
    Updated,
    /// An exclusion or setting has broad scope.
    BroadScope,
    /// The target is in a user-writable location.
    UserWritable,
    /// The target file is recently created or changed.
    RecentFile,
    /// The target has no signature.
    Unsigned,
    /// Signature validation rejected the target.
    Untrusted,
    /// The action requests elevated privileges.
    Elevated,
    /// The action runs as the system account.
    SystemAccount,
    /// The creating application is a browser.
    BrowserParent,
    /// The creating application handles documents or mail.
    DocumentParent,
    /// The launched program is a script interpreter.
    ScriptHost,
    /// Encoded command arguments were observed without retaining their contents.
    Encoded,
    /// Arguments request retrieving a payload.
    DownloadsPayload,
    /// Arguments request executing a payload.
    ExecutesPayload,
    /// Startup registration is involved.
    Autorun,
    /// The exact driver version matches a trusted vulnerable-driver indicator.
    KnownVulnerable,
    /// The granted access includes sensitive process rights.
    DangerousAccess,
    /// The target is LSASS, established by process identity.
    LsassTarget,
    /// An account was recently created.
    NewAccount,
    /// The successful authentication follows failed attempts.
    FailedLogons,
    /// The remote address is outside private/local ranges.
    ExternalAddress,
    /// Read access.
    Read,
    /// Write access.
    Write,
    /// Rename operation.
    Rename,
    /// Delete operation.
    Delete,
    /// Distinct directories were affected.
    MultipleDirectories,
    /// Renames changed file extensions.
    ExtensionChanged,
    /// A bounded aggregator observed unusually many distinct mutations.
    HighVolume,
    /// Windows refused the reported action.
    Denied,
    /// Initial state, not a newly observed change.
    Baseline,
    /// A narrowly established maintenance context.
    ApprovedContext,
    /// An operation was requested; success has not been established.
    Requested,
    /// The same account recently received privileged group membership.
    PrivilegeGranted,
}

/// Metadata for a security action. Strings are capped before journaling.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityEvent {
    /// Area of security, fixed by `kind`.
    pub family: SecurityFamily,
    /// Reported action.
    pub kind: SecurityEventKind,
    /// Actor instance if established; never a guessed owner of a file change.
    pub process: Option<ProcessKey>,
    /// Setting, entry, target process, file or directory involved.
    pub object: String,
    /// Previous metadata value, if available.
    pub before: Option<String>,
    /// New metadata value, if available.
    pub after: Option<String>,
    /// Related executable path, when reported.
    pub related_image: Option<String>,
    /// Acting account SID, when reported.
    pub user_sid: Option<String>,
    /// Account receiving membership or authenticating, when reported separately.
    #[serde(default)]
    pub target_user_sid: Option<String>,
    /// Mechanism that supplied the fact.
    pub origin: SecurityOrigin,
    /// Windows event identifier, if this came from a log.
    pub event_id: Option<u32>,
    /// Event log record identifier in decimal, avoiding JavaScript number rounding.
    pub record_id: Option<String>,
    /// Categorical evidence; deduplicated and bounded.
    pub flags: Vec<SecurityFlag>,
    /// Aggregated distinct operations, or one for a single action.
    pub count: u32,
    /// Source-reported UTC time, retained separately from delivery time.
    #[serde(default)]
    pub reported_utc_ms: Option<i64>,
    /// Service-assigned incident key, scoped to this service generation.
    #[serde(default)]
    pub incident_id: Option<String>,
    /// Number of related actions reported in the incident.
    #[serde(default = "one")]
    pub incident_count: u32,
    /// This action raised the incident to a higher attention level.
    #[serde(default)]
    pub incident_escalated: bool,
    /// Service presentation gate: first suspicious action or an escalation.
    #[serde(default)]
    pub notify: bool,
}

impl SecurityEvent {
    /// A single action without inferred attributes.
    pub fn new(kind: SecurityEventKind, object: impl Into<String>, origin: SecurityOrigin) -> Self {
        Self {
            family: kind.family(),
            kind,
            process: None,
            object: object.into(),
            before: None,
            after: None,
            related_image: None,
            user_sid: None,
            target_user_sid: None,
            origin,
            event_id: None,
            record_id: None,
            flags: Vec::new(),
            count: 1,
            reported_utc_ms: None,
            incident_id: None,
            incident_count: 1,
            incident_escalated: false,
            notify: false,
        }
    }

    /// Whether this action carries a fact.
    pub fn has(&self, flag: SecurityFlag) -> bool {
        self.flags.contains(&flag)
    }

    /// Normalize family and cap untrusted metadata at the service boundary.
    pub fn bound(&mut self) {
        fn cap(s: &mut String) {
            if s.len() > 2048 {
                let mut end = 2048;
                while !s.is_char_boundary(end) {
                    end -= 1;
                }
                s.truncate(end);
            }
        }
        self.family = self.kind.family();
        self.count = self.count.max(1);
        self.incident_count = self.incident_count.max(1);
        cap(&mut self.object);
        for value in [
            &mut self.before,
            &mut self.after,
            &mut self.related_image,
            &mut self.user_sid,
            &mut self.target_user_sid,
            &mut self.record_id,
        ]
        .into_iter()
        .flatten()
        {
            cap(value);
        }
        self.flags.truncate(32);
        let mut unique = Vec::with_capacity(self.flags.len());
        for flag in self.flags.drain(..) {
            if !unique.contains(&flag) {
                unique.push(flag);
            }
        }
        self.flags = unique;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_boundary_preserves_unicode_and_normalizes_untrusted_metadata() {
        let mut e = SecurityEvent::new(SecurityEventKind::ProcessLaunch, "😀".repeat(1025), SecurityOrigin::EventLog);
        e.family = SecurityFamily::Driver;
        e.target_user_sid = Some("ж".repeat(2048));
        e.flags = vec![SecurityFlag::Encoded; 40];
        e.count = 0;
        e.bound();
        assert_eq!(e.family, SecurityFamily::Execution);
        assert_eq!(e.object.len(), 2048);
        assert_eq!(e.target_user_sid.unwrap().len(), 2048);
        assert_eq!(e.flags, vec![SecurityFlag::Encoded]);
        assert_eq!(e.count, 1);
        assert!(serde_json::to_string(&e.object).is_ok());
    }
}

const fn one() -> u32 {
    1
}

/// Availability or enabled state of a concrete operating-system safeguard.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityCheckState {
    /// Confirmed enabled by its authoritative status source.
    Enabled,
    /// Confirmed disabled.
    Disabled,
    /// Could not establish the current state.
    Unknown,
    /// Not applicable to this Windows configuration.
    NotApplicable,
}

/// One concise safeguard status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityCheck {
    /// Stable localized check identifier.
    pub id: String,
    /// Confirmed state or explicit uncertainty.
    pub state: SecurityCheckState,
    /// Short metadata value, if useful.
    pub value: Option<String>,
    /// Stable reason for unavailable/not-applicable state.
    pub reason: Option<String>,
}

/// Most recent read-only inspection of operating-system safeguards.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityStatus {
    /// UTC milliseconds of the completed inspection.
    pub updated_utc_ms: i64,
    /// Concrete safeguard states; an empty list means not inspected yet.
    pub checks: Vec<SecurityCheck>,
}

impl SecurityStatus {
    /// Whether no inspection has been reported yet.
    pub fn is_empty(&self) -> bool {
        self.updated_utc_ms == 0 && self.checks.is_empty()
    }
    /// Cap metadata supplied by status readers at the service boundary.
    pub fn bound(&mut self) {
        fn cap(value: &mut String, limit: usize) {
            let mut end = value.len().min(limit);
            while !value.is_char_boundary(end) {
                end -= 1;
            }
            value.truncate(end);
        }
        self.checks.truncate(32);
        for check in &mut self.checks {
            cap(&mut check.id, 96);
            for value in [&mut check.value, &mut check.reason].into_iter().flatten() {
                cap(value, 512);
            }
        }
    }
}
