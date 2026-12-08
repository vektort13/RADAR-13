//! Risk scoring: how much attention one observation deserves.
//!
//! # The wording rule
//!
//! A score answers **"how much attention does this deserve?"**. It never
//! answers "is this malware?". Every weight below is a starting assumption of
//! the project, not a measured probability, and every scored action has
//! ordinary explanations, which is why a [`RiskSummary`] always carries
//! `alternatives`. User-facing text built from a score must therefore say
//! "worth a look" / "unusual", must show the reasons, and must not say
//! "infected", "keylogger caught" or "safe". A low score is not a clean bill
//! of health: it only says that none of the factors below were present.
//!
//! # Algorithm
//!
//! [`assess`] is a pure function of its [`RiskInput`]; it reads no clock and
//! keeps no state.
//!
//! 1. **Scope.** Clipboard reads, clipboard writes of every class except
//!    `synthesized_by_read`, `SetWindowsHookEx` calls, raw-input
//!    registrations, key-state polling and network attempts are scored. A
//!    `synthesized_by_read` write is what Windows does for a reader that
//!    asked for a text format it had to convert; it is not an act of the
//!    program, so it scores nothing: the function returns `None` for it, as
//!    it does for process start, process seen, process exit, session changes,
//!    sensor health changes, coverage gaps and self-tests. Port scans and
//!    inbound summaries are not about a program either; [`assess`] returns
//!    `None` for them and [`assess_inbound`] gives them their fixed summary
//!    (*Findings about inbound traffic* below).
//!
//!    A scored call that is **no use of any capability** (the model's
//!    `ObservationKind::capability` is `None`: a hook of a type that cannot
//!    see keystrokes, a raw-input registration that adds no keyboard — a
//!    removal, a mouse, a gamepad) is scored by its action alone: steps 2,
//!    3, 5, 6 and 10 are skipped. Its only reason is its informational action
//!    row (weight 0), so its score is 0 and its level `info`, whoever made
//!    the call. Such a call learns nothing typed and nothing copied; scoring
//!    the program behind it would rate every user-interface automation
//!    client (a screen reader installs `WH_CALLWNDPROC` hooks into the
//!    threads it watches, hundreds a minute) `attention` for a call that is
//!    information only.
//! 2. **Identity** (exactly one of the first four, plus the Windows bonus),
//!    read from `AppIdentity::signature`:
//!    * `trusted`, with a signer whose chain validated: `signature_trusted`;
//!      if in addition the signer's subject is exactly one of
//!      [`WINDOWS_COMPONENT_SIGNERS`], `signer_microsoft_windows` is added.
//!      The subject is the certificate's common name as Windows displays it;
//!      it is compared as a whole, never searched, so a name that merely
//!      contains or starts with "Microsoft Windows" earns nothing.
//!    * `untrusted`: `signature_untrusted`, and never the Windows bonus,
//!      whatever its subject says.
//!    * `unsigned`: `unsigned`. This is a statement about the file: the check
//!      completed and found no signature.
//!    * `unknown`: `signature_unknown`. This is a statement about the check:
//!      it was not made or it failed (the file could not be read, the
//!      verification service returned an error). Its weight equals that of
//!      `unsigned`, so a program that keeps its image from being read never
//!      scores better than one that is confirmed unsigned, and the two are
//!      never reported under the same code. An identity whose `signature` and
//!      `signer` contradict each other (`trusted` without a trusted signer,
//!      `unsigned` with a signer) is scored as `signature_unknown` as well:
//!      a mitigating factor is given only when both fields agree.
//! 3. **Location**: one factor for the path class, plus at most one file-age
//!    factor (`file_age_under_1_day` for age 0 days, `file_age_under_7_days`
//!    for 1..=6 days, nothing when the age is unknown).
//! 4. **Action**: the factor(s) of the observed call.
//!    * Windows hook: only the hook types for which the model's
//!      `hook::call_sees_keystrokes` holds carry a keyboard weight:
//!      `WH_KEYBOARD_LL`, `WH_JOURNALRECORD`, `WH_KEYBOARD` and
//!      `WH_GETMESSAGE`, and `WH_CBT`, `WH_MSGFILTER`, `WH_SYSMSGFILTER` and
//!      `WH_DEBUG` whose hook module lies outside Windows
//!      (`kbd_hook_message_filter`, weighted like `WH_GETMESSAGE`: both see
//!      key messages of the threads their module is loaded into). A failed
//!      call uses the `_failed` row, which is half
//!      the weight of the successful one. `WH_JOURNALRECORD` sees every input
//!      message of the session and is weighted like `WH_KEYBOARD_LL`;
//!      Microsoft documents journal hooks as unsupported from Windows 11 on,
//!      so the call is expected to fail there (not tested in the lab). Every
//!      other hook call is `windows_hook_other` (0): information only, no
//!      keyboard weight, no window factor, no alternatives, and as no
//!      capability use no identity or location factor either (step 1):
//!      level `info`.
//!    * Raw input: whether a registration *covers keyboards* is the model's
//!      `raw_input::covers_keyboard`. A removal of such a registration is
//!      `raw_input_remove` (0), a registration for another device class is
//!      `raw_input_other_device` (0); neither is a capability use, so the row
//!      is the whole summary (step 1): level `info`. Otherwise the weight depends on
//!      background delivery (the model's `raw_input::in_background`) and on
//!      the provider-reported number of visible windows of the calling
//!      thread. A failed registration is halved like a failed hook.
//!    * Key-state polling: the base weight, plus `key_state_polling_heavy`
//!      when `background_calls >= 1000` ([`HEAVY_POLLING_CALLS`]).
//!    * Clipboard read: one record is one read occasion (the sensor folds the
//!      several requests of one paste into it). The base weight, plus
//!      `clipboard_read_repeated` when
//!      [`HistoryView::same_capability_last_hour`] `>= 3`
//!      ([`REPEATED_READS_PER_HOUR`]), plus `clipboard_read_many_calls` when
//!      the record folds `calls >= 100` requests ([`MANY_READ_CALLS`]): one
//!      paste is a handful of requests, a hundred for the same clipboard
//!      content is a program asking again and again. A read whose reported
//!      owner is the calling process itself is `clipboard_read_own_data` (0)
//!      and gets none of the three. Scoring sees only the two process keys of
//!      the observation; a read of data owned by *another instance* of the
//!      same application is therefore scored as an ordinary `clipboard_read`,
//!      although the dossier, which knows both applications, does not count
//!      it as collection.
//!    * Clipboard write, by the class the sensor gave the call:
//!      `write` is `clipboard_write`; `suspected_rewrite` is
//!      `clipboard_write_suspected_rewrite` (the same weight: it is the write
//!      the call is now presumed to have been; the suspicion itself is the
//!      pattern `clipper_suspect`); `render` is `clipboard_write_render` (0):
//!      the owner supplied data it had promised earlier, part of its earlier
//!      copy and not a new write; `denied` is `clipboard_write_denied` (0):
//!      a job restriction refused the call, information only.
//!    * Network attempt: no action weight; it is scored so that identity,
//!      location and the pattern `first_network_after_collection` apply. An
//!      attempt with `existing_connection` gets the informational
//!      `net_existing_connection_cut` (0): the platform cut a connection that
//!      already existed, which is a consequence of a restriction and not a
//!      new attempt.
//! 5. **Context**: `no_visible_window` is added when
//!    [`ProcessContext::has_visible_window`] is `Some(false)`, the process is
//!    not in session 0, and the action is a clipboard read of foreign data, a
//!    clipboard write of class `write` or `suspected_rewrite`, a hook of a
//!    keystroke-seeing type (successful or failed) or key-state polling.
//!    Unknown visibility adds nothing. In session 0 the factor is replaced by
//!    the informational `session_zero` (0), because no session-0 process has
//!    a window on the user's desktop. Raw-input registrations never get this
//!    factor: their weight already depends on the visible-window count the
//!    provider reported, and the same fact must not be counted twice.
//! 6. **Patterns**: each *kind* of [`Pattern`] present in
//!    [`HistoryView::patterns`] adds its weight once, however many instances
//!    of that kind the slice holds.
//! 7. **Mitigation limit.** Let `P` be the sum of the positive weights, `Q`
//!    the part of `P` that came from patterns, and `N` the sum of the
//!    negative weights. Negative weights may remove
//!    * at most [`MITIGATION_CAP`] = 25 points in total, and
//!    * no points that came from a pattern:
//!
//!    `N' = max(N, -25)`, and when `Q > 0` additionally
//!    `N' = max(N', -(P - Q))`. When either limit bites, a reason
//!    [`MITIGATION_CAP_CODE`] with weight `N' - N` (positive) is appended, so
//!    the reasons always sum to `P + N'`.
//!
//!    Why patterns are exempt: identity and location describe a program
//!    file, a pattern describes a sequence of events. In `clipboard_to_shell`
//!    the reading program is by construction a Microsoft-signed system tool;
//!    letting its signature offset the pattern would hide exactly the case
//!    the pattern exists for (a 30-point pattern would end at 15, Info).
//! 8. **Score** = `clamp(P + N', 0, 100)`.
//! 9. **Level**: `< 30` Info, `30..=59` Attention, `>= 60` Suspicious
//!    ([`level_for`]).
//! 10. **Alternatives**: the benign explanations of the capability the
//!     observation is a use of (the model's `ObservationKind::capability`;
//!     every observation that reaches this step is a use of one, see step 1),
//!     then those of each present pattern kind, without duplicates
//!     ([`ALTERNATIVES`]; every code is explained in [`ALTERNATIVE_TEXTS`]).
//!
//! Guarantees that the tests enforce:
//!
//! * the function is deterministic: equal input, equal output;
//! * adding a positive factor never lowers the score;
//! * `signature_unknown` never weighs less than `unsigned`;
//! * because of step 7, facts that would score `>= 60` without any mitigating
//!   factor can never be brought below 35, hence never to Info, by a trusted
//!   signature or an installation directory;
//! * because of step 7, the score is never below the pattern points `Q`
//!   (capped at 100), so a 30-point pattern is always at least Attention,
//!   whoever signed the program;
//! * the reasons in the summary sum to the unclamped total.
//!
//! # Findings about inbound traffic
//!
//! `PortScan` and `InboundSummary` observations (model v4) are about packets
//! that Windows' own filters dropped, not about a program of this computer:
//! there is no identity, location or context to weigh. [`assess_inbound`]
//! gives them a fixed summary, built by steps 7 to 10 above from at most one
//! row of the group `finding`:
//!
//! 1. `PortScan` with scope `lan`: the reason `net.scan_lan` (+60), score 60,
//!    level `suspicious`. A device on the local network that is refused on
//!    several ports of this computer is unusual and worth a look.
//! 2. `PortScan` with scope `internet`: the reason `net.scan_internet` (0),
//!    score 0, level `info`. Public addresses are scanned around the clock
//!    by research projects, search engines and botnets; such a record is
//!    history, and only a `lan` scan may raise a notification.
//! 3. `InboundSummary`: score 0, level `info`, no reason and no alternative.
//!    It is a count of dropped packets, there is nothing to weigh.
//! 4. Alternatives: those listed for the finding's code in [`ALTERNATIVES`].
//!
//! The level of a scan depends on the scope alone, not on which detector
//! fired or on how many ports it was refused. The findings do not change the score
//! of any application, and no application's score includes them.
//!
//! # Weight table
//!
//! The authoritative table is the constant [`WEIGHTS`]; a unit test fails if
//! the copy below diverges from it. The same table, with the explanations, is
//! part of the machine-readable [`crate::catalog`].
//!
//! | code | weight | group |
//! |---|---|---|
//! | `unsigned` | +20 | identity |
//! | `signature_untrusted` | +25 | identity |
//! | `signature_trusted` | -15 | identity |
//! | `signer_microsoft_windows` | -10 | identity |
//! | `signature_unknown` | +20 | identity |
//! | `temp_path` | +25 | location |
//! | `user_profile_path` | +10 | location |
//! | `program_data_path` | +10 | location |
//! | `other_path` | +5 | location |
//! | `unknown_path` | +5 | location |
//! | `program_files_path` | -5 | location |
//! | `system_path` | -10 | location |
//! | `file_age_under_1_day` | +15 | location |
//! | `file_age_under_7_days` | +8 | location |
//! | `no_visible_window` | +15 | context |
//! | `session_zero` | 0 | context |
//! | `kbd_hook_low_level` | +30 | action |
//! | `kbd_hook_low_level_failed` | +15 | action |
//! | `kbd_hook_journal_record` | +30 | action |
//! | `kbd_hook_journal_record_failed` | +15 | action |
//! | `kbd_hook_keyboard` | +20 | action |
//! | `kbd_hook_keyboard_failed` | +10 | action |
//! | `kbd_hook_getmessage` | +10 | action |
//! | `kbd_hook_getmessage_failed` | +5 | action |
//! | `kbd_hook_message_filter` | +10 | action |
//! | `kbd_hook_message_filter_failed` | +5 | action |
//! | `windows_hook_other` | 0 | action |
//! | `raw_input_sink_hidden` | +30 | action |
//! | `raw_input_sink_hidden_failed` | +15 | action |
//! | `raw_input_sink_visible` | +12 | action |
//! | `raw_input_sink_visible_failed` | +6 | action |
//! | `raw_input_foreground` | +5 | action |
//! | `raw_input_foreground_failed` | +2 | action |
//! | `raw_input_remove` | 0 | action |
//! | `raw_input_other_device` | 0 | action |
//! | `key_state_polling` | +25 | action |
//! | `key_state_polling_heavy` | +10 | action |
//! | `clipboard_read` | +10 | action |
//! | `clipboard_read_repeated` | +10 | action |
//! | `clipboard_read_many_calls` | +10 | action |
//! | `clipboard_read_own_data` | 0 | action |
//! | `clipboard_write` | +5 | action |
//! | `clipboard_write_suspected_rewrite` | +5 | action |
//! | `clipboard_write_render` | 0 | action |
//! | `clipboard_write_denied` | 0 | action |
//! | `net_existing_connection_cut` | 0 | action |
//! | `first_network_after_collection` | +25 | pattern |
//! | `clipboard_to_shell` | +30 | pattern |
//! | `clipper_suspect` | +30 | pattern |
//! | `repeated_background_read` | +10 | pattern |
//! | `net.scan_lan` | +60 | finding |
//! | `net.scan_internet` | 0 | finding |
//!
//! Rows with weight 0 are informational: they appear among the reasons so the
//! interface can say what was seen, and they change nothing. An informational
//! action that is a use of a capability (`clipboard_read_own_data`,
//! `clipboard_write_render`, `clipboard_write_denied`,
//! `net_existing_connection_cut`) is still scored for identity and location,
//! like every scored observation: a score describes the program that acted as
//! much as the act. The informational rows of calls that use no capability
//! (`windows_hook_other`, `raw_input_remove`, `raw_input_other_device`) are
//! the whole summary (step 1).
//! The rows of the group `finding` are used by [`assess_inbound`] only; their
//! codes are written `<capability>.<word>` because they name what was found
//! about network traffic, not a property of a program.
//!
//! # What a score does NOT prove
//!
//! * It does not prove malice, and its absence does not prove innocence.
//! * A signature says who signed a file, not what the process does: signed
//!   programs load foreign code and get compromised. This is why mitigation
//!   is capped.
//! * `signature_unknown` covers "not checked yet" as well as "the check
//!   failed". A caller that scores before the signature check has finished
//!   adds 20 points to every program, Windows components included; the check
//!   belongs before the scoring.
//! * The Windows bonus rests on two certificate names listed from the
//!   author's knowledge of the Windows signing hierarchy; they were not
//!   checked against certificates on a test machine. A missing name can only
//!   withhold a 10-point bonus. A root certificate that an administrator (or
//!   malware with administrator rights) added to the machine store can issue
//!   a "trusted" certificate with any name; the bonus cannot detect that.
//! * `clipboard_read_many_calls` depends on how the sensor folds requests
//!   into one record; its threshold is an assumption, not a measurement of
//!   real programs.
//! * The path class and the file age are supplied by the caller. The score is
//!   only as good as that classification.
//! * The weights have not been calibrated against measured false-alarm rates.

use r13_model::{
    AppIdentity, ClipboardWriteClass, NetScope, ObservationKind, PathClass, RiskLevel, RiskReason, RiskSummary,
    SignatureState,
};
use serde::Serialize;

use crate::classify::{HookClass, RawInputClass, hook_class, raw_input_class};
use crate::dossier::Pattern;

/// Largest number of points that mitigating (negative) weights may remove
/// from one score. Points contributed by patterns are never removed at all.
pub const MITIGATION_CAP: i16 = 25;

/// Code of the reason appended when the mitigation limit (step 7 of the
/// algorithm) reduced the effect of the negative weights. Its weight is
/// computed (the points given back), so it has no row in [`WEIGHTS`].
pub const MITIGATION_CAP_CODE: &str = "mitigation_cap";

/// Explanation of [`MITIGATION_CAP_CODE`] for the interface.
pub const MITIGATION_CAP_EXPLANATION: &str = "Mitigating facts such as a trusted signature may lower a score by at most 25 points and never offset a pattern; the excess was given back.";

/// Scores at or above this value are [`RiskLevel::Attention`].
pub const ATTENTION_THRESHOLD: u8 = 30;

/// Scores at or above this value are [`RiskLevel::Suspicious`].
pub const SUSPICIOUS_THRESHOLD: u8 = 60;

/// `background_calls` at or above this value add `key_state_polling_heavy`.
pub const HEAVY_POLLING_CALLS: u32 = 1000;

/// [`HistoryView::same_capability_last_hour`] at or above this value adds `clipboard_read_repeated`.
pub const REPEATED_READS_PER_HOUR: u32 = 3;

/// `calls` of one clipboard read record at or above this value add
/// `clipboard_read_many_calls`. One paste is a handful of requests (the lab
/// saw two for `OleGetClipboard`, one per requested format otherwise); a
/// program that reads every format of a rich copy stays in the tens. The
/// value is an assumption, not a measurement of real programs.
pub const MANY_READ_CALLS: u32 = 100;

/// Certificate common names, exactly as Windows displays them, of the
/// certificates that sign components of Windows itself. A trusted signature
/// with one of these subjects earns `signer_microsoft_windows`.
///
/// The comparison is exact: Microsoft uses other names that start with
/// "Microsoft Windows" to counter-sign code written by other vendors (for
/// example the hardware compatibility publisher), and those earn nothing.
/// The names are listed from the author's knowledge of the Windows signing
/// hierarchy and were not checked against certificates on a test machine. A
/// missing entry can only withhold a 10-point bonus.
pub const WINDOWS_COMPONENT_SIGNERS: [&str; 2] = ["Microsoft Windows", "Microsoft Windows Publisher"];

/// The part of the scoring a factor belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FactorGroup {
    /// Who signed the file, or that nobody did, or that it is not known.
    Identity,
    /// Where the file is and how old it is.
    Location,
    /// The situation of the process at the time of the action.
    Context,
    /// The observed call itself.
    Action,
    /// A correlation found by [`crate::dossier`].
    Pattern,
    /// A finding about inbound network traffic that is not about a program
    /// ([`assess_inbound`]). Since model v4.
    Finding,
    /// An adjustment made by the scoring rules themselves. No row of
    /// [`WEIGHTS`] has this group; the catalogue uses it for
    /// [`MITIGATION_CAP_CODE`].
    Limit,
}

impl FactorGroup {
    /// Every group, in the order in which their factors are listed.
    pub const ALL: [FactorGroup; 7] = [
        FactorGroup::Identity,
        FactorGroup::Location,
        FactorGroup::Context,
        FactorGroup::Action,
        FactorGroup::Pattern,
        FactorGroup::Finding,
        FactorGroup::Limit,
    ];

    /// Stable code of the group, equal to its JSON form.
    pub const fn code(self) -> &'static str {
        match self {
            FactorGroup::Identity => "identity",
            FactorGroup::Location => "location",
            FactorGroup::Context => "context",
            FactorGroup::Action => "action",
            FactorGroup::Pattern => "pattern",
            FactorGroup::Finding => "finding",
            FactorGroup::Limit => "limit",
        }
    }

    /// English explanation of the group. The interface localises by code.
    pub const fn explanation(self) -> &'static str {
        match self {
            FactorGroup::Identity => {
                "Who signed the program file, that nobody did, or that this could not be established."
            }
            FactorGroup::Location => "Where the program file is and how old it is.",
            FactorGroup::Context => "The situation of the process at the time of the action.",
            FactorGroup::Action => "The observed call itself.",
            FactorGroup::Pattern => {
                "A correlation with the application's earlier behaviour. A hypothesis, never a proven fact."
            }
            FactorGroup::Finding => {
                "A finding about network traffic that reached this computer, not about one of its programs."
            }
            FactorGroup::Limit => "An adjustment made by the scoring rules themselves.",
        }
    }
}

/// One row of [`WEIGHTS`]: a factor, its stable code, its weight and the
/// sentence that explains it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct WeightRow {
    /// The factor this row describes.
    #[serde(skip)]
    pub factor: Factor,
    /// Stable machine-readable code, used as [`RiskReason::code`].
    pub code: &'static str,
    /// Points added to the score; negative for mitigating facts, 0 for informational ones.
    pub weight: i16,
    /// The part of the scoring the factor belongs to.
    pub group: FactorGroup,
    /// English explanation in neutral wording. The interface localises by `code`.
    pub explanation: &'static str,
}

macro_rules! weight_table {
    ($( $variant:ident = $code:literal, $weight:expr, $group:ident, $text:literal; )+) => {
        /// A named contribution to a risk score. Each variant is one row of
        /// [`WEIGHTS`], in the same order; [`Factor::row`] returns it.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum Factor {
            $( #[doc = $text] $variant, )+
        }

        /// The complete weight table: the single place where codes, weights
        /// and explanations are defined. Scoring reads only this table, so
        /// documentation and interface can render "why" from it.
        pub const WEIGHTS: &[WeightRow] = &[
            $( WeightRow {
                factor: Factor::$variant,
                code: $code,
                weight: $weight,
                group: FactorGroup::$group,
                explanation: $text,
            }, )+
        ];
    };
}

weight_table! {
    Unsigned = "unsigned", 20, Identity,
        "The signature check completed: the file carries no embedded signature and no catalog lists it.";
    SignatureUntrusted = "signature_untrusted", 25, Identity,
        "The file is signed, but its certificate chain did not validate to a trusted root.";
    SignatureTrusted = "signature_trusted", -15, Identity,
        "The file is signed and the chain validated to a trusted root. A signature is one input to trust, not trust itself.";
    SignerMicrosoftWindows = "signer_microsoft_windows", -10, Identity,
        "The trusted signature belongs to a Windows component certificate (\"Microsoft Windows\" or \"Microsoft Windows Publisher\").";
    SignatureUnknown = "signature_unknown", 20, Identity,
        "The signature could not be established: it was not checked or the check failed, for example because the file could not be read. Unknown is not the same as unsigned and is not treated as benign.";

    TempPath = "temp_path", 25, Location,
        "The program runs from a temporary directory.";
    UserProfilePath = "user_profile_path", 10, Location,
        "The program runs from a user profile, where files can be replaced without elevation.";
    ProgramDataPath = "program_data_path", 10, Location,
        "The program runs from ProgramData.";
    OtherPath = "other_path", 5, Location,
        "The program runs from a location outside the standard installation directories.";
    UnknownPath = "unknown_path", 5, Location,
        "The location of the program could not be classified.";
    ProgramFilesPath = "program_files_path", -5, Location,
        "The program is installed under Program Files.";
    SystemPath = "system_path", -10, Location,
        "The program is located under the Windows directory.";
    FileAgeUnder1Day = "file_age_under_1_day", 15, Location,
        "The program file is less than one day old.";
    FileAgeUnder7Days = "file_age_under_7_days", 8, Location,
        "The program file is less than seven days old.";

    NoVisibleWindow = "no_visible_window", 15, Context,
        "The process had no visible window when it used the clipboard or the keyboard.";
    SessionZero = "session_zero", 0, Context,
        "The process runs in session 0, where no program has a window on the user's desktop; window visibility was not evaluated.";

    KbdHookLowLevel = "kbd_hook_low_level", 30, Action,
        "Installed a low-level keyboard hook (WH_KEYBOARD_LL), which receives every keystroke of the session.";
    KbdHookLowLevelFailed = "kbd_hook_low_level_failed", 30 / 2, Action,
        "Tried to install a low-level keyboard hook (WH_KEYBOARD_LL); the call failed.";
    KbdHookJournalRecord = "kbd_hook_journal_record", 30, Action,
        "Installed a journal record hook (WH_JOURNALRECORD), which receives every input message of the session.";
    KbdHookJournalRecordFailed = "kbd_hook_journal_record_failed", 30 / 2, Action,
        "Tried to install a journal record hook (WH_JOURNALRECORD); the call failed. Windows 11 no longer supports journal hooks.";
    KbdHookKeyboard = "kbd_hook_keyboard", 20, Action,
        "Installed a keyboard hook (WH_KEYBOARD).";
    KbdHookKeyboardFailed = "kbd_hook_keyboard_failed", 20 / 2, Action,
        "Tried to install a keyboard hook (WH_KEYBOARD); the call failed.";
    KbdHookGetMessage = "kbd_hook_getmessage", 10, Action,
        "Installed a message hook (WH_GETMESSAGE), which sees posted messages, keystrokes included.";
    KbdHookGetMessageFailed = "kbd_hook_getmessage_failed", 10 / 2, Action,
        "Tried to install a message hook (WH_GETMESSAGE); the call failed.";
    KbdHookMessageFilter = "kbd_hook_message_filter", 10, Action,
        "Installed a WH_CBT, WH_MSGFILTER, WH_SYSMSGFILTER or WH_DEBUG hook from a module outside Windows: it is handed the key messages of the threads its module is loaded into.";
    KbdHookMessageFilterFailed = "kbd_hook_message_filter_failed", 10 / 2, Action,
        "Tried to install a WH_CBT, WH_MSGFILTER, WH_SYSMSGFILTER or WH_DEBUG hook from a module outside Windows; the call failed.";
    WindowsHookOther = "windows_hook_other", 0, Action,
        "Called SetWindowsHookEx in a way that cannot see keystrokes. Information only.";

    RawInputSinkHidden = "raw_input_sink_hidden", 30, Action,
        "Registered for raw keyboard input delivered in the background (RIDEV_INPUTSINK or RIDEV_EXINPUTSINK) from a thread with no visible window.";
    RawInputSinkHiddenFailed = "raw_input_sink_hidden_failed", 30 / 2, Action,
        "Tried to register for background raw keyboard input from a thread with no visible window; the call failed.";
    RawInputSinkVisible = "raw_input_sink_visible", 12, Action,
        "Registered for raw keyboard input delivered in the background from a thread that has a visible window.";
    RawInputSinkVisibleFailed = "raw_input_sink_visible_failed", 12 / 2, Action,
        "Tried to register for background raw keyboard input from a thread that has a visible window; the call failed.";
    RawInputForeground = "raw_input_foreground", 5, Action,
        "Registered for raw keyboard input delivered only while the program is in the foreground.";
    RawInputForegroundFailed = "raw_input_foreground_failed", 5 / 2, Action,
        "Tried to register for foreground raw keyboard input; the call failed.";
    RawInputRemove = "raw_input_remove", 0, Action,
        "Withdrew a raw keyboard input registration (RIDEV_REMOVE).";
    RawInputOtherDevice = "raw_input_other_device", 0, Action,
        "Registered for raw input from a device class that does not include keyboards.";

    KeyStatePolling = "key_state_polling", 25, Action,
        "Polls key state while in the background.";
    KeyStatePollingHeavy = "key_state_polling_heavy", 10, Action,
        "The provider counted at least 1000 background key-state calls in one report.";

    ClipboardRead = "clipboard_read", 10, Action,
        "Asked for clipboard data. The request has already been made; what was requested and whether data came back is not known.";
    ClipboardReadRepeated = "clipboard_read_repeated", 10, Action,
        "The same application read the clipboard on at least 3 earlier occasions within the last hour.";
    ClipboardReadManyCalls = "clipboard_read_many_calls", 10, Action,
        "Asked for the same clipboard content at least 100 times in one record. One paste is a handful of requests.";
    ClipboardReadOwnData = "clipboard_read_own_data", 0, Action,
        "Read clipboard data that the same process had placed there.";
    ClipboardWrite = "clipboard_write", 5, Action,
        "Put data, or a promise to supply data later, on the clipboard.";
    ClipboardWriteSuspectedRewrite = "clipboard_write_suspected_rewrite", 5, Action,
        "A call first taken for Windows converting a text format for this reader now looks like a write of its own: the clipboard changed afterwards and no other program was seen writing. A hypothesis.";
    ClipboardWriteRender = "clipboard_write_render", 0, Action,
        "Supplied clipboard data it had promised earlier because another program asked for it. Part of its earlier copy, not a new write.";
    ClipboardWriteDenied = "clipboard_write_denied", 0, Action,
        "Tried to write the clipboard; a job restriction refused the call. Information only.";

    NetExistingConnectionCut = "net_existing_connection_cut", 0, Action,
        "A connection that already existed was cut by a restriction installed afterwards. A consequence of the restriction, not a new connection attempt.";

    FirstNetworkAfterCollection = "first_network_after_collection", 25, Pattern,
        "First outbound network attempt after a quiet period, made after the application used the clipboard or the keyboard. A correlation, not proof of what was sent.";
    ClipboardToShell = "clipboard_to_shell", 30, Pattern,
        "A shell or script host read the clipboard shortly after a browser wrote it (the paste-and-run lure pattern).";
    ClipperSuspect = "clipper_suspect", 30, Pattern,
        "The clipboard appears to have been replaced by this application right after it read it, or the application repeatedly wrote the clipboard right after another one did. The content is never seen, so this is a hypothesis.";
    RepeatedBackgroundRead = "repeated_background_read", 10, Pattern,
        "Read the clipboard on at least 5 separate occasions within 10 minutes.";

    ScanLan = "net.scan_lan", 60, Finding,
        "An address on the local network sent packets to several ports of this computer and Windows refused them. Unusual on a home network and worth a look; not proof of an attack.";
    ScanInternet = "net.scan_internet", 0, Finding,
        "An address on the internet sent packets to several ports of this computer and Windows refused them. Public addresses are scanned all the time, so this is kept in the history only.";
}

impl Factor {
    /// The row of [`WEIGHTS`] that defines this factor.
    pub const fn row(self) -> &'static WeightRow {
        // The enum and the table are generated from one list in one order, so
        // the discriminant is always a valid index (a unit test pins this).
        &WEIGHTS[self as usize]
    }

    /// Stable code of this factor.
    pub const fn code(self) -> &'static str {
        self.row().code
    }

    /// Weight of this factor.
    pub const fn weight(self) -> i16 {
        self.row().weight
    }
}

/// Looks a reason code up in [`WEIGHTS`]. Returns `None` for an unknown code
/// and for [`MITIGATION_CAP_CODE`], whose weight is computed.
pub fn explain(code: &str) -> Option<&'static WeightRow> {
    WEIGHTS.iter().find(|row| row.code == code)
}

/// Benign explanations worth considering for one trigger.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct AlternativeRow {
    /// What the explanations apply to: a capability wire name
    /// ([`r13_model::Capability::as_str`], e.g. `kbd.hook`), a pattern code
    /// (e.g. `clipboard_to_shell`) or the code of a finding about inbound
    /// traffic (e.g. `net.scan_lan`).
    pub trigger: &'static str,
    /// Codes of benign explanations; the interface localises them.
    pub codes: &'static [&'static str],
}

/// Benign explanations per scored capability and per pattern. An entry is a
/// reminder of ordinary software that behaves this way, not a finding that
/// the observed program is such software.
pub const ALTERNATIVES: &[AlternativeRow] = &[
    AlternativeRow {
        trigger: "kbd.hook",
        codes: &["hotkey_utility", "accessibility_tool", "game_overlay", "keyboard_layout_switcher"],
    },
    AlternativeRow { trigger: "kbd.raw", codes: &["game", "media_keys_handler"] },
    AlternativeRow { trigger: "kbd.poll", codes: &["game", "hotkey_utility"] },
    AlternativeRow {
        trigger: "clip.read",
        codes: &["clipboard_manager", "password_manager", "remote_desktop_client", "office_app"],
    },
    AlternativeRow { trigger: "clip.write", codes: &["any_copy_action"] },
    AlternativeRow {
        trigger: "first_network_after_collection",
        codes: &["update_check", "cloud_sync", "unrelated_network_activity"],
    },
    AlternativeRow { trigger: "clipboard_to_shell", codes: &["user_pasted_own_command"] },
    AlternativeRow {
        trigger: "clipper_suspect",
        codes: &["clipboard_cleared_by_another_program", "clipboard_manager", "remote_desktop_client"],
    },
    AlternativeRow { trigger: "repeated_background_read", codes: &["clipboard_manager", "remote_desktop_client"] },
    AlternativeRow {
        trigger: "net.scan_lan",
        codes: &["device_discovery", "network_monitoring_tool", "owner_security_scan"],
    },
    AlternativeRow { trigger: "net.scan_internet", codes: &["internet_background_scanning"] },
];

/// Benign explanation codes for a trigger of [`ALTERNATIVES`]; empty for an
/// unknown trigger.
pub fn alternatives_for(trigger: &str) -> &'static [&'static str] {
    ALTERNATIVES.iter().find(|row| row.trigger == trigger).map_or(&[], |row| row.codes)
}

/// The English sentence behind one alternative-explanation code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct AlternativeText {
    /// Stable code, as it appears in [`RiskSummary::alternatives`].
    pub code: &'static str,
    /// English explanation. The interface localises by `code`.
    pub explanation: &'static str,
}

/// Every alternative-explanation code that [`ALTERNATIVES`] uses, each once,
/// with its English sentence (a unit test keeps the two tables in step).
pub const ALTERNATIVE_TEXTS: &[AlternativeText] = &[
    AlternativeText {
        code: "hotkey_utility",
        explanation: "A hotkey or macro utility that waits for key combinations.",
    },
    AlternativeText {
        code: "accessibility_tool",
        explanation: "An accessibility tool such as a screen reader or an on-screen keyboard.",
    },
    AlternativeText { code: "game_overlay", explanation: "A game overlay or launcher that waits for its shortcut." },
    AlternativeText { code: "keyboard_layout_switcher", explanation: "A keyboard layout or input method switcher." },
    AlternativeText {
        code: "game",
        explanation: "A game or another program that reads the keyboard directly for its controls.",
    },
    AlternativeText { code: "media_keys_handler", explanation: "A program that handles media keys." },
    AlternativeText {
        code: "clipboard_manager",
        explanation: "A clipboard manager, which reads every copy and can put earlier entries back.",
    },
    AlternativeText { code: "password_manager", explanation: "A password manager that fills or clears the clipboard." },
    AlternativeText {
        code: "remote_desktop_client",
        explanation: "A remote desktop program that synchronises the clipboard between two computers.",
    },
    AlternativeText {
        code: "office_app",
        explanation: "An office application that looks at the clipboard to offer paste options.",
    },
    AlternativeText { code: "any_copy_action", explanation: "An ordinary copy made in the program by the user." },
    AlternativeText { code: "update_check", explanation: "A periodic update check." },
    AlternativeText { code: "cloud_sync", explanation: "Synchronisation with a cloud service." },
    AlternativeText {
        code: "unrelated_network_activity",
        explanation: "Network activity of the program that has nothing to do with what it read.",
    },
    AlternativeText {
        code: "user_pasted_own_command",
        explanation: "The user copied a command on purpose and pasted it into the shell.",
    },
    AlternativeText {
        code: "clipboard_cleared_by_another_program",
        explanation: "Another program cleared or changed the clipboard; clearing the clipboard is invisible to the sensor.",
    },
    AlternativeText {
        code: "device_discovery",
        explanation: "A printer, media device, game console or another computer looking for services on the local network.",
    },
    AlternativeText {
        code: "network_monitoring_tool",
        explanation: "A network inventory or monitoring tool, for example one the administrator of the network runs.",
    },
    AlternativeText {
        code: "owner_security_scan",
        explanation: "A port or vulnerability scan run on purpose by the owner or administrator of the network.",
    },
    AlternativeText {
        code: "internet_background_scanning",
        explanation: "Research projects, search engines and botnets scan every public address continuously; the scan was not necessarily aimed at this computer.",
    },
];

/// Looks an alternative-explanation code up in [`ALTERNATIVE_TEXTS`].
pub fn explain_alternative(code: &str) -> Option<&'static AlternativeText> {
    ALTERNATIVE_TEXTS.iter().find(|row| row.code == code)
}

/// Facts about the process at the moment of the observation, supplied by the
/// caller. This crate does not query the system.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessContext {
    /// Whether the process owned at least one visible top-level window.
    /// `None` when that could not be determined; unknown adds nothing.
    pub has_visible_window: Option<bool>,
    /// Whole days since the program file was created (or last replaced, at
    /// the caller's choice). `None` when unknown; unknown adds nothing.
    pub file_age_days: Option<u32>,
    /// The process runs in Terminal Services session 0 (services). There the
    /// visible-window factor is not applied.
    pub session_zero: bool,
}

/// What is known about the application's earlier behaviour. Normally built
/// with [`crate::dossier::DossierDelta::history`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistoryView<'a> {
    /// Earlier observations of the same capability by the same application
    /// within the last hour, not counting the one being scored. For clipboard
    /// reads the dossier counts read occasions of foreign data (one record is
    /// one occasion).
    pub same_capability_last_hour: u32,
    /// Patterns that the dossier attached to this observation.
    pub patterns: &'a [Pattern],
}

/// Everything [`assess`] looks at.
#[derive(Clone, Copy, Debug)]
pub struct RiskInput<'a> {
    /// The program behind the observation: the subject process of `kind`, or
    /// for a network attempt without a process the program the filtering
    /// platform named.
    pub app: &'a AppIdentity,
    /// The observed fact.
    pub kind: &'a ObservationKind,
    /// The situation of the process.
    pub context: ProcessContext,
    /// Earlier behaviour of the application.
    pub history: HistoryView<'a>,
}

/// The level that corresponds to a score: `< 30` Info, `30..=59` Attention,
/// `>= 60` Suspicious.
pub const fn level_for(score: u8) -> RiskLevel {
    if score >= SUSPICIOUS_THRESHOLD {
        RiskLevel::Suspicious
    } else if score >= ATTENTION_THRESHOLD {
        RiskLevel::Attention
    } else {
        RiskLevel::Info
    }
}

/// Scores one observation. See the [module documentation](self) for the
/// algorithm, the weights and what the result does not prove.
///
/// Returns `None` for observations that are never scored: a clipboard write
/// of class `synthesized_by_read`, process start, process seen and process
/// exit, session changes, sensor health changes, coverage gaps and
/// self-tests. Control operations performed by the service itself must be
/// reported as `SelfTest`, otherwise they would be scored like any other
/// program's. It also returns `None` for port scans and inbound summaries,
/// which are not about a program: [`assess_inbound`] scores those. A call
/// that uses no capability (a hook that cannot see keystrokes, a raw-input
/// registration that adds no keyboard) gets its informational action row
/// only: score 0, level `info`.
///
/// The function is pure and total: it does not panic on any input and equal
/// inputs give equal results.
pub fn assess(input: &RiskInput<'_>) -> Option<RiskSummary> {
    let mut factors = Vec::with_capacity(12);
    identity_factors(input.app, &mut factors);
    location_factors(input.app.path_class, input.context.file_age_days, &mut factors);
    let program_factors = factors.len();
    let action = action_factors(input.kind, &input.history, &mut factors)?;
    let Some(capability) = input.kind.capability() else {
        // Step 1: an act that uses no capability is scored by its action alone.
        return Some(summarise(factors.get(program_factors..).unwrap_or_default(), Vec::new()));
    };
    if action.window_matters {
        if input.context.session_zero {
            factors.push(Factor::SessionZero);
        } else if input.context.has_visible_window == Some(false) {
            factors.push(Factor::NoVisibleWindow);
        }
    }

    let mut alternatives: Vec<String> = Vec::new();
    add_alternatives(&mut alternatives, alternatives_for(capability.as_str()));
    for factor in PATTERN_FACTORS {
        if input.history.patterns.iter().any(|pattern| pattern_factor(pattern) == factor) {
            factors.push(factor);
            add_alternatives(&mut alternatives, alternatives_for(factor.code()));
        }
    }
    Some(summarise(&factors, alternatives))
}

/// The fixed summary of an observation about inbound traffic that no
/// program of this computer caused: a `PortScan` by its scope, an
/// `InboundSummary` as `info` without reasons. See *Findings about inbound
/// traffic* in the [module documentation](self).
///
/// Returns `None` for every other kind: those are about a program and are
/// scored by [`assess`], or are never scored. Pure and total.
pub fn assess_inbound(kind: &ObservationKind) -> Option<RiskSummary> {
    let factor = match kind {
        ObservationKind::PortScan { scope: NetScope::Lan, .. } => Factor::ScanLan,
        ObservationKind::PortScan { scope: NetScope::Internet, .. } => Factor::ScanInternet,
        ObservationKind::InboundSummary { .. } => {
            return Some(RiskSummary {
                score: 0,
                level: RiskLevel::Info,
                reasons: Vec::new(),
                alternatives: Vec::new(),
            });
        }
        _ => return None,
    };
    let mut alternatives = Vec::new();
    add_alternatives(&mut alternatives, alternatives_for(factor.code()));
    Some(summarise(&[factor], alternatives))
}

/// Pattern factors in the order they are reported.
pub(crate) const PATTERN_FACTORS: [Factor; 4] = [
    Factor::FirstNetworkAfterCollection,
    Factor::ClipboardToShell,
    Factor::ClipperSuspect,
    Factor::RepeatedBackgroundRead,
];

/// The factor that a pattern contributes.
const fn pattern_factor(pattern: &Pattern) -> Factor {
    match pattern {
        Pattern::CollectedThenFirstNetwork { .. } => Factor::FirstNetworkAfterCollection,
        Pattern::ClipboardToShell { .. } => Factor::ClipboardToShell,
        Pattern::ClipperSuspect { .. } => Factor::ClipperSuspect,
        Pattern::RepeatedBackgroundRead { .. } => Factor::RepeatedBackgroundRead,
    }
}

/// Properties of a scored action that later steps need.
struct Action {
    /// Whether `no_visible_window` may be applied on top of this action.
    window_matters: bool,
}

fn identity_factors(app: &AppIdentity, out: &mut Vec<Factor>) {
    let signer_trusted = app.signer.as_ref().map(|signer| signer.trusted);
    match (app.signature, signer_trusted) {
        (SignatureState::Trusted, Some(true)) => {
            out.push(Factor::SignatureTrusted);
            if app.signer.as_ref().is_some_and(|signer| is_windows_component_signer(&signer.subject)) {
                out.push(Factor::SignerMicrosoftWindows);
            }
        }
        (SignatureState::Untrusted, _) => out.push(Factor::SignatureUntrusted),
        (SignatureState::Unsigned, None) => out.push(Factor::Unsigned),
        // Not checked, the check failed, or the two fields contradict each
        // other: nothing is established, and that is never scored as benign
        // nor reported as "unsigned".
        (SignatureState::Unknown, _) | (SignatureState::Trusted, _) | (SignatureState::Unsigned, Some(_)) => {
            out.push(Factor::SignatureUnknown);
        }
    }
}

/// Whether a certificate common name, as Windows displays it, is one of
/// [`WINDOWS_COMPONENT_SIGNERS`]. The whole name must match: the model
/// defines `Signer::subject` as the bare common name, so nothing is parsed
/// out of it, and a name that only contains the text earns nothing.
fn is_windows_component_signer(subject: &str) -> bool {
    WINDOWS_COMPONENT_SIGNERS.contains(&subject)
}

fn location_factors(path_class: PathClass, file_age_days: Option<u32>, out: &mut Vec<Factor>) {
    out.push(match path_class {
        PathClass::Temp => Factor::TempPath,
        PathClass::UserProfile => Factor::UserProfilePath,
        PathClass::ProgramData => Factor::ProgramDataPath,
        PathClass::Other => Factor::OtherPath,
        PathClass::Unknown => Factor::UnknownPath,
        PathClass::ProgramFiles => Factor::ProgramFilesPath,
        PathClass::System => Factor::SystemPath,
    });
    match file_age_days {
        Some(0) => out.push(Factor::FileAgeUnder1Day),
        Some(1..=6) => out.push(Factor::FileAgeUnder7Days),
        Some(_) | None => {}
    }
}

/// Pushes the action factors of `kind`. Returns `None` for kinds that are not scored.
fn action_factors(kind: &ObservationKind, history: &HistoryView<'_>, out: &mut Vec<Factor>) -> Option<Action> {
    // The match is exhaustive on purpose: a new observation kind must be
    // classified here before the crate compiles again.
    match kind {
        ObservationKind::WindowsHook { hook_type, module, succeeded, .. } => {
            let factor = match (hook_class(*hook_type, module.as_deref()), *succeeded) {
                (HookClass::LowLevel, true) => Factor::KbdHookLowLevel,
                (HookClass::LowLevel, false) => Factor::KbdHookLowLevelFailed,
                (HookClass::JournalRecord, true) => Factor::KbdHookJournalRecord,
                (HookClass::JournalRecord, false) => Factor::KbdHookJournalRecordFailed,
                (HookClass::Keyboard, true) => Factor::KbdHookKeyboard,
                (HookClass::Keyboard, false) => Factor::KbdHookKeyboardFailed,
                (HookClass::GetMessage, true) => Factor::KbdHookGetMessage,
                (HookClass::GetMessage, false) => Factor::KbdHookGetMessageFailed,
                (HookClass::MessageFilter, true) => Factor::KbdHookMessageFilter,
                (HookClass::MessageFilter, false) => Factor::KbdHookMessageFilterFailed,
                (HookClass::Other, _) => Factor::WindowsHookOther,
            };
            out.push(factor);
            Some(Action { window_matters: factor != Factor::WindowsHookOther })
        }
        ObservationKind::RawInputRegistration { usage_page, usage, flags, visible_windows, succeeded, .. } => {
            out.push(match (raw_input_class(*usage_page, *usage, *flags, *visible_windows), *succeeded) {
                (RawInputClass::OtherDevice, _) => Factor::RawInputOtherDevice,
                (RawInputClass::Remove, _) => Factor::RawInputRemove,
                (RawInputClass::SinkHidden, true) => Factor::RawInputSinkHidden,
                (RawInputClass::SinkHidden, false) => Factor::RawInputSinkHiddenFailed,
                (RawInputClass::SinkVisible, true) => Factor::RawInputSinkVisible,
                (RawInputClass::SinkVisible, false) => Factor::RawInputSinkVisibleFailed,
                (RawInputClass::Foreground, true) => Factor::RawInputForeground,
                (RawInputClass::Foreground, false) => Factor::RawInputForegroundFailed,
            });
            Some(Action { window_matters: false })
        }
        ObservationKind::KeyStatePolling { background_calls, .. } => {
            out.push(Factor::KeyStatePolling);
            if *background_calls >= HEAVY_POLLING_CALLS {
                out.push(Factor::KeyStatePollingHeavy);
            }
            Some(Action { window_matters: true })
        }
        ObservationKind::ClipboardRead { caller, owner, calls, .. } => {
            let own_data = caller.is_exact() && *owner == Some(*caller);
            if own_data {
                out.push(Factor::ClipboardReadOwnData);
            } else {
                out.push(Factor::ClipboardRead);
                if history.same_capability_last_hour >= REPEATED_READS_PER_HOUR {
                    out.push(Factor::ClipboardReadRepeated);
                }
                if *calls >= MANY_READ_CALLS {
                    out.push(Factor::ClipboardReadManyCalls);
                }
            }
            Some(Action { window_matters: !own_data })
        }
        ObservationKind::ClipboardWrite { class, .. } => {
            let (factor, window_matters) = match class {
                ClipboardWriteClass::Write => (Factor::ClipboardWrite, true),
                ClipboardWriteClass::SuspectedRewrite => (Factor::ClipboardWriteSuspectedRewrite, true),
                ClipboardWriteClass::Render => (Factor::ClipboardWriteRender, false),
                ClipboardWriteClass::Denied => (Factor::ClipboardWriteDenied, false),
                // Windows' own conversion for a reader: not an act of the program.
                ClipboardWriteClass::SynthesizedByRead => return None,
            };
            out.push(factor);
            Some(Action { window_matters })
        }
        ObservationKind::NetworkAttempt { existing_connection, .. } => {
            if *existing_connection {
                out.push(Factor::NetExistingConnectionCut);
            }
            Some(Action { window_matters: false })
        }
        // Not about a program: `assess_inbound` gives these their summary.
        ObservationKind::PortScan { .. } | ObservationKind::InboundSummary { .. } => None,
        ObservationKind::Security { .. }
        | ObservationKind::ProcessStarted { .. }
        | ObservationKind::ProcessSeen { .. }
        | ObservationKind::ProcessExited { .. }
        | ObservationKind::SessionChanged { .. }
        | ObservationKind::SourceStateChanged { .. }
        | ObservationKind::CoverageGap { .. }
        | ObservationKind::SelfTest { .. } => None,
    }
}

fn add_alternatives(out: &mut Vec<String>, codes: &[&str]) {
    for code in codes {
        if !out.iter().any(|existing| existing == code) {
            out.push((*code).to_string());
        }
    }
}

/// Steps 7 to 9 of the algorithm: limit the mitigation, clamp, derive the level.
fn summarise(factors: &[Factor], alternatives: Vec<String>) -> RiskSummary {
    let mut reasons = Vec::with_capacity(factors.len() + 1);
    let mut positive: i32 = 0;
    let mut from_patterns: i32 = 0;
    let mut negative: i32 = 0;
    for factor in factors {
        let row = factor.row();
        let weight = i32::from(row.weight);
        if weight >= 0 {
            positive += weight;
            if row.group == FactorGroup::Pattern {
                from_patterns += weight;
            }
        } else {
            negative += weight;
        }
        reasons.push(RiskReason { code: row.code.to_string(), weight: row.weight });
    }
    // Mitigation removes at most the cap, and nothing that a pattern contributed.
    let mut floor = -i32::from(MITIGATION_CAP);
    if from_patterns > 0 {
        floor = floor.max(from_patterns - positive);
    }
    if negative < floor {
        let given_back = floor - negative;
        reasons.push(RiskReason {
            code: MITIGATION_CAP_CODE.to_string(),
            weight: i16::try_from(given_back).unwrap_or(i16::MAX),
        });
        negative = floor;
    }
    let score = u8::try_from((positive + negative).clamp(0, 100)).unwrap_or(100);
    RiskSummary { score, level: level_for(score), reasons, alternatives }
}

#[cfg(test)]
mod tests;
