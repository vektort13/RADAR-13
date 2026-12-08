//! HOST BRIDGE v1: the envelopes between this host and the interface page.
//!
//! The page side of the contract is the header comment of
//! `ui/js/transport/bridge.js` (sections 3 to 5). This module is the host
//! side and the specification of what the host sends and how it refuses:
//! where the two differ, the page follows this module. It is pure: no
//! WebView2, no pipe, no clock.
//!
//! # Host to page ([`HostEnvelope`])
//!
//! One JSON object per message, posted with `PostWebMessageAsJson`:
//!
//! | `t` | fields |
//! |---|---|
//! | `hello` | `host_version`, `locale` (`"ru"`, `"en"` or `null`), `dev_mode`, `capture_excluded`, `sound_enabled` |
//! | `link` | `state` ([`LinkState`]), `detail` (string or `null`, at most [`MAX_DETAIL_CHARS`]) |
//! | `fresh` | `fresh`, `reason` (a [`LinkFreshness`] word), `age_ms` (number or `null`) |
//! | `msg` | `message`: one `r13_model::ServerMessage` exactly as the model serialises it |
//!
//! * `link.detail`: for `protocol_mismatch` diagnostic text naming the two
//!   protocol versions (`service 2, interface 1`); for every other state a
//!   reason code of `r13_model::reason` (`pipe.*`, `link.*`), three of them
//!   with a suffix (`crate::link::failure`, "Detail codes").
//! * `fresh.reason`: the six words of [`LinkFreshness`]; the rustdoc of each
//!   word in `r13_model::link` is its definition, and page texts say exactly
//!   that. `fresh` is `true` exactly with `ok`.
//! * `msg.message`: relayed as the service sent it (after the host's
//!   checks), except that the `request` of a reply is the page's own id. New
//!   fields of the model reach the page as they are: `Prompt.withheld`
//!   (choices shown disabled with their reason code), `Rules.more` (another
//!   page follows: ask again with `after` = the last id), `Apps.total` (how
//!   many applications exist; `apps` may be fewer). A `prompt` whose `seq` is
//!   already open replaces it; no `prompt_closed` comes for the replaced one.
//!
//! # Page to host ([`parse_page_message`])
//!
//! The text WebView2 hands over (`WebMessageAsJson`) is checked in this
//! order; the first failing step decides:
//!
//! 1. At most [`MAX_WEB_MESSAGE_BYTES`] (1 MiB, the limit the bridge
//!    specification names) → otherwise [`Ignored::TooLarge`].
//! 2. Exactly one JSON value (`serde_json`, recursion limit 128) → otherwise
//!    [`Ignored::NotJson`].
//! 3. An object with a string `t` → otherwise [`Ignored::NotAnEnvelope`].
//! 4. By `t`:
//!    * `ready`: `ui_version` is a string of 1..=[`MAX_UI_VERSION_CHARS`]
//!      characters → [`PageEnvelope::Ready`]; otherwise [`Ignored::Malformed`].
//!    * `send`: see below; the outcome is [`PageEnvelope::Send`] or
//!      [`PageEnvelope::Refused`].
//!    * `ui`: `action` is `open_docs` (value `null` or a page id that passes
//!      [`is_docs_page_id`]), `open_website` (one of the three [`Website`]
//!      ids; never a URL), `set_locale` (value `"ru"` or `"en"`) or
//!      `set_sound` (boolean), `preview_sound` (null), or
//!      `hide_window` → [`PageEnvelope::Ui`]; a known action with a bad value
//!      is [`Ignored::Malformed`], an unknown action [`Ignored::UnknownAction`].
//!    * anything else → [`Ignored::UnknownType`]. Unknown kinds are ignored,
//!      never an error: that is how v1 stays extensible.
//!
//! A `send` is checked like this, again first failure decides:
//!
//! 1. `message` must be an object, else refused (`bad_frame`).
//! 2. `request` is read for the answer: the refusal echoes it when it is an
//!    integer in `0..=2^53-1`, else `null`.
//! 3. `type` `hello` or `get_status` → refused (`bad_frame`, "host-owned"):
//!    the host owns the handshake and every challenge. A page that could
//!    choose a challenge could make an old answer look fresh.
//! 4. `request` must be an integer in `1..=`[`MAX_PAGE_REQUEST`] (2^31-1, the
//!    range the bridge gives the page) → else refused (`bad_frame`).
//! 5. The object is serialised again and decoded with
//!    `r13_policy::decode_client_message`, the decoder the service itself
//!    uses: unknown fields at the levels the model closes, arrays anywhere and
//!    every other shape are refused (`bad_frame`).
//! 6. The decoded message is not `Hello` / `GetStatus` (checked again on the
//!    typed value) → [`PageEnvelope::Send`].
//!
//! A refusal is answered at once with `{"t":"msg","message":{"type":"error",
//! "request":…,"error":{"code":…,"message":…}}}` to the page that sent it
//! ([`refusal_message`]), so the page does not wait for its timeout.
//!
//! # Refusals by the host
//!
//! The host answers a `send` itself with one of two `IpcErrorCode` words;
//! every other code in an `error` the page receives comes from the service.
//!
//! | code | when | what the page does |
//! |---|---|---|
//! | `bad_frame` | the `send` failed a check above: not an object, a request id outside `1..=2^31-1`, a host-owned type (`hello`, `get_status`, refused whatever the state of the link), not a valid `ClientMessage` | a fault of the page: the same message will be refused again |
//! | `unavailable` | the message is valid but the host cannot deliver it or get its answer now: (1) the link is not `connected` (no service, not yet verified, between connections) or the host runs without a link ([`NOT_CONNECTED`]); (2) the host's queue to the pipe worker is full (1024 items) or the worker has ended ([`BUSY_TEXT`]); (3) 256 page requests are already in flight (`TOO_MANY_REQUESTS_TEXT` of `crate::link::session`); (4) the connection ended before the reply came (`LINK_LOST_TEXT` there) | the request was not answered; asking again later may succeed. The `message` text is diagnostic only |
//!
//! In case 4 the request may already have reached the service and been
//! carried out: `unavailable` says that no answer came, not that nothing
//! happened. After the next `Welcome` the service sends every prompt that is
//! still open again, so a decision that was taken shows up as a prompt that
//! does not come back. The service itself never answers `unavailable`
//! (`r13_model::IpcErrorCode::Unavailable`), and the host never answers
//! `internal` or any code other than these two.
//!
//! # What this does not prove
//!
//! A message that passes is well formed, nothing more. The page is not
//! trusted with anything the host owns (see the crate documentation): it can
//! ask the service only what any program of the user could ask, and the
//! service checks every decision against what it issued.

use r13_journal::LinkSummary;
use r13_model::{ClientMessage, IpcError, IpcErrorCode, LinkFreshness, ServerMessage, wire::MAX_SAFE_JSON_INT};
use serde::Serialize;
use serde_json::Value;

use crate::settings::Locale;

/// Largest web message accepted from the page (the bridge's limit).
pub const MAX_WEB_MESSAGE_BYTES: usize = 1 << 20;

/// Longest `ui_version` accepted in a `ready` envelope, in characters.
pub const MAX_UI_VERSION_CHARS: usize = 64;

/// Largest request id a page may use: 2^31-1 (bridge section 5).
pub const MAX_PAGE_REQUEST: u64 = (1 << 31) - 1;

/// Longest `detail` of a `link` envelope, in characters. The page accepts 512.
pub const MAX_DETAIL_CHARS: usize = 256;

/// Longest documentation page id, in bytes.
pub const MAX_DOCS_PAGE_ID: usize = 128;

/// The state of the pipe connection as the page sees it (bridge section 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkState {
    /// The host is opening the pipe or waiting for `Welcome`.
    Connecting,
    /// Pipe open, server identity verified, `Welcome` with this protocol and
    /// the echoed challenge accepted. Only in this state are `msg` envelopes sent.
    Connected,
    /// The pipe does not exist (or cannot be opened); the host keeps retrying.
    NoService,
    /// Something answered that is not the service, or an answer failed a check.
    UntrustedService,
    /// The service speaks another protocol version.
    ProtocolMismatch,
    /// The connection was established and then broke.
    Lost,
}

impl LinkState {
    /// The wire word, identical to the serde form.
    pub const fn as_str(self) -> &'static str {
        match self {
            LinkState::Connecting => "connecting",
            LinkState::Connected => "connected",
            LinkState::NoService => "no_service",
            LinkState::UntrustedService => "untrusted_service",
            LinkState::ProtocolMismatch => "protocol_mismatch",
            LinkState::Lost => "lost",
        }
    }
}

/// One `link` envelope's content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkUpdate {
    pub state: LinkState,
    /// A stable code or short diagnostic text; cut to [`MAX_DETAIL_CHARS`] on encoding.
    pub detail: Option<String>,
}

impl LinkUpdate {
    pub fn new(state: LinkState, detail: Option<&str>) -> Self {
        Self { state, detail: detail.map(str::to_string) }
    }
}

/// What `hello` says about the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelloInfo {
    pub host_version: &'static str,
    pub locale: Option<Locale>,
    pub dev_mode: bool,
    pub capture_excluded: bool,
    pub sound_enabled: bool,
}

/// A host-to-page envelope.
#[derive(Debug, Serialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum HostEnvelope<'a> {
    Hello { host_version: &'a str, locale: Option<Locale>, dev_mode: bool, capture_excluded: bool, sound_enabled: bool },
    Link { state: LinkState, detail: Option<&'a str> },
    Fresh { fresh: bool, reason: LinkFreshness, age_ms: Option<u64> },
    Msg { message: &'a ServerMessage },
}

impl HostEnvelope<'_> {
    /// The envelope as JSON text. `None` only if serialisation fails, which
    /// the types make impossible in practice; the caller then posts nothing.
    pub fn to_json(&self) -> Option<String> {
        serde_json::to_string(self).ok()
    }
}

/// `hello` as JSON.
pub fn hello_json(info: &HelloInfo) -> Option<String> {
    HostEnvelope::Hello {
        host_version: info.host_version,
        locale: info.locale,
        dev_mode: info.dev_mode,
        capture_excluded: info.capture_excluded,
        sound_enabled: info.sound_enabled,
    }
    .to_json()
}

/// `link` as JSON, with the detail cut to [`MAX_DETAIL_CHARS`] characters
/// and control characters replaced by spaces.
pub fn link_json(update: &LinkUpdate) -> Option<String> {
    let detail = update.detail.as_deref().map(bounded_detail);
    HostEnvelope::Link { state: update.state, detail: detail.as_deref() }.to_json()
}

/// `fresh` as JSON. `fresh` is taken from the summary, which guarantees
/// `fresh == (reason == ok)`; `age_ms` is capped at 2^53-1 by the summary.
pub fn fresh_json(summary: &LinkSummary) -> Option<String> {
    HostEnvelope::Fresh { fresh: summary.fresh, reason: summary.reason, age_ms: summary.age_ms }.to_json()
}

/// `msg` as JSON.
pub fn msg_json(message: &ServerMessage) -> Option<String> {
    HostEnvelope::Msg { message }.to_json()
}

/// Cuts diagnostic text to [`MAX_DETAIL_CHARS`] characters (plus `...`) and
/// replaces control characters, so it cannot break a line or a log.
pub fn bounded_detail(text: &str) -> String {
    let mut out = String::new();
    for (index, ch) in text.chars().enumerate() {
        if index == MAX_DETAIL_CHARS {
            out.push_str("...");
            break;
        }
        out.push(if ch.is_control() { ' ' } else { ch });
    }
    out
}

/// A developer website that the host may open in the default browser.
/// The page chooses an id; the host supplies the complete HTTPS URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Website {
    AntiBot,
    Antidetect,
    DetectExpert,
}

impl Website {
    pub fn parse(id: &str) -> Option<Self> {
        match id {
            "anti.bot" => Some(Self::AntiBot),
            "antidetect.com" => Some(Self::Antidetect),
            "detect.expert" => Some(Self::DetectExpert),
            _ => None,
        }
    }

    pub const fn url(self) -> &'static str {
        match self {
            Self::AntiBot => "https://anti.bot/",
            Self::Antidetect => "https://antidetect.com/",
            Self::DetectExpert => "https://detect.expert/",
        }
    }
}

/// A window-level request of the page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UiAction {
    /// Open the local documentation, optionally at a page id ([`is_docs_page_id`]).
    OpenDocs(Option<String>),
    /// Open a fixed developer website in the default browser.
    OpenWebsite(Website),
    /// Open the fixed Windows Security settings page.
    OpenWindowsSecurity,
    /// Silence notifications for the exact verified actor of a cached record.
    MuteSecurity(u64),
    /// Remove one host-owned notification exception.
    UnmuteSecurity(String),
    /// Remember the interface language.
    SetLocale(Locale),
    /// Remember whether threat alerts make a sound; muting stops playback.
    SetSound(bool),
    /// Play the fixed embedded alert once, when sound is enabled.
    PreviewSound,
    /// Hide this window (the main window goes to the notification area).
    HideWindow,
}

/// A `send` the host refuses, and how it answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The page's request id, echoed when it could be read.
    pub request: Option<u64>,
    pub code: IpcErrorCode,
    pub message: String,
}

impl Refusal {
    fn bad_frame(request: Option<u64>, message: impl Into<String>) -> Self {
        Self { request, code: IpcErrorCode::BadFrame, message: message.into() }
    }

    /// A refusal because the host has no link to the service (`unavailable`,
    /// [`NOT_CONNECTED`]).
    pub fn not_connected(request: u64) -> Self {
        Self { request: Some(request), code: IpcErrorCode::Unavailable, message: NOT_CONNECTED.to_string() }
    }

    /// A refusal because the host's queue to the pipe worker is full or the
    /// worker has ended (`unavailable`, [`BUSY_TEXT`]).
    pub fn busy(request: u64) -> Self {
        Self { request: Some(request), code: IpcErrorCode::Unavailable, message: BUSY_TEXT.to_string() }
    }

    /// The `error` message that answers this refusal.
    pub fn to_message(&self) -> ServerMessage {
        refusal_message(self.request, self.code, &self.message)
    }
}

/// Text of the `unavailable` refusal sent while the link is not connected.
pub const NOT_CONNECTED: &str = "the service link is not connected";

/// Text of the `unavailable` refusal sent when the host's queue to the pipe
/// worker is full.
pub const BUSY_TEXT: &str = "the host is busy; try again";

/// Text of the `bad_frame` refusal of a host-owned message type that passed
/// the type check by name (it is checked again on the decoded value).
pub const HOST_OWNED_TEXT: &str = "the message type is owned by the host";

/// The `error` server message the host answers a refused request with.
pub fn refusal_message(request: Option<u64>, code: IpcErrorCode, message: &str) -> ServerMessage {
    ServerMessage::Error { request, error: IpcError { code, message: bounded_detail(message) } }
}

/// Why a page message was ignored. Counted, never answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ignored {
    TooLarge,
    NotJson,
    NotAnEnvelope,
    UnknownType,
    UnknownAction,
    Malformed,
}

/// A page message after the checks of the module documentation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PageEnvelope {
    Ready {
        ui_version: String,
    },
    /// A client message to relay; `page_request` is the page's id.
    Send {
        page_request: u64,
        message: ClientMessage,
    },
    /// A `send` that is answered at once with an error.
    Refused(Refusal),
    Ui(UiAction),
    Ignored(Ignored),
}

/// Parses one page message; see the [module documentation](self).
pub fn parse_page_message(json: &str) -> PageEnvelope {
    if json.len() > MAX_WEB_MESSAGE_BYTES {
        return PageEnvelope::Ignored(Ignored::TooLarge);
    }
    let Ok(value) = serde_json::from_str::<Value>(json) else {
        return PageEnvelope::Ignored(Ignored::NotJson);
    };
    let Some(object) = value.as_object() else {
        return PageEnvelope::Ignored(Ignored::NotAnEnvelope);
    };
    let Some(kind) = object.get("t").and_then(Value::as_str) else {
        return PageEnvelope::Ignored(Ignored::NotAnEnvelope);
    };
    match kind {
        "ready" => match object.get("ui_version").and_then(Value::as_str) {
            Some(version) if !version.is_empty() && version.chars().count() <= MAX_UI_VERSION_CHARS => {
                PageEnvelope::Ready { ui_version: version.to_string() }
            }
            _ => PageEnvelope::Ignored(Ignored::Malformed),
        },
        "send" => parse_send(object.get("message")),
        "ui" => parse_ui(object.get("action"), object.get("value")),
        _ => PageEnvelope::Ignored(Ignored::UnknownType),
    }
}

/// The message types the host owns and refuses from the page.
pub const HOST_OWNED_TYPES: [&str; 2] = ["hello", "get_status"];

fn parse_send(message: Option<&Value>) -> PageEnvelope {
    let Some(object) = message.and_then(Value::as_object) else {
        return PageEnvelope::Refused(Refusal::bad_frame(None, "send: message is not an object"));
    };
    let echoed = object.get("request").and_then(Value::as_u64).filter(|id| *id <= MAX_SAFE_JSON_INT);
    let kind = object.get("type").and_then(Value::as_str).unwrap_or("");
    if HOST_OWNED_TYPES.contains(&kind) {
        return PageEnvelope::Refused(Refusal::bad_frame(echoed, format!("{kind} is owned by the host")));
    }
    let page_request = match echoed {
        Some(id) if (1..=MAX_PAGE_REQUEST).contains(&id) => id,
        _ => return PageEnvelope::Refused(Refusal::bad_frame(echoed, "request must be an integer in 1..=2^31-1")),
    };
    let Ok(bytes) = serde_json::to_vec(object) else {
        return PageEnvelope::Refused(Refusal::bad_frame(echoed, "message cannot be serialised"));
    };
    match r13_policy::decode_client_message(&bytes) {
        Ok(ClientMessage::Hello { .. } | ClientMessage::GetStatus { .. }) => {
            PageEnvelope::Refused(Refusal::bad_frame(echoed, HOST_OWNED_TEXT))
        }
        Ok(message) => PageEnvelope::Send { page_request, message },
        Err(error) => PageEnvelope::Refused(Refusal::bad_frame(echoed, format!("malformed client message: {error}"))),
    }
}

fn parse_ui(action: Option<&Value>, value: Option<&Value>) -> PageEnvelope {
    let value = value.unwrap_or(&Value::Null);
    match action.and_then(Value::as_str) {
        Some("open_docs") => match value {
            Value::Null => PageEnvelope::Ui(UiAction::OpenDocs(None)),
            Value::String(id) if is_docs_page_id(id) => PageEnvelope::Ui(UiAction::OpenDocs(Some(id.clone()))),
            _ => PageEnvelope::Ignored(Ignored::Malformed),
        },
        Some("open_website") => match value.as_str().and_then(Website::parse) {
            Some(website) => PageEnvelope::Ui(UiAction::OpenWebsite(website)),
            None => PageEnvelope::Ignored(Ignored::Malformed),
        },
        Some("open_windows_security") if value.is_null() => PageEnvelope::Ui(UiAction::OpenWindowsSecurity),
        Some("open_windows_security") => PageEnvelope::Ignored(Ignored::Malformed),
        Some("mute_security") => match value.as_u64().filter(|seq| (1..=MAX_SAFE_JSON_INT).contains(seq)) {
            Some(seq) => PageEnvelope::Ui(UiAction::MuteSecurity(seq)),
            None => PageEnvelope::Ignored(Ignored::Malformed),
        },
        Some("unmute_security") => match value
            .as_str()
            .filter(|key| !key.is_empty() && key.len() <= 4096 && !key.chars().any(char::is_control))
        {
            Some(key) => PageEnvelope::Ui(UiAction::UnmuteSecurity(key.to_owned())),
            None => PageEnvelope::Ignored(Ignored::Malformed),
        },
        Some("set_locale") => match value.as_str().and_then(Locale::parse) {
            Some(locale) => PageEnvelope::Ui(UiAction::SetLocale(locale)),
            None => PageEnvelope::Ignored(Ignored::Malformed),
        },
        Some("set_sound") => match value.as_bool() {
            Some(enabled) => PageEnvelope::Ui(UiAction::SetSound(enabled)),
            None => PageEnvelope::Ignored(Ignored::Malformed),
        },
        Some("preview_sound") if value.is_null() => PageEnvelope::Ui(UiAction::PreviewSound),
        Some("preview_sound") => PageEnvelope::Ignored(Ignored::Malformed),
        Some("hide_window") => PageEnvelope::Ui(UiAction::HideWindow),
        Some(_) => PageEnvelope::Ignored(Ignored::UnknownAction),
        None => PageEnvelope::Ignored(Ignored::Malformed),
    }
}

/// Whether `id` is a documentation page id: `^[a-z0-9/_-]{1,128}$` (the
/// bridge's rule) and, in addition, no empty path segment (no leading or
/// trailing `/`, no `//`). There is no `.` in the alphabet, so `..` cannot
/// occur; the id is never a URL and never a path by itself.
pub fn is_docs_page_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_DOCS_PAGE_ID
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'/' | b'_' | b'-'))
        && id.split('/').all(|segment| !segment.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_model::{Capability, EventFilter};

    fn refused(envelope: PageEnvelope) -> Refusal {
        match envelope {
            PageEnvelope::Refused(refusal) => refusal,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn host_envelopes_have_the_bridge_shape() {
        let hello = hello_json(&HelloInfo {
            host_version: "0.1.0",
            locale: Some(Locale::En),
            dev_mode: true,
            capture_excluded: false,
            sound_enabled: true,
        })
        .unwrap();
        assert_eq!(
            hello,
            r#"{"t":"hello","host_version":"0.1.0","locale":"en","dev_mode":true,"capture_excluded":false,"sound_enabled":true}"#
        );
        let hello = hello_json(&HelloInfo {
            host_version: "0.1.0",
            locale: None,
            dev_mode: false,
            capture_excluded: true,
            sound_enabled: false,
        })
        .unwrap();
        assert!(hello.contains(r#""locale":null"#));
        assert!(hello.contains(r#""sound_enabled":false"#));

        let link = link_json(&LinkUpdate::new(LinkState::UntrustedService, Some("link.replay"))).unwrap();
        assert_eq!(link, r#"{"t":"link","state":"untrusted_service","detail":"link.replay"}"#);
        let link = link_json(&LinkUpdate::new(LinkState::Connecting, None)).unwrap();
        assert_eq!(link, r#"{"t":"link","state":"connecting","detail":null}"#);

        let fresh =
            fresh_json(&LinkSummary { fresh: false, reason: LinkFreshness::StaleHeartbeat, age_ms: Some(5001) })
                .unwrap();
        assert_eq!(fresh, r#"{"t":"fresh","fresh":false,"reason":"stale_heartbeat","age_ms":5001}"#);
        // Every word of the model, in the model's own spelling.
        for word in LinkFreshness::ALL {
            let summary = LinkSummary { fresh: word == LinkFreshness::Ok, reason: word, age_ms: None };
            let value: Value = serde_json::from_str(&fresh_json(&summary).unwrap()).unwrap();
            assert_eq!(value["reason"], word.as_str());
            assert_eq!(value["fresh"], word == LinkFreshness::Ok);
        }

        let msg =
            msg_json(&ServerMessage::PromptClosed { seq: 4, reason: r13_model::PromptClosedReason::Answered }).unwrap();
        assert_eq!(msg, r#"{"t":"msg","message":{"type":"prompt_closed","seq":4,"reason":"answered"}}"#);
    }

    #[test]
    fn every_link_state_word_matches_serde() {
        for state in [
            LinkState::Connecting,
            LinkState::Connected,
            LinkState::NoService,
            LinkState::UntrustedService,
            LinkState::ProtocolMismatch,
            LinkState::Lost,
        ] {
            assert_eq!(serde_json::to_value(state).unwrap(), state.as_str());
        }
    }

    #[test]
    fn detail_is_bounded_and_has_no_control_characters() {
        let long = "x".repeat(MAX_DETAIL_CHARS + 10);
        let json = link_json(&LinkUpdate::new(LinkState::Lost, Some(&long))).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["detail"].as_str().unwrap().chars().count(), MAX_DETAIL_CHARS + 3);
        assert_eq!(bounded_detail("a\nb\u{1b}"), "a b ");
    }

    #[test]
    fn ready_is_parsed_and_bounded() {
        assert_eq!(
            parse_page_message(r#"{"t":"ready","ui_version":"0.1.0"}"#),
            PageEnvelope::Ready { ui_version: "0.1.0".to_string() }
        );
        for bad in [
            r#"{"t":"ready"}"#,
            r#"{"t":"ready","ui_version":""}"#,
            r#"{"t":"ready","ui_version":7}"#,
            &format!(r#"{{"t":"ready","ui_version":"{}"}}"#, "v".repeat(MAX_UI_VERSION_CHARS + 1)),
        ] {
            assert_eq!(parse_page_message(bad), PageEnvelope::Ignored(Ignored::Malformed), "{bad}");
        }
    }

    #[test]
    fn non_envelopes_and_unknown_kinds_are_ignored() {
        assert_eq!(parse_page_message("not json"), PageEnvelope::Ignored(Ignored::NotJson));
        assert_eq!(parse_page_message(r#"{"t":"ready"} x"#), PageEnvelope::Ignored(Ignored::NotJson));
        assert_eq!(parse_page_message("[1,2]"), PageEnvelope::Ignored(Ignored::NotAnEnvelope));
        assert_eq!(parse_page_message(r#""ready""#), PageEnvelope::Ignored(Ignored::NotAnEnvelope));
        assert_eq!(parse_page_message(r#"{"x":1}"#), PageEnvelope::Ignored(Ignored::NotAnEnvelope));
        assert_eq!(parse_page_message(r#"{"t":5}"#), PageEnvelope::Ignored(Ignored::NotAnEnvelope));
        assert_eq!(parse_page_message(r#"{"t":"launch","cmd":"calc"}"#), PageEnvelope::Ignored(Ignored::UnknownType));
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        assert_eq!(parse_page_message(&deep), PageEnvelope::Ignored(Ignored::NotJson), "deep nesting is refused");
    }

    #[test]
    fn oversized_messages_are_ignored_before_parsing() {
        let big = format!(r#"{{"t":"ready","ui_version":"{}"}}"#, "x".repeat(MAX_WEB_MESSAGE_BYTES));
        assert_eq!(parse_page_message(&big), PageEnvelope::Ignored(Ignored::TooLarge));
    }

    #[test]
    fn a_valid_send_is_relayed_as_a_typed_message() {
        let json = r#"{"t":"send","message":{"type":"get_events","request":7,"before_seq":null,"limit":50,"filter":{"capability":"clip.read","app":null,"min_level":null}}}"#;
        assert_eq!(
            parse_page_message(json),
            PageEnvelope::Send {
                page_request: 7,
                message: ClientMessage::GetEvents {
                    request: 7,
                    before_seq: None,
                    limit: 50,
                    filter: EventFilter { capability: Some(Capability::ClipRead), ..Default::default() },
                },
            }
        );
        assert!(matches!(
            parse_page_message(r#"{"t":"send","message":{"type":"get_apps","request":2147483647}}"#),
            PageEnvelope::Send { page_request: 2_147_483_647, .. }
        ));
    }

    #[test]
    fn host_owned_messages_are_refused_from_the_page() {
        let refusal =
            refused(parse_page_message(r#"{"t":"send","message":{"type":"hello","protocol":1,"challenge":"abc"}}"#));
        assert_eq!(refusal.code, IpcErrorCode::BadFrame);
        assert_eq!(refusal.request, None);
        let refusal = refused(parse_page_message(
            r#"{"t":"send","message":{"type":"get_status","request":3,"challenge":"chosen-by-page"}}"#,
        ));
        assert_eq!(refusal.request, Some(3));
        assert!(refusal.message.contains("owned by the host"));
        // The refusal answers with an error message for that request.
        let json = msg_json(&refusal.to_message()).unwrap();
        assert_eq!(
            json,
            r#"{"t":"msg","message":{"type":"error","request":3,"error":{"code":"bad_frame","message":"get_status is owned by the host"}}}"#
        );
    }

    #[test]
    fn malformed_client_messages_are_refused_with_bad_frame() {
        let cases: &[(&str, Option<u64>)] = &[
            // Not an object.
            (r#"{"t":"send","message":"get_apps"}"#, None),
            (r#"{"t":"send"}"#, None),
            (r#"{"t":"send","message":["get_apps",1]}"#, None),
            // Unknown type.
            (r#"{"t":"send","message":{"type":"run","request":1}}"#, Some(1)),
            // Unknown field at the top level and in the filter.
            (r#"{"t":"send","message":{"type":"get_apps","request":1,"extra":true}}"#, Some(1)),
            (
                r#"{"t":"send","message":{"type":"get_events","request":2,"before_seq":null,"limit":1,"filter":{"capability":null,"app":null,"min_level":null,"x":1}}}"#,
                Some(2),
            ),
            // A nested positional form is refused (arrays anywhere).
            (
                r#"{"t":"send","message":{"type":"decide","request":4,"command":[1,"nonce",1,{"app":"a","sha256":null,"signer":null,"service":null},"net","deny",{"type":"forever"}]}}"#,
                Some(4),
            ),
            // Request ids outside the page's range.
            (r#"{"t":"send","message":{"type":"get_apps","request":0}}"#, Some(0)),
            (r#"{"t":"send","message":{"type":"get_apps","request":2147483648}}"#, Some(2_147_483_648)),
            (r#"{"t":"send","message":{"type":"get_apps","request":-1}}"#, None),
            (r#"{"t":"send","message":{"type":"get_apps","request":1.5}}"#, None),
            (r#"{"t":"send","message":{"type":"get_apps","request":"1"}}"#, None),
            (r#"{"t":"send","message":{"type":"get_apps","request":9007199254740992}}"#, None),
            (r#"{"t":"send","message":{"type":"get_apps"}}"#, None),
            // Missing field.
            (r#"{"t":"send","message":{"type":"revoke_rule","request":5,"rule":1}}"#, Some(5)),
        ];
        for (json, request) in cases {
            let refusal = refused(parse_page_message(json));
            assert_eq!(refusal.code, IpcErrorCode::BadFrame, "{json}");
            assert_eq!(refusal.request, *request, "{json}");
        }
    }

    #[test]
    fn ui_actions() {
        assert_eq!(
            parse_page_message(r#"{"t":"ui","action":"open_docs","value":null}"#),
            PageEnvelope::Ui(UiAction::OpenDocs(None))
        );
        assert_eq!(
            parse_page_message(r#"{"t":"ui","action":"open_docs"}"#),
            PageEnvelope::Ui(UiAction::OpenDocs(None))
        );
        assert_eq!(
            parse_page_message(r#"{"t":"ui","action":"open_docs","value":"algorithms/prompts"}"#),
            PageEnvelope::Ui(UiAction::OpenDocs(Some("algorithms/prompts".to_string())))
        );
        for bad in [
            r#"{"t":"ui","action":"open_docs","value":"https://evil.example/"}"#,
            r#"{"t":"ui","action":"open_docs","value":"C:\\Windows\\notepad.exe"}"#,
            r#"{"t":"ui","action":"open_docs","value":"../../secret"}"#,
            r#"{"t":"ui","action":"open_docs","value":"/algorithms"}"#,
            r#"{"t":"ui","action":"open_docs","value":7}"#,
            r#"{"t":"ui","action":"set_locale","value":"de"}"#,
            r#"{"t":"ui","action":"set_locale","value":null}"#,
            r#"{"t":"ui","action":"set_sound","value":"false"}"#,
            r#"{"t":"ui","action":"set_sound","value":0}"#,
            r#"{"t":"ui","action":"set_sound","value":null}"#,
            r#"{"t":"ui","action":"set_sound"}"#,
            r#"{"t":"ui","action":"preview_sound","value":"C:\\sound.wav"}"#,
            r#"{"t":"ui","action":"preview_sound","value":true}"#,
            r#"{"t":"ui"}"#,
        ] {
            assert_eq!(parse_page_message(bad), PageEnvelope::Ignored(Ignored::Malformed), "{bad}");
        }
        assert_eq!(
            parse_page_message(r#"{"t":"ui","action":"set_locale","value":"en"}"#),
            PageEnvelope::Ui(UiAction::SetLocale(Locale::En))
        );
        for enabled in [false, true] {
            assert_eq!(
                parse_page_message(&serde_json::json!({"t":"ui","action":"set_sound","value":enabled}).to_string()),
                PageEnvelope::Ui(UiAction::SetSound(enabled))
            );
        }
        assert_eq!(
            parse_page_message(r#"{"t":"ui","action":"preview_sound","value":null}"#),
            PageEnvelope::Ui(UiAction::PreviewSound)
        );
        assert_eq!(
            parse_page_message(r#"{"t":"ui","action":"hide_window","value":null}"#),
            PageEnvelope::Ui(UiAction::HideWindow)
        );
        assert_eq!(
            parse_page_message(r#"{"t":"ui","action":"format_disk","value":null}"#),
            PageEnvelope::Ignored(Ignored::UnknownAction)
        );
    }

    #[test]
    fn website_actions_choose_only_fixed_https_destinations() {
        for (id, website, url) in [
            ("anti.bot", Website::AntiBot, "https://anti.bot/"),
            ("antidetect.com", Website::Antidetect, "https://antidetect.com/"),
            ("detect.expert", Website::DetectExpert, "https://detect.expert/"),
        ] {
            let message = serde_json::json!({"t":"ui", "action":"open_website", "value":id});
            assert_eq!(parse_page_message(&message.to_string()), PageEnvelope::Ui(UiAction::OpenWebsite(website)));
            assert_eq!(website.url(), url);
        }
    }

    #[test]
    fn windows_security_action_accepts_only_null_and_never_a_page_supplied_uri() {
        for message in [
            r#"{"t":"ui","action":"open_windows_security","value":null}"#,
            r#"{"t":"ui","action":"open_windows_security"}"#,
        ] {
            assert_eq!(parse_page_message(message), PageEnvelope::Ui(UiAction::OpenWindowsSecurity));
        }
        for value in [
            serde_json::json!("ms-settings:windowsdefender"),
            serde_json::json!("windowsdefender:"),
            serde_json::json!("ms-settings:privacy"),
            serde_json::json!("C:\\Windows\\notepad.exe"),
            serde_json::json!("https://example.invalid/"),
            serde_json::json!({"uri":"ms-settings:windowsdefender"}),
            serde_json::json!(false),
            serde_json::json!(0),
            serde_json::json!([]),
        ] {
            let message = serde_json::json!({"t":"ui","action":"open_windows_security","value":value});
            assert_eq!(parse_page_message(&message.to_string()), PageEnvelope::Ignored(Ignored::Malformed));
        }
    }

    #[test]
    fn security_exception_actions_accept_only_a_bounded_sequence_or_removal_key() {
        for seq in [1, MAX_SAFE_JSON_INT] {
            let message = serde_json::json!({"t":"ui","action":"mute_security","value":seq});
            assert_eq!(parse_page_message(&message.to_string()), PageEnvelope::Ui(UiAction::MuteSecurity(seq)));
        }
        for value in [
            Value::Null,
            serde_json::json!(0),
            serde_json::json!(-1),
            serde_json::json!(MAX_SAFE_JSON_INT + 1),
            serde_json::json!(1.5),
            serde_json::json!("123"),
            serde_json::json!({"seq":1,"sha256":"fake"}),
            serde_json::json!([1]),
            serde_json::json!(true),
        ] {
            let message = serde_json::json!({"t":"ui","action":"mute_security","value":value});
            assert_eq!(parse_page_message(&message.to_string()), PageEnvelope::Ignored(Ignored::Malformed));
        }
        assert_eq!(
            parse_page_message(r#"{"t":"ui","action":"mute_security"}"#),
            PageEnvelope::Ignored(Ignored::Malformed)
        );
        let unicode_path = format!("C:\\{}.exe", "İ".repeat(1000));
        let long_key = format!("process_launch:{}:{}", "a".repeat(64), unicode_path.to_lowercase());
        assert!(long_key.len() > 2304 && long_key.len() <= 4096);
        for key in [format!("process_launch:{}:c:\\tools\\a.exe", "a".repeat(64)), long_key] {
            let message = serde_json::json!({"t":"ui","action":"unmute_security","value":key});
            assert_eq!(parse_page_message(&message.to_string()), PageEnvelope::Ui(UiAction::UnmuteSecurity(key)));
        }
        for value in [
            Value::Null,
            serde_json::json!(""),
            serde_json::json!("x".repeat(4097)),
            serde_json::json!("key\n"),
            serde_json::json!("key\u{0}"),
            serde_json::json!(1),
            serde_json::json!({"key":"test"}),
            serde_json::json!(["test"]),
            serde_json::json!(false),
        ] {
            let message = serde_json::json!({"t":"ui","action":"unmute_security","value":value});
            assert_eq!(parse_page_message(&message.to_string()), PageEnvelope::Ignored(Ignored::Malformed));
        }
        assert_eq!(
            parse_page_message(r#"{"t":"ui","action":"unmute_security"}"#),
            PageEnvelope::Ignored(Ignored::Malformed)
        );
    }

    #[test]
    fn website_actions_reject_urls_paths_and_unlisted_ids() {
        for value in [
            Value::Null,
            serde_json::json!(7),
            serde_json::json!(["anti.bot"]),
            serde_json::json!({"url":"https://anti.bot/"}),
            serde_json::json!(""),
            serde_json::json!("https://anti.bot/"),
            serde_json::json!("http://anti.bot/"),
            serde_json::json!("//anti.bot/"),
            serde_json::json!("anti.bot/"),
            serde_json::json!("anti.bot?next=https://example.invalid/"),
            serde_json::json!("anti.bot#fragment"),
            serde_json::json!("anti.bot:443"),
            serde_json::json!("anti.bot@example.invalid"),
            serde_json::json!("anti.bot.example.invalid"),
            serde_json::json!("www.anti.bot"),
            serde_json::json!("ANTI.BOT"),
            serde_json::json!(" anti.bot"),
            serde_json::json!("anti.bot\n"),
            serde_json::json!("anti.bot\u{0}"),
            serde_json::json!("anti%2ebot"),
            serde_json::json!("javascript:alert(1)"),
            serde_json::json!("file:///C:/Windows/notepad.exe"),
            serde_json::json!("C:\\Windows\\notepad.exe"),
            serde_json::json!("ms-settings:"),
        ] {
            let message = serde_json::json!({"t":"ui", "action":"open_website", "value":value});
            assert_eq!(
                parse_page_message(&message.to_string()),
                PageEnvelope::Ignored(Ignored::Malformed),
                "{message}"
            );
        }
        assert_eq!(
            parse_page_message(r#"{"t":"ui","action":"open_website"}"#),
            PageEnvelope::Ignored(Ignored::Malformed)
        );
    }

    #[test]
    fn docs_page_ids() {
        for good in ["index", "algorithms/prompts", "dev/build", "a-b_c/0", &"a".repeat(MAX_DOCS_PAGE_ID)] {
            assert!(is_docs_page_id(good), "{good}");
        }
        for bad in [
            "",
            "/",
            "a//b",
            "a/",
            "/a",
            "A",
            "a.b",
            "..",
            "a\\b",
            "a b",
            "a:b",
            "%2e%2e",
            "я",
            &"a".repeat(MAX_DOCS_PAGE_ID + 1),
        ] {
            assert!(!is_docs_page_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn not_connected_and_busy_refusals_are_unavailable() {
        let refusal = Refusal::not_connected(9);
        assert_eq!(refusal.code, IpcErrorCode::Unavailable);
        assert_eq!(
            msg_json(&refusal.to_message()).unwrap(),
            r#"{"t":"msg","message":{"type":"error","request":9,"error":{"code":"unavailable","message":"the service link is not connected"}}}"#
        );
        let refusal = Refusal::busy(10);
        assert_eq!((refusal.request, refusal.code), (Some(10), IpcErrorCode::Unavailable));
        assert_eq!(refusal.message, BUSY_TEXT);
        // The page's own faults stay `bad_frame`.
        let host_owned =
            refused(parse_page_message(r#"{"t":"send","message":{"type":"get_status","request":3,"challenge":"x"}}"#));
        assert_eq!(host_owned.code, IpcErrorCode::BadFrame);
    }

    #[test]
    fn paged_rule_requests_are_relayed_and_the_old_form_is_refused() {
        assert_eq!(
            parse_page_message(r#"{"t":"send","message":{"type":"get_rules","request":3,"after":41,"limit":500}}"#),
            PageEnvelope::Send {
                page_request: 3,
                message: ClientMessage::GetRules { request: 3, after: Some(r13_model::RuleId(41)), limit: 500 },
            }
        );
        // Values are the service's to judge: a limit of 0 is relayed (and
        // answered `invalid_request` by the service).
        assert!(matches!(
            parse_page_message(r#"{"t":"send","message":{"type":"get_rules","request":4,"after":null,"limit":0}}"#),
            PageEnvelope::Send { message: ClientMessage::GetRules { after: None, limit: 0, .. }, .. }
        ));
        for old in [
            r#"{"t":"send","message":{"type":"get_rules","request":5}}"#,
            r#"{"t":"send","message":{"type":"get_rules","request":5,"after":null}}"#,
            r#"{"t":"send","message":{"type":"get_rules","request":5,"after":null,"limit":1,"more":true}}"#,
        ] {
            let refusal = refused(parse_page_message(old));
            assert_eq!((refusal.code, refusal.request), (IpcErrorCode::BadFrame, Some(5)), "{old}");
        }
    }

    #[test]
    fn new_reply_fields_reach_the_page_as_the_model_serialises_them() {
        let apps = msg_json(&ServerMessage::Apps { request: 2, apps: Vec::new(), total: 7 }).unwrap();
        assert_eq!(apps, r#"{"t":"msg","message":{"type":"apps","request":2,"apps":[],"total":7}}"#);
        let rules = msg_json(&ServerMessage::Rules {
            request: 3,
            policy_version: 4,
            mode: r13_model::Mode::Ask,
            rules: Vec::new(),
            more: true,
        })
        .unwrap();
        assert_eq!(
            rules,
            r#"{"t":"msg","message":{"type":"rules","request":3,"policy_version":4,"mode":"ask","rules":[],"more":true}}"#
        );
        let mut prompt = crate::testing::sample_prompt();
        prompt.withheld = vec![r13_model::WithheldOffer {
            capability: Capability::Net,
            decision: r13_model::Decision::Deny,
            reason: r13_model::reason::WFP_ENGINE_UNAVAILABLE.to_string(),
        }];
        let json: Value = serde_json::from_str(&msg_json(&ServerMessage::Prompt { prompt }).unwrap()).unwrap();
        assert_eq!(
            json["message"]["prompt"]["withheld"],
            serde_json::json!([{ "capability": "net", "decision": "deny", "reason": "wfp.engine_unavailable" }])
        );
    }
}
