//! The demo data of the user interface goes through the real wire types.
//!
//! Every `ui/demo/*.json` file is a JSON array of `ServerMessage`. Each
//! element is decoded with serde, encoded again and compared with the
//! original value. The comparison is strict:
//!
//! - a field the types do not know fails (ServerMessage and the records do
//!   not refuse unknown fields themselves, so serde alone would drop it);
//! - a field the service always writes but the file omits fails, even an
//!   `Option` that serde would read as `None` (the service writes `null`);
//! - a wrong type, a number in the wrong form or an unknown code fails.
//!
//! A failure names the file and the JSON path of the first difference, for
//! example `busy.json: [3].records[12].body.session`.
//!
//! Other tests here ask whether the demo shows the cases the window words
//! specially at all (model v4 port scans, v4b reply-shaped drops, the v5
//! scopes, refusal counters and the time the service did not run), so that
//! a screenshot of each exists.
//!
//! `ui/tests/page-sends.json` holds one sample of every shape the page sends to
//! the service (main.js, popup.js, apps.js, history.js, remote.js, prompt.js),
//! captured from the running page by `tools/ui/capture-sends.mjs`, not written
//! by hand; each must decode as `ClientMessage` the same way. tools/ui/shots.mjs
//! fails when a screenshot run sees the page send a shape the file lacks.
//!
//! Run: `./tools/dev/cargo.cmd test -p r13-model --test ui_demo_contract --target-dir target/a-ui-contract`

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use r13_model::reason::{SERVICE_STOP_FATAL, SERVICE_UNCLEAN_STOP};
use r13_model::{
    ANOTHER_USER, ClientMessage, MAX_DOWNTIMES, RecordBody, RuleScope, ServerMessage, ServiceCounters, VerdictReason,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

fn ui_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..").join("ui")
}

/// The demo files, sorted by name.
fn demo_files() -> Vec<PathBuf> {
    let dir = ui_dir().join("demo");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("{}: {error}", dir.display()))
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    files
}

fn read_array(path: &Path) -> Vec<Value> {
    let text = fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    match serde_json::from_str::<Value>(&text) {
        Ok(Value::Array(items)) => items,
        Ok(_) => panic!("{}: the file must be a JSON array of messages", path.display()),
        Err(error) => panic!("{}: not JSON: {error}", path.display()),
    }
}

/// Where `original` and `again` first differ, as a JSON path with a reason.
fn first_difference(path: &str, original: &Value, again: &Value) -> Option<String> {
    match (original, again) {
        (Value::Object(left), Value::Object(right)) => {
            for (key, value) in left {
                let here = format!("{path}.{key}");
                match right.get(key) {
                    None => return Some(format!("{here}: a field the types do not have")),
                    Some(other) => {
                        if let Some(found) = first_difference(&here, value, other) {
                            return Some(found);
                        }
                    }
                }
            }
            right
                .keys()
                .find(|key| !left.contains_key(*key))
                .map(|key| format!("{path}.{key}: missing; the service always writes it (null when absent)"))
        }
        (Value::Array(left), Value::Array(right)) => {
            if left.len() != right.len() {
                return Some(format!("{path}: {} items, {} after a round trip", left.len(), right.len()));
            }
            left.iter()
                .zip(right)
                .enumerate()
                .find_map(|(index, (x, y))| first_difference(&format!("{path}[{index}]"), x, y))
        }
        _ if original == again => None,
        _ => Some(format!("{path}: {original} reads back as {again}")),
    }
}

/// Decodes `value` as `T` and checks that encoding it again gives the same
/// JSON. Returns the problem with its path.
fn round_trip<T: DeserializeOwned + Serialize>(path: &str, value: &Value) -> Result<T, String> {
    let decoded: T = serde_json::from_value(value.clone()).map_err(|error| format!("{path}: {error}"))?;
    let again = serde_json::to_value(&decoded).map_err(|error| format!("{path}: does not encode again: {error}"))?;
    match first_difference(path, value, &again) {
        Some(problem) => Err(problem),
        None => Ok(decoded),
    }
}

/// Every `"type"` tag in a value, with the tag of the object it is in, so a
/// test can ask whether the demo shows a variant at all.
fn collect_tags(value: &Value, tags: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(tag)) = map.get("type") {
                tags.insert(tag.clone());
            }
            if let Some(Value::String(source)) = map.get("source") {
                tags.insert(format!("source:{source}"));
            }
            map.values().for_each(|inner| collect_tags(inner, tags));
        }
        Value::Array(items) => items.iter().for_each(|inner| collect_tags(inner, tags)),
        _ => {}
    }
}

#[test]
fn every_demo_message_is_a_server_message_exactly() {
    let files = demo_files();
    assert!(files.len() >= 10, "{} demo files found in {}", files.len(), ui_dir().display());
    let mut problems = Vec::new();
    let mut messages = 0usize;
    for file in &files {
        let name = file.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        for (index, item) in read_array(file).iter().enumerate() {
            messages += 1;
            if let Err(problem) = round_trip::<ServerMessage>(&format!("[{index}]"), item) {
                problems.push(format!("{name}: {problem}"));
            }
        }
    }
    assert!(messages >= 20, "only {messages} demo messages were read");
    assert!(
        problems.is_empty(),
        "{} demo message(s) differ from the wire types:\n{}",
        problems.len(),
        problems.join("\n")
    );
}

#[test]
fn the_demo_shows_the_model_v4_port_scan_source() {
    let mut tags = BTreeSet::new();
    for file in demo_files() {
        for item in read_array(&file) {
            collect_tags(&item, &mut tags);
        }
    }
    for needed in [
        "port_scan",
        "inbound_summary",
        "system_setting_changed",
        "service_stop",
        "source:wfp_inbound",
        "network_attempt",
        "clipboard_write",
    ] {
        assert!(tags.contains(needed), "no demo file shows `{needed}`");
    }
}

/// Every `inbound_summary` body in a value, at any depth.
fn collect_inbound_summaries<'a>(value: &'a Value, found: &mut Vec<&'a serde_json::Map<String, Value>>) {
    match value {
        Value::Object(map) => {
            if map.get("type").and_then(Value::as_str) == Some("inbound_summary") {
                found.push(map);
            }
            map.values().for_each(|inner| collect_inbound_summaries(inner, found));
        }
        Value::Array(items) => items.iter().for_each(|inner| collect_inbound_summaries(inner, found)),
        _ => {}
    }
}

#[test]
fn the_demo_shows_reply_shaped_drops_of_model_v4b() {
    // `InboundSummary.reply_shaped_drops` is written only when not 0 (an explicit 0 would fail
    // the round trip above); some minutes of the demo carry it, always as a subset of `drops`.
    let mut shown = 0usize;
    for file in demo_files() {
        let name = file.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
        let items = read_array(&file);
        let mut summaries = Vec::new();
        items.iter().for_each(|item| collect_inbound_summaries(item, &mut summaries));
        for summary in summaries {
            let Some(reply) = summary.get("reply_shaped_drops") else { continue };
            let reply = reply.as_u64().unwrap_or_else(|| panic!("{name}: reply_shaped_drops {reply} is not a count"));
            let drops = summary.get("drops").and_then(Value::as_u64).unwrap_or_else(|| panic!("{name}: no drops"));
            assert!(reply > 0, "{name}: reply_shaped_drops 0 is written; the service omits it");
            assert!(reply <= drops, "{name}: reply_shaped_drops {reply} > drops {drops}");
            shown += 1;
        }
    }
    assert!(shown >= 3, "only {shown} demo inbound_summary record(s) carry reply_shaped_drops");
}

/// What of model v5 the demo shows, read through the wire types.
#[derive(Default)]
struct V5Seen {
    prompt_user: bool,
    prompt_machine: bool,
    rule_user: bool,
    another_user: bool,
    digest_pending: bool,
    counters: bool,
    sessions_more: bool,
    journal_start: bool,
    clean_downtime: bool,
    unclean_downtime: bool,
    net_block_changed: bool,
    unclean_start_reason: bool,
}

impl V5Seen {
    fn record(&mut self, body: &RecordBody) {
        match body {
            RecordBody::NetBlockChanged { blocked: true, reason: VerdictReason::ContentChanged, .. } => {
                self.net_block_changed = true;
            }
            RecordBody::ServiceStart { previous_run_closed_cleanly: false, reason: Some(reason), .. }
                if reason == SERVICE_UNCLEAN_STOP =>
            {
                self.unclean_start_reason = true;
            }
            _ => {}
        }
    }

    fn message(&mut self, message: &ServerMessage) {
        match message {
            ServerMessage::Prompt { prompt } => match prompt.scope {
                Some(RuleScope::User) => self.prompt_user = true,
                Some(RuleScope::Machine) => self.prompt_machine = true,
                None => {}
            },
            ServerMessage::Rules { rules, .. } => {
                self.rule_user |= rules.iter().any(|rule| rule.scope == RuleScope::User);
                self.another_user |= rules.iter().any(|rule| rule.created_by.sid == ANOTHER_USER);
            }
            ServerMessage::Status { digest_pending, counters, .. } => {
                self.digest_pending |= *digest_pending > 0;
                self.counters |= counters.is_some_and(|counters| counters != ServiceCounters::default());
            }
            ServerMessage::Sessions { more, .. } => self.sessions_more |= *more,
            ServerMessage::Activity { journal_start, downtime, .. } => {
                self.journal_start |= journal_start.is_some();
                assert!(downtime.len() <= MAX_DOWNTIMES, "a demo activity reply holds more downtimes than the cap");
                for down in downtime {
                    assert!(down.to_utc_ms > down.from_utc_ms, "a demo downtime ends before it starts");
                    if down.clean {
                        assert_ne!(down.reason.as_deref(), Some(SERVICE_STOP_FATAL), "a fatal stop is never clean");
                        self.clean_downtime = true;
                    } else {
                        self.unclean_downtime = true;
                    }
                }
            }
            ServerMessage::Events { records, .. } => records.iter().for_each(|record| self.record(&record.body)),
            ServerMessage::Event { record } => self.record(&record.body),
            _ => {}
        }
    }
}

#[test]
fn the_demo_shows_every_model_v5_case_the_window_words() {
    let mut seen = V5Seen::default();
    for file in demo_files() {
        for (index, item) in read_array(&file).iter().enumerate() {
            // a message that does not decode is reported by the round-trip test above
            if let Ok(message) = round_trip::<ServerMessage>(&format!("[{index}]"), item) {
                seen.message(&message);
            }
        }
    }
    let V5Seen {
        prompt_user,
        prompt_machine,
        rule_user,
        another_user,
        digest_pending,
        counters,
        sessions_more,
        journal_start,
        clean_downtime,
        unclean_downtime,
        net_block_changed,
        unclean_start_reason,
    } = seen;
    for (shown, what) in [
        (prompt_user, "a prompt for the client's account (scope user)"),
        (prompt_machine, "a prompt for every user (scope machine)"),
        (rule_user, "a rule of the user scope"),
        (another_user, "a rule created by another account (ANOTHER_USER)"),
        (digest_pending, "a status with incidents waiting in the digest"),
        (counters, "a status with a refusal counter above zero"),
        (sessions_more, "a sessions reply cut to fit a frame"),
        (journal_start, "an activity reply with the journal start"),
        (clean_downtime, "a clean downtime"),
        (unclean_downtime, "an unclean downtime"),
        (net_block_changed, "a network block that changed with the file"),
        (unclean_start_reason, "a service start after an unclean stop, with its reason"),
    ] {
        assert!(shown, "no demo file shows {what}");
    }
}

#[test]
fn every_message_the_page_sends_is_a_client_message_exactly() {
    let file = ui_dir().join("tests").join("page-sends.json");
    let items = read_array(&file);
    let mut kinds = BTreeSet::new();
    let mut problems = Vec::new();
    for (index, item) in items.iter().enumerate() {
        match round_trip::<ClientMessage>(&format!("[{index}]"), item) {
            Ok(_) => {
                if let Some(Value::String(kind)) = item.get("type") {
                    kinds.insert(kind.clone());
                }
            }
            Err(problem) => problems.push(format!("page-sends.json: {problem}")),
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    let expected: BTreeSet<String> =
        ["get_events", "get_activity", "get_apps", "get_rules", "get_sessions", "decide", "revoke_rule"]
            .into_iter()
            .map(str::to_string)
            .collect();
    assert_eq!(kinds, expected, "the page sends these message types");
}

#[test]
fn the_strict_comparison_catches_what_serde_alone_lets_through() {
    // a foreign field: ServerMessage does not refuse it, the round trip does
    let foreign: Value = serde_json::json!({"type": "sessions", "request": 0, "sessions": [], "extra": 1});
    let problem = round_trip::<ServerMessage>("[0]", &foreign).expect_err("a foreign field is caught");
    assert!(problem.contains("[0].extra"), "{problem}");
    // an omitted Option: serde reads None, the service would write null
    let omitted: Value = serde_json::json!({"type": "sessions", "request": 0, "sessions": [
        {"session": 0, "state": "disconnected", "remote": false, "station": "Services", "user": null, "client_name": null}
    ]});
    let problem = round_trip::<ServerMessage>("[1]", &omitted).expect_err("an omitted field is caught");
    assert!(problem.contains("[1].sessions[0].client_address"), "{problem}");
    // the page side refuses unknown fields by itself
    let refused: Value = serde_json::json!({"type": "get_apps", "request": 1, "extra": true});
    assert!(round_trip::<ClientMessage>("[2]", &refused).is_err());
}
