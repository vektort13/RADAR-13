//! What each page is sent, and the replay that brings a (re)loaded page up
//! to date. Runs on the window thread; pure.
//!
//! # State
//!
//! * the `hello` content (host version, chosen locale, modes);
//! * the current `link` update (initially `connecting`);
//! * the last verified `Welcome`, while the link is `connected`, and the
//!   newest heartbeat relayed after it (from a pushed `Heartbeat` or a
//!   relayed `Status`);
//! * the current `fresh` verdict (initially `disconnected`), one
//!   [`LinkFreshness`] word with its age;
//! * the prompts that are still open, keyed by `seq`, in the order their
//!   `seq` was first seen, at most [`MAX_OPEN_PROMPTS`] (64; beyond that the
//!   oldest is forgotten, which only means a page loaded later does not see
//!   it again — the service expires it on its own);
//! * per page ([`PageId`]): the epoch of the current load, whether it said
//!   `ready`, and whether its own window read back as excluded from screen
//!   capture ([`PageFeed::set_capture_excluded`]; `false` until the host
//!   says so). The main window and the prompt window each set their own
//!   display affinity, so each page's `hello` reports its own window.
//!
//! # Rules
//!
//! 1. Nothing is sent to a page before its `ready` (bridge section 5).
//! 2. A page that starts loading gets a new epoch; replies addressed to an
//!    older epoch are dropped ([`PageAddr`]).
//! 3. On `ready` the page gets, in this order: `hello` (with the page's own
//!    `capture_excluded` in place of the `hello` content's), the current `link`,
//!    and when connected the last `Welcome` (as `msg`), the newest heartbeat
//!    of the same service generation with a later beat (as a pushed
//!    `heartbeat` `msg`), the current `fresh`, every open prompt (as `msg`),
//!    oldest first (bridge section 4). The heartbeat comes before the prompts
//!    because the page measures a prompt's `expires_utc_ms` against the
//!    service's clock as its newest heartbeat gives it: from the `Welcome`
//!    alone, cached when the link connected, a prompt window opened minutes
//!    later would count down from a clock that many minutes behind.
//! 4. A `link` that is not `connected` forgets the `Welcome`, the newest
//!    heartbeat and the open prompts: they belonged to a connection that no
//!    longer exists. Right
//!    after the next `Welcome` the service sends every prompt that is still
//!    open for this client again (`r13_model::ServerMessage::Welcome`), so
//!    the list is rebuilt from the service, never carried over.
//! 5. `prompt` with a new `seq` adds an open prompt (the oldest is forgotten
//!    at the cap). `prompt` with the `seq` of an open one replaces it in
//!    place: same question, new content (a new nonce, other offers, other
//!    `withheld` choices), same position, no eviction; the service sends no
//!    `prompt_closed` for the replaced one. `prompt_closed` removes the
//!    prompt with that `seq`. All three are relayed to every ready page.
//! 6. Pushed messages and verdicts go to every ready page; a reply goes to
//!    its page load only.
//!
//! The feed does not look inside a prompt beyond its `seq`: `offers`,
//! `withheld` and every other field are replayed exactly as received.

use std::collections::VecDeque;

use r13_journal::LinkSummary;
use r13_model::{Heartbeat, LinkFreshness, ServerMessage};

use crate::bridge::{HelloInfo, LinkState, LinkUpdate, fresh_json, hello_json, link_json, msg_json};
use crate::link::{Audience, HostEvent, PageAddr, PageId};

/// Largest number of open prompts replayed to a page.
pub const MAX_OPEN_PROMPTS: usize = 64;

const PAGES: [PageId; 2] = [PageId::Main, PageId::Popup];

const DISCONNECTED: LinkSummary = LinkSummary { fresh: false, reason: LinkFreshness::Disconnected, age_ms: None };

#[derive(Clone, Copy, Debug, Default)]
struct PageSlot {
    epoch: u32,
    ready: bool,
    capture_excluded: bool,
}

/// One JSON envelope for one page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Post {
    pub page: PageId,
    pub json: String,
}

/// See the [module documentation](self).
#[derive(Debug)]
pub struct PageFeed {
    hello: HelloInfo,
    link: LinkUpdate,
    welcome: Option<ServerMessage>,
    /// The newest heartbeat relayed after the `Welcome`.
    latest: Option<Heartbeat>,
    fresh: LinkSummary,
    prompts: VecDeque<(u64, ServerMessage)>,
    slots: [PageSlot; 2],
}

fn slot_index(page: PageId) -> usize {
    match page {
        PageId::Main => 0,
        PageId::Popup => 1,
    }
}

impl PageFeed {
    pub fn new(hello: HelloInfo) -> Self {
        Self {
            hello,
            link: LinkUpdate::new(LinkState::Connecting, None),
            welcome: None,
            latest: None,
            fresh: DISCONNECTED,
            prompts: VecDeque::new(),
            slots: [PageSlot::default(); 2],
        }
    }

    pub fn hello(&self) -> HelloInfo {
        self.hello
    }

    /// Replaces the `hello` content and updates pages that are already ready.
    /// Each page keeps its own window's capture-exclusion result.
    pub fn set_hello(&mut self, hello: HelloInfo) -> Vec<Post> {
        self.hello = hello;
        PAGES
            .iter()
            .filter(|page| self.slot(**page).ready)
            .filter_map(|page| {
                hello_json(&HelloInfo { capture_excluded: self.slot(*page).capture_excluded, ..self.hello })
                    .map(|json| Post { page: *page, json })
            })
            .collect()
    }

    /// Whether the window of `page` read back as excluded from screen
    /// capture (sent with that page's next replay).
    pub fn set_capture_excluded(&mut self, page: PageId, excluded: bool) {
        if let Some(slot) = self.slot_mut(page) {
            slot.capture_excluded = excluded;
        }
    }

    pub fn link(&self) -> &LinkUpdate {
        &self.link
    }

    pub fn fresh(&self) -> LinkSummary {
        self.fresh
    }

    pub fn open_prompts(&self) -> usize {
        self.prompts.len()
    }

    /// The current load of `page`.
    pub fn addr(&self, page: PageId) -> PageAddr {
        PageAddr { page, epoch: self.slot(page).epoch }
    }

    pub fn is_ready(&self, page: PageId) -> bool {
        self.slot(page).ready
    }

    fn slot(&self, page: PageId) -> PageSlot {
        self.slots.get(slot_index(page)).copied().unwrap_or_default()
    }

    fn slot_mut(&mut self, page: PageId) -> Option<&mut PageSlot> {
        self.slots.get_mut(slot_index(page))
    }

    /// `page` starts a new load (navigation started, or the window was
    /// closed): it is not ready, and replies to the old load are dropped.
    pub fn page_loading(&mut self, page: PageId) -> PageAddr {
        if let Some(slot) = self.slot_mut(page) {
            slot.epoch = slot.epoch.wrapping_add(1);
            slot.ready = false;
        }
        self.addr(page)
    }

    /// `page` said `ready`: it is ready, and this is its replay (rule 3).
    pub fn on_ready(&mut self, page: PageId) -> Vec<String> {
        if let Some(slot) = self.slot_mut(page) {
            slot.ready = true;
        }
        let mut out = Vec::new();
        out.extend(hello_json(&HelloInfo { capture_excluded: self.slot(page).capture_excluded, ..self.hello }));
        out.extend(link_json(&self.link));
        if self.link.state == LinkState::Connected {
            if let Some(welcome) = &self.welcome {
                out.extend(msg_json(welcome));
                if let (ServerMessage::Welcome { heartbeat: first, .. }, Some(latest)) = (welcome, &self.latest)
                    && latest.boot == first.boot
                    && latest.generation == first.generation
                    && latest.beat > first.beat
                {
                    out.extend(msg_json(&ServerMessage::Heartbeat { heartbeat: latest.clone() }));
                }
            }
            out.extend(fresh_json(&self.fresh));
            for (_, prompt) in &self.prompts {
                out.extend(msg_json(prompt));
            }
        }
        out
    }

    /// One event of the pipe side: updates the state and returns what to
    /// post to which page.
    pub fn on_event(&mut self, event: &HostEvent) -> Vec<Post> {
        match event {
            HostEvent::Link(update) => {
                self.link = update.clone();
                if update.state != LinkState::Connected {
                    self.welcome = None;
                    self.latest = None;
                    self.prompts.clear();
                }
                self.to_ready_pages(link_json(update))
            }
            HostEvent::Fresh(summary) => {
                self.fresh = *summary;
                self.to_ready_pages(fresh_json(summary))
            }
            HostEvent::Message { message, to } => {
                self.remember(message);
                let json = msg_json(message);
                match to {
                    Audience::All => self.to_ready_pages(json),
                    Audience::Page(addr) => {
                        let slot = self.slot(addr.page);
                        match json {
                            Some(json) if slot.ready && slot.epoch == addr.epoch => {
                                vec![Post { page: addr.page, json }]
                            }
                            _ => Vec::new(),
                        }
                    }
                }
            }
        }
    }

    fn remember(&mut self, message: &ServerMessage) {
        match message {
            ServerMessage::Welcome { .. } => {
                self.welcome = Some(message.clone());
                self.latest = None;
            }
            ServerMessage::Heartbeat { heartbeat } | ServerMessage::Status { heartbeat, .. } => {
                self.latest = Some(heartbeat.clone());
            }
            ServerMessage::Prompt { prompt } => {
                let seq = prompt.seq;
                if let Some((_, open)) = self.prompts.iter_mut().find(|(open, _)| *open == seq) {
                    *open = message.clone();
                } else {
                    if self.prompts.len() >= MAX_OPEN_PROMPTS {
                        self.prompts.pop_front();
                    }
                    self.prompts.push_back((seq, message.clone()));
                }
            }
            ServerMessage::PromptClosed { seq, .. } => self.prompts.retain(|(open, _)| open != seq),
            _ => {}
        }
    }

    fn to_ready_pages(&self, json: Option<String>) -> Vec<Post> {
        let Some(json) = json else {
            return Vec::new();
        };
        PAGES
            .iter()
            .filter(|page| self.slot(**page).ready)
            .map(|page| Post { page: *page, json: json.clone() })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r13_model::{Heartbeat, Prompt, PromptClosedReason};
    use serde_json::Value;

    fn hello() -> HelloInfo {
        HelloInfo { host_version: "0.1.0", locale: None, dev_mode: false, capture_excluded: true, sound_enabled: true }
    }

    fn heartbeat() -> Heartbeat {
        serde_json::from_value(serde_json::json!({
            "generation": 7, "beat": 1, "utc_ms": 1796515200000i64, "boot": "b", "journal_seq": 1,
            "journal_head": "0", "policy_version": 1, "mode": "ask", "sources": [], "capabilities": []
        }))
        .unwrap()
    }

    fn welcome() -> ServerMessage {
        ServerMessage::Welcome {
            protocol: 1,
            service_version: "0.1.0".to_string(),
            challenge: "c".to_string(),
            heartbeat: heartbeat(),
            session: 1,
            dev_mode: false,
        }
    }

    fn prompt(seq: u64) -> ServerMessage {
        ServerMessage::Prompt { prompt: Prompt { seq, ..crate::testing::sample_prompt() } }
    }

    fn kinds(out: &[String]) -> Vec<String> {
        out.iter()
            .map(|json| {
                let value: Value = serde_json::from_str(json).unwrap();
                let t = value["t"].as_str().unwrap().to_string();
                match t.as_str() {
                    "msg" => format!("msg:{}", value["message"]["type"].as_str().unwrap()),
                    "link" => format!("link:{}", value["state"].as_str().unwrap()),
                    "fresh" => format!("fresh:{}", value["reason"].as_str().unwrap()),
                    _ => t,
                }
            })
            .collect()
    }

    fn connected(feed: &mut PageFeed) {
        feed.on_event(&HostEvent::Link(LinkUpdate::new(LinkState::Connected, None)));
        feed.on_event(&HostEvent::Message { message: welcome(), to: Audience::All });
        feed.on_event(&HostEvent::Fresh(LinkSummary { fresh: true, reason: LinkFreshness::Ok, age_ms: Some(0) }));
    }

    fn replayed_prompts(replay: &[String]) -> Vec<Value> {
        replay
            .iter()
            .map(|json| serde_json::from_str::<Value>(json).unwrap())
            .filter(|value| value["message"]["type"] == "prompt")
            .map(|value| value["message"]["prompt"].clone())
            .collect()
    }

    #[test]
    fn nothing_is_sent_before_ready() {
        let mut feed = PageFeed::new(hello());
        feed.page_loading(PageId::Main);
        assert!(
            feed.on_event(&HostEvent::Link(LinkUpdate::new(LinkState::NoService, Some("pipe.not_found")))).is_empty()
        );
        let replay = feed.on_ready(PageId::Main);
        assert_eq!(kinds(&replay), ["hello", "link:no_service"]);
        assert_eq!(feed.on_event(&HostEvent::Fresh(DISCONNECTED)).len(), 1);
    }

    #[test]
    fn replay_order_when_connected() {
        let mut feed = PageFeed::new(hello());
        connected(&mut feed);
        feed.on_event(&HostEvent::Message { message: prompt(3), to: Audience::All });
        feed.on_event(&HostEvent::Message { message: prompt(4), to: Audience::All });
        feed.on_event(&HostEvent::Message {
            message: ServerMessage::PromptClosed { seq: 3, reason: PromptClosedReason::Answered },
            to: Audience::All,
        });
        feed.on_event(&HostEvent::Message { message: prompt(5), to: Audience::All });
        feed.page_loading(PageId::Popup);
        let replay = feed.on_ready(PageId::Popup);
        assert_eq!(kinds(&replay), ["hello", "link:connected", "msg:welcome", "fresh:ok", "msg:prompt", "msg:prompt"]);
        let seqs: Vec<u64> = replay[4..]
            .iter()
            .map(|json| serde_json::from_str::<Value>(json).unwrap()["message"]["prompt"]["seq"].as_u64().unwrap())
            .collect();
        assert_eq!(seqs, [4, 5], "oldest first, closed ones gone");
    }

    #[test]
    fn a_page_loaded_later_gets_the_newest_heartbeat_before_the_prompts() {
        // The defect: a prompt window opened 80 s after the link connected got only the Welcome
        // cached then, and counted the prompt down from a service clock 80 s behind.
        let beat = |generation: u64, beat: u64, utc_ms: i64| Heartbeat { generation, beat, utc_ms, ..heartbeat() };
        let mut feed = PageFeed::new(hello());
        connected(&mut feed);
        feed.on_event(&HostEvent::Message {
            message: ServerMessage::Heartbeat { heartbeat: beat(7, 40, 1796515240000) },
            to: Audience::All,
        });
        feed.on_event(&HostEvent::Message {
            message: ServerMessage::Heartbeat { heartbeat: beat(7, 80, 1796515280000) },
            to: Audience::All,
        });
        feed.on_event(&HostEvent::Message { message: prompt(5), to: Audience::All });
        let replay = feed.on_ready(PageId::Popup);
        assert_eq!(
            kinds(&replay),
            ["hello", "link:connected", "msg:welcome", "msg:heartbeat", "fresh:ok", "msg:prompt"]
        );
        let relayed: Value = serde_json::from_str(&replay[3]).unwrap();
        assert_eq!(relayed["message"]["heartbeat"]["beat"], 80, "the newest one");
        assert_eq!(relayed["message"]["heartbeat"]["utc_ms"], 1796515280000i64);

        // A relayed status counts too.
        feed.on_event(&HostEvent::Message {
            message: ServerMessage::Status {
                request: 0,
                challenge: "c".to_string(),
                heartbeat: beat(7, 81, 1796515281000),
                digest_pending: 0,
                counters: None,
            },
            to: Audience::All,
        });
        let replay = feed.on_ready(PageId::Popup);
        assert_eq!(serde_json::from_str::<Value>(&replay[3]).unwrap()["message"]["heartbeat"]["beat"], 81);

        // Nothing older than the Welcome, nothing of another generation: the page would drop it.
        let mut feed = PageFeed::new(hello());
        connected(&mut feed);
        feed.on_event(&HostEvent::Message {
            message: ServerMessage::Heartbeat { heartbeat: beat(8, 90, 1) },
            to: Audience::All,
        });
        assert_eq!(kinds(&feed.on_ready(PageId::Main)), ["hello", "link:connected", "msg:welcome", "fresh:ok"]);
        feed.on_event(&HostEvent::Message {
            message: ServerMessage::Heartbeat { heartbeat: beat(7, 1, 1) },
            to: Audience::All,
        });
        assert_eq!(kinds(&feed.on_ready(PageId::Main)), ["hello", "link:connected", "msg:welcome", "fresh:ok"]);

        // A new Welcome starts over; a lost link forgets it.
        feed.on_event(&HostEvent::Message {
            message: ServerMessage::Heartbeat { heartbeat: beat(7, 9, 2) },
            to: Audience::All,
        });
        feed.on_event(&HostEvent::Message { message: welcome(), to: Audience::All });
        assert_eq!(kinds(&feed.on_ready(PageId::Main)), ["hello", "link:connected", "msg:welcome", "fresh:ok"]);
        feed.on_event(&HostEvent::Message {
            message: ServerMessage::Heartbeat { heartbeat: beat(7, 9, 2) },
            to: Audience::All,
        });
        feed.on_event(&HostEvent::Link(LinkUpdate::new(LinkState::Lost, Some("pipe.closed"))));
        feed.on_event(&HostEvent::Link(LinkUpdate::new(LinkState::Connected, None)));
        assert_eq!(kinds(&feed.on_ready(PageId::Main)), ["hello", "link:connected", "fresh:ok"], "no welcome yet");
    }

    #[test]
    fn losing_the_link_forgets_the_connection_state() {
        let mut feed = PageFeed::new(hello());
        connected(&mut feed);
        feed.on_event(&HostEvent::Message { message: prompt(1), to: Audience::All });
        feed.on_event(&HostEvent::Link(LinkUpdate::new(LinkState::Lost, Some("pipe.closed"))));
        assert_eq!(feed.open_prompts(), 0);
        let replay = feed.on_ready(PageId::Main);
        assert_eq!(kinds(&replay), ["hello", "link:lost"]);
    }

    #[test]
    fn replies_go_to_their_page_load_only() {
        let mut feed = PageFeed::new(hello());
        let main = feed.page_loading(PageId::Main);
        feed.on_ready(PageId::Main);
        let popup = feed.page_loading(PageId::Popup);
        feed.on_ready(PageId::Popup);
        let reply = |addr| HostEvent::Message {
            message: ServerMessage::Apps { request: 1, apps: Vec::new(), total: 0 },
            to: Audience::Page(addr),
        };
        let posts = feed.on_event(&reply(popup));
        assert_eq!(posts.iter().map(|p| p.page).collect::<Vec<_>>(), [PageId::Popup]);
        // A reload of the main page: the reply to the old load is dropped.
        feed.page_loading(PageId::Main);
        feed.on_ready(PageId::Main);
        assert!(feed.on_event(&reply(main)).is_empty());
        // Pushed messages go to both.
        let pushed = feed.on_event(&HostEvent::Message { message: prompt(9), to: Audience::All });
        assert_eq!(pushed.len(), 2);
    }

    #[test]
    fn open_prompts_are_capped_and_replaced_by_seq() {
        let mut feed = PageFeed::new(hello());
        connected(&mut feed);
        for seq in 1..=(MAX_OPEN_PROMPTS as u64 + 5) {
            feed.on_event(&HostEvent::Message { message: prompt(seq), to: Audience::All });
        }
        assert_eq!(feed.open_prompts(), MAX_OPEN_PROMPTS);
        feed.on_event(&HostEvent::Message { message: prompt(MAX_OPEN_PROMPTS as u64 + 5), to: Audience::All });
        assert_eq!(feed.open_prompts(), MAX_OPEN_PROMPTS, "same seq replaces");
        let replay = feed.on_ready(PageId::Main);
        let first = serde_json::from_str::<Value>(&replay[4]).unwrap()["message"]["prompt"]["seq"].as_u64().unwrap();
        assert_eq!(first, 6, "the five oldest were forgotten");
    }

    #[test]
    fn a_replaced_prompt_keeps_its_place_and_takes_the_new_content() {
        let mut feed = PageFeed::new(hello());
        connected(&mut feed);
        feed.on_ready(PageId::Main);
        feed.on_event(&HostEvent::Message { message: prompt(3), to: Audience::All });
        feed.on_event(&HostEvent::Message { message: prompt(4), to: Audience::All });
        let mut changed = Prompt { seq: 3, nonce: "n-0002".to_string(), ..crate::testing::sample_prompt() };
        changed.offers.clear();
        changed.withheld = vec![r13_model::WithheldOffer {
            capability: r13_model::Capability::Net,
            decision: r13_model::Decision::Deny,
            reason: r13_model::reason::WFP_ENGINE_UNAVAILABLE.to_string(),
        }];
        let posts = feed
            .on_event(&HostEvent::Message { message: ServerMessage::Prompt { prompt: changed }, to: Audience::All });
        assert_eq!(posts.len(), 1, "the replacement is relayed to the ready page");
        assert_eq!(feed.open_prompts(), 2);

        let prompts = replayed_prompts(&feed.on_ready(PageId::Popup));
        let seqs: Vec<u64> = prompts.iter().map(|p| p["seq"].as_u64().unwrap()).collect();
        assert_eq!(seqs, [3, 4], "same position as before");
        assert_eq!(prompts[0]["nonce"], "n-0002");
        assert_eq!(prompts[0]["offers"], serde_json::json!([]));
        assert_eq!(prompts[0]["withheld"][0]["reason"], "wfp.engine_unavailable");
        assert_eq!(prompts[1]["withheld"], serde_json::json!([]));
    }

    #[test]
    fn replacing_at_the_cap_evicts_nothing() {
        let mut feed = PageFeed::new(hello());
        connected(&mut feed);
        let cap = MAX_OPEN_PROMPTS as u64;
        for seq in 1..=cap {
            feed.on_event(&HostEvent::Message { message: prompt(seq), to: Audience::All });
        }
        feed.on_event(&HostEvent::Message { message: prompt(1), to: Audience::All });
        let seqs = |feed: &mut PageFeed| -> Vec<u64> {
            replayed_prompts(&feed.on_ready(PageId::Main)).iter().map(|p| p["seq"].as_u64().unwrap()).collect()
        };
        assert_eq!(seqs(&mut feed), (1..=cap).collect::<Vec<_>>());
        // A new seq at the cap forgets the oldest by first appearance.
        feed.on_event(&HostEvent::Message { message: prompt(cap + 1), to: Audience::All });
        assert_eq!(seqs(&mut feed), (2..=cap + 1).collect::<Vec<_>>());
    }

    #[test]
    fn a_new_connection_rebuilds_the_prompts_from_the_service() {
        let mut feed = PageFeed::new(hello());
        connected(&mut feed);
        feed.on_event(&HostEvent::Message { message: prompt(1), to: Audience::All });
        feed.on_event(&HostEvent::Message { message: prompt(2), to: Audience::All });
        feed.on_event(&HostEvent::Link(LinkUpdate::new(LinkState::Lost, Some("pipe.closed"))));
        feed.on_event(&HostEvent::Link(LinkUpdate::new(LinkState::Connecting, None)));
        // Reconnected: the service re-sends what is still open (seq 2 only;
        // seq 1 was answered meanwhile).
        connected(&mut feed);
        feed.on_event(&HostEvent::Message { message: prompt(2), to: Audience::All });
        let replay = feed.on_ready(PageId::Main);
        assert_eq!(kinds(&replay), ["hello", "link:connected", "msg:welcome", "fresh:ok", "msg:prompt"]);
        assert_eq!(replayed_prompts(&replay)[0]["seq"], 2);
    }

    #[test]
    fn hello_reflects_the_current_settings() {
        let mut feed = PageFeed::new(hello());
        feed.set_capture_excluded(PageId::Main, true);
        assert!(feed.set_hello(HelloInfo { locale: Some(crate::settings::Locale::En), ..hello() }).is_empty());
        let replay = feed.on_ready(PageId::Main);
        let value: Value = serde_json::from_str(&replay[0]).unwrap();
        assert_eq!(value["locale"], "en");
        assert_eq!(value["capture_excluded"], true);
    }

    #[test]
    fn language_changes_reach_ready_pages_with_their_own_capture_exclusion() {
        let mut feed = PageFeed::new(hello());
        feed.set_capture_excluded(PageId::Main, true);
        feed.set_capture_excluded(PageId::Popup, false);
        feed.on_ready(PageId::Main);
        feed.on_ready(PageId::Popup);

        let posts = feed.set_hello(HelloInfo { locale: Some(crate::settings::Locale::En), ..hello() });
        assert_eq!(posts.len(), 2);
        for post in posts {
            let value: Value = serde_json::from_str(&post.json).unwrap();
            assert_eq!(value["t"], "hello");
            assert_eq!(value["locale"], "en");
            assert_eq!(value["capture_excluded"], post.page == PageId::Main);
        }

        // A loading popup is not posted to; its next replay gets the newest choice.
        feed.page_loading(PageId::Popup);
        let posts = feed.set_hello(HelloInfo { locale: Some(crate::settings::Locale::Ru), ..hello() });
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].page, PageId::Main);
        let replay = feed.on_ready(PageId::Popup);
        let value: Value = serde_json::from_str(&replay[0]).unwrap();
        assert_eq!(value["locale"], "ru");
        assert_eq!(value["capture_excluded"], false);
    }

    #[test]
    fn mute_is_shared_by_ready_pages_and_replayed_after_popup_reload() {
        let mut feed = PageFeed::new(hello());
        feed.set_capture_excluded(PageId::Main, true);
        feed.set_capture_excluded(PageId::Popup, false);
        feed.on_ready(PageId::Main);
        feed.on_ready(PageId::Popup);
        let posts = feed.set_hello(HelloInfo { sound_enabled: false, ..hello() });
        assert_eq!(posts.len(), 2);
        for post in posts {
            let value: Value = serde_json::from_str(&post.json).unwrap();
            assert_eq!(value["sound_enabled"], false);
            assert_eq!(value["capture_excluded"], post.page == PageId::Main);
        }
        feed.page_loading(PageId::Popup);
        let replay = feed.on_ready(PageId::Popup);
        let value: Value = serde_json::from_str(&replay[0]).unwrap();
        assert_eq!(value["sound_enabled"], false);
        assert_eq!(value["capture_excluded"], false);
    }

    #[test]
    fn each_page_is_told_about_its_own_window_capture_exclusion() {
        let excluded =
            |replay: &[String]| serde_json::from_str::<Value>(&replay[0]).unwrap()["capture_excluded"].clone();
        // The hello content's own flag does not count: a window is excluded only once its read-back says so.
        let mut feed = PageFeed::new(hello());
        assert_eq!(excluded(&feed.on_ready(PageId::Popup)), false, "not known yet");
        feed.set_capture_excluded(PageId::Main, true);
        feed.set_capture_excluded(PageId::Popup, false);
        assert_eq!(excluded(&feed.on_ready(PageId::Main)), true);
        assert_eq!(excluded(&feed.on_ready(PageId::Popup)), false, "the prompt window's read-back failed");
        // A reload keeps the window's value.
        feed.page_loading(PageId::Main);
        assert_eq!(excluded(&feed.on_ready(PageId::Main)), true);
    }
}
