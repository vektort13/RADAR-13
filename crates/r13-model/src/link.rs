//! The six words that say whether the UI may show what the service last
//! said as live.
//!
//! The UI side checks every `Welcome`, `Status` and `Heartbeat` it receives
//! (the freshness guard, `r13_journal::freshness`) and reduces the state of
//! the link to one [`LinkFreshness`] word. The UI host hands the word to the
//! page, the page localises it, and the documentation explains it. The
//! rustdoc of each variant below is the **normative definition** of the
//! word: the guard produces it under exactly these conditions and every
//! text built from it (dictionaries, page wording, documentation) must say
//! exactly this, no more and no less.
//!
//! Terms used in the definitions:
//!
//! * *handshake*: a `Welcome` (answer to `Hello`) or a `Status` (answer to
//!   `GetStatus`); both echo a one-time challenge chosen by the UI;
//! * *verified*: a handshake whose echoed challenge is the one sent for that
//!   very request and whose numbers are in the documented ranges;
//! * *service instance*: the pair (`boot`, `generation`) of a heartbeat;
//! * *beat*: the per-instance heartbeat counter, strictly increasing on one
//!   connection across `Welcome`, `Status` and `Heartbeat`;
//! * `stale_after_ms`: the guard's silence threshold, 5000 ms by default
//!   (five missed heartbeats at one heartbeat per second).
//!
//! What a word does NOT say: `ok` means fresh and in order, not good; the
//! content of the heartbeat (source states, journal head) is judged by the
//! page, not by these words. None of the words authenticates the service:
//! that is the job of the pipe security (who owns the pipe, which image
//! serves it), reported with the `pipe.*` reason codes.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Whether the link to the service is fresh, and if not, why. Serialised in
/// snake case: `ok`, `no_heartbeat`, `stale_heartbeat`, `generation_changed`,
/// `challenge_failed`, `disconnected`. See the
/// [module documentation](crate::link) for the terms.
///
/// Exactly one word applies at any moment. `ok` is the only word under which
/// data may be shown as live; under every other word what is on screen is at
/// best old data and must be marked as such.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkFreshness {
    /// A connection exists, a handshake was verified on it, no freshness
    /// rule has been broken since, and the newest accepted message is at
    /// most `stale_after_ms` old (at exactly `stale_after_ms` it is still
    /// fresh).
    Ok,
    /// A connection exists but no handshake has been verified on it yet
    /// (the connection was just opened and the `Welcome` has not been
    /// accepted), or a pushed heartbeat arrived before any verified
    /// handshake. Nothing received may be shown as current. Ends with the
    /// first verified handshake or with the connection.
    NoHeartbeat,
    /// What is on screen is old. Either the link was verified but nothing
    /// acceptable arrived for more than `stale_after_ms` (the service fell
    /// silent; the next acceptable heartbeat makes the link `ok` again), or a
    /// message arrived whose beat was not strictly greater than the last
    /// accepted one or lay outside `1..=2^53-1` (a duplicate, out-of-order or
    /// replayed message; this lasts until a new handshake is verified or the
    /// connection ends).
    StaleHeartbeat,
    /// A pushed heartbeat named another service instance (`boot` or
    /// `generation`) than the verified one, or a handshake carried a
    /// generation outside `1..=2^53-1`. A restart is believed only from a
    /// verified handshake; until one arrives nothing may be shown as
    /// current. Lasts until a new handshake is verified or the connection
    /// ends.
    GenerationChanged,
    /// A `Welcome` or `Status` did not prove that it answers this client's
    /// request: its echoed challenge differs from the one sent, it arrived
    /// although no request was outstanding, or the challenge sent was
    /// unusable (empty, longer than 256 bytes, or the same as the one of the
    /// last accepted handshake). Lasts until a new handshake is verified or
    /// the connection ends.
    ChallengeFailed,
    /// No connection to the service: before the first connection, after the
    /// pipe closed or failed, and between reconnect attempts. The pipe-level
    /// cause, when there is one, is a `pipe.*` or `link.*` reason code.
    Disconnected,
}

impl LinkFreshness {
    /// Every word, in the order of the documentation.
    pub const ALL: [LinkFreshness; 6] = [
        LinkFreshness::Ok,
        LinkFreshness::NoHeartbeat,
        LinkFreshness::StaleHeartbeat,
        LinkFreshness::GenerationChanged,
        LinkFreshness::ChallengeFailed,
        LinkFreshness::Disconnected,
    ];

    /// The serialised word, identical to the serde representation.
    pub const fn as_str(&self) -> &'static str {
        match self {
            LinkFreshness::Ok => "ok",
            LinkFreshness::NoHeartbeat => "no_heartbeat",
            LinkFreshness::StaleHeartbeat => "stale_heartbeat",
            LinkFreshness::GenerationChanged => "generation_changed",
            LinkFreshness::ChallengeFailed => "challenge_failed",
            LinkFreshness::Disconnected => "disconnected",
        }
    }
}

impl fmt::Display for LinkFreshness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_six_words_and_their_serde_form() {
        let words: Vec<String> = LinkFreshness::ALL.iter().map(|w| serde_json::to_string(w).unwrap()).collect();
        assert_eq!(
            words,
            [
                r#""ok""#,
                r#""no_heartbeat""#,
                r#""stale_heartbeat""#,
                r#""generation_changed""#,
                r#""challenge_failed""#,
                r#""disconnected""#
            ]
        );
        for word in LinkFreshness::ALL {
            assert_eq!(serde_json::to_string(&word).unwrap(), format!("\"{}\"", word.as_str()));
            assert_eq!(word.to_string(), word.as_str());
            let back: LinkFreshness = serde_json::from_str(&format!("\"{word}\"")).unwrap();
            assert_eq!(back, word);
            // Exhaustive: a new word must be added to `ALL` and to the documentation.
            match word {
                LinkFreshness::Ok
                | LinkFreshness::NoHeartbeat
                | LinkFreshness::StaleHeartbeat
                | LinkFreshness::GenerationChanged
                | LinkFreshness::ChallengeFailed
                | LinkFreshness::Disconnected => {}
            }
        }
        assert!(serde_json::from_str::<LinkFreshness>(r#""fine""#).is_err());
        assert!(serde_json::from_str::<LinkFreshness>(r#""Ok""#).is_err());
    }
}
