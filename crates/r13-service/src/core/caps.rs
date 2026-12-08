//! The capability table: what the product can do about each capability
//! right now, computed from the live health of the sensors. Sent in every
//! heartbeat, and the only basis on which prompts offer restrictions.
//!
//! A sensor is *delivering* when its state is `Working` or `Partial`
//! (`Partial`: it delivers, with known loss). With that:
//!
//! | capability | enforcement | sources |
//! |---|---|---|
//! | `clip.read`, `clip.write` | `RestrictAfter` while the clipboard sensor and WFP deliver; `Warn` while only the clipboard sensor delivers; `None` otherwise | clipboard (+ WFP) |
//! | `kbd.hook`, `kbd.poll`, `kbd.raw` | the same with the keyboard sensor | keyboard (+ WFP) |
//! | `net` | `PreventBefore` while WFP delivers; `None` otherwise | WFP |
//! | `remote` | `Observe` while the session sensor delivers; `None` otherwise | WTS |
//! | `screen`, `cam`, `mic`, `autorun` | `None`: this build has no sensor for them | none |
//!
//! What the levels mean, and do not mean:
//!
//! * `RestrictAfter` for clipboard and keyboard capabilities: the read or the
//!   hook has already happened and cannot be undone or prevented; what the
//!   product can do afterwards is restrict the program's **network**. It
//!   never blocks a clipboard read or a keystroke.
//! * `PreventBefore` for `net` is true only for programs the user restricted:
//!   the filtering platform blocks the programs on the blocked list before
//!   their connection is made. Every other program's network traffic is not
//!   filtered and not observed.
//! * `Observe` for `remote`: the product sees remote sessions appear; it
//!   cannot end or prevent them.
//!
//! The source `wfp_inbound` (inbound drops of other filters, since model v4)
//! changes no row: it observes what Windows' own filters dropped and lets
//! the product prevent nothing, so `net` depends on `wfp` alone. Its state
//! is in the heartbeat's source list.

use r13_model::{Capability, CapabilityStatus, Enforcement, SourceHealth, SourceId, SourceState};

/// Whether a sensor in this state delivers events.
pub const fn delivering(state: SourceState) -> bool {
    matches!(state, SourceState::Working | SourceState::Partial)
}

/// The table for the given sensor health, one row per capability in
/// `Capability::ALL` order. A sensor missing from `health` counts as not
/// delivering.
pub fn capability_table(health: &[SourceHealth]) -> Vec<CapabilityStatus> {
    let up = |source: SourceId| health.iter().any(|h| h.source == source && delivering(h.state));
    let wfp = up(SourceId::Wfp);
    let after = |sensor: SourceId| -> (Enforcement, Vec<SourceId>) {
        match (up(sensor), wfp) {
            (true, true) => (Enforcement::RestrictAfter, vec![sensor, SourceId::Wfp]),
            (true, false) => (Enforcement::Warn, vec![sensor]),
            (false, _) => (Enforcement::None, vec![sensor]),
        }
    };
    Capability::ALL
        .into_iter()
        .map(|capability| {
            let (enforcement, sources) = match capability {
                Capability::ClipRead | Capability::ClipWrite => after(SourceId::Win32kClipboard),
                Capability::KbdHook | Capability::KbdPoll | Capability::KbdRaw => after(SourceId::Win32kKeyboard),
                Capability::Net => {
                    (if wfp { Enforcement::PreventBefore } else { Enforcement::None }, vec![SourceId::Wfp])
                }
                Capability::Remote => {
                    (if up(SourceId::Wts) { Enforcement::Observe } else { Enforcement::None }, vec![SourceId::Wts])
                }
                Capability::Autorun => (
                    if up(SourceId::Persistence) { Enforcement::Observe } else { Enforcement::None },
                    vec![SourceId::Persistence],
                ),
                Capability::Screen | Capability::Camera | Capability::Microphone => (Enforcement::None, Vec::new()),
            };
            CapabilityStatus { capability, enforcement, sources }
        })
        .collect()
}

/// The enforcement of one capability in a table (`None` when missing).
pub fn enforcement_of(table: &[CapabilityStatus], capability: Capability) -> Enforcement {
    table.iter().find(|row| row.capability == capability).map_or(Enforcement::None, |row| row.enforcement)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn health(states: &[(SourceId, SourceState)]) -> Vec<SourceHealth> {
        states
            .iter()
            .map(|(source, state)| SourceHealth {
                source: *source,
                state: *state,
                since_utc_ms: 0,
                last_event_utc_ms: None,
                last_selftest_utc_ms: None,
                lost_events: 0,
                reason: "ok".to_string(),
            })
            .collect()
    }

    #[test]
    fn every_state_of_every_sensor() {
        use SourceState::*;
        for clip in [Working, Partial, Stale, Unavailable, IntegrityUnverified] {
            for wfp in [Working, Partial, Stale, Unavailable, IntegrityUnverified] {
                let table = capability_table(&health(&[(SourceId::Win32kClipboard, clip), (SourceId::Wfp, wfp)]));
                let clip_up = matches!(clip, Working | Partial);
                let wfp_up = matches!(wfp, Working | Partial);
                let expected = match (clip_up, wfp_up) {
                    (true, true) => Enforcement::RestrictAfter,
                    (true, false) => Enforcement::Warn,
                    (false, _) => Enforcement::None,
                };
                assert_eq!(enforcement_of(&table, Capability::ClipRead), expected, "{clip:?} {wfp:?}");
                assert_eq!(enforcement_of(&table, Capability::ClipWrite), expected);
                assert_eq!(
                    enforcement_of(&table, Capability::Net),
                    if wfp_up { Enforcement::PreventBefore } else { Enforcement::None }
                );
                assert_eq!(enforcement_of(&table, Capability::KbdHook), Enforcement::None, "keyboard sensor absent");
            }
        }
    }

    #[test]
    fn rows_cover_every_capability_once_and_unsupported_ones_are_none() {
        let table = capability_table(&health(&[
            (SourceId::Win32kKeyboard, SourceState::Working),
            (SourceId::Wts, SourceState::Working),
        ]));
        assert_eq!(table.iter().map(|row| row.capability).collect::<Vec<_>>(), Capability::ALL.to_vec());
        assert_eq!(enforcement_of(&table, Capability::KbdRaw), Enforcement::Warn);
        assert_eq!(enforcement_of(&table, Capability::Remote), Enforcement::Observe);
        for capability in [Capability::Screen, Capability::Camera, Capability::Microphone, Capability::Autorun] {
            assert_eq!(enforcement_of(&table, capability), Enforcement::None);
        }
        assert_eq!(enforcement_of(&[], Capability::Net), Enforcement::None);
    }
}
