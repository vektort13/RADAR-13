//! The probe's scenario catalogue: which simulator command line each
//! scenario runs and how its result is judged.
//!
//! Every scenario is one `r13-sim` invocation with explicit, safe options.
//! The aggregate simulator scenarios (`all-keyboard`, `all-clipboard`) are not
//! used: one capture per action keeps the attribution of every event simple.
//! `net-connect` is not run here; network coverage comes from the merged
//! `wfp-deny-retry` and `wfp-inbound-watch` experiments (module
//! [`crate::merge`]).

/// How a scenario's capture is judged (module [`crate::evaluate`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `clip-read-locale`: one read on the interactive station.
    ClipReadInteractive,
    /// `clip-read-missing`: one failing read on the interactive station.
    ClipReadFailed,
    /// `clip-probe-noread`: clipboard calls that read no data; no event expected.
    ClipInvisible,
    /// `clip-isolated` with writes, reads, an empty and a delayed render.
    ClipIsolated,
    /// `clip-relay`: the reader reads data of a living owner process.
    ClipRelay,
    /// `clip-relay --owner-exits`: the owner process is gone at the read.
    ClipRelayOwnerGone,
    /// `clip-relay --reader-ansi`: the reader also asks for `CF_TEXT`.
    ClipRelayConversion,
    /// `clip-relay --owner-delayed`: the owner renders for the reader.
    ClipRelayRender,
    /// `kbd-hook`: one no-op hook of the given type.
    KbdHook,
    /// `kbd-hook-fail`: one failing hook call (logged or not, by its error).
    KbdHookFail,
    /// `kbd-raw`: a Raw Input registration and its removal.
    KbdRaw,
    /// `kbd-poll`: key-state polling, results discarded.
    KbdPoll,
    /// `hotkey`: register and unregister a hot key; no event expected.
    Hotkey,
    /// `short-lived`: a child that lives for a moment.
    ShortLived,
}

/// One probe scenario.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scenario {
    /// Probe name (`r13-probe run --scenario NAME`).
    pub name: &'static str,
    /// Arguments passed to `r13-sim`, scenario name first.
    pub sim_args: &'static [&'static str],
    /// How the capture is judged.
    pub kind: Kind,
}

/// Hold time of hooks and Raw Input registrations, in milliseconds: long
/// enough to be a real registration, far below the lab's 1 s limit.
pub const HOLD_MS: &str = "50";

/// Every scenario, in the order `--all` and `matrix` run them.
pub const SCENARIOS: &[Scenario] = &[
    Scenario { name: "clip-read-locale", sim_args: &["clip-read-locale"], kind: Kind::ClipReadInteractive },
    Scenario { name: "clip-read-missing", sim_args: &["clip-read-missing"], kind: Kind::ClipReadFailed },
    Scenario { name: "clip-probe-noread", sim_args: &["clip-probe-noread"], kind: Kind::ClipInvisible },
    Scenario {
        name: "clip-isolated",
        sim_args: &["clip-isolated", "--ops", "write-text,read-text,read-missing,empty,write-delayed,read-twice"],
        kind: Kind::ClipIsolated,
    },
    Scenario { name: "clip-relay", sim_args: &["clip-relay"], kind: Kind::ClipRelay },
    Scenario {
        name: "clip-relay-owner-exits",
        sim_args: &["clip-relay", "--owner-exits"],
        kind: Kind::ClipRelayOwnerGone,
    },
    Scenario { name: "clip-relay-ansi", sim_args: &["clip-relay", "--reader-ansi"], kind: Kind::ClipRelayConversion },
    Scenario { name: "clip-relay-render", sim_args: &["clip-relay", "--owner-delayed"], kind: Kind::ClipRelayRender },
    Scenario {
        name: "kbd-hook-ll",
        sim_args: &["kbd-hook", "--type", "ll", "--hold-ms", HOLD_MS],
        kind: Kind::KbdHook,
    },
    Scenario {
        name: "kbd-hook-keyboard",
        sim_args: &["kbd-hook", "--type", "keyboard", "--hold-ms", HOLD_MS],
        kind: Kind::KbdHook,
    },
    Scenario {
        name: "kbd-hook-getmessage",
        sim_args: &["kbd-hook", "--type", "getmessage", "--hold-ms", HOLD_MS],
        kind: Kind::KbdHook,
    },
    Scenario {
        name: "kbd-hook-mouse-ll",
        sim_args: &["kbd-hook", "--type", "mouse-ll", "--hold-ms", HOLD_MS],
        kind: Kind::KbdHook,
    },
    Scenario {
        name: "kbd-hook-fail-global-only",
        sim_args: &["kbd-hook-fail", "--mode", "global-only"],
        kind: Kind::KbdHookFail,
    },
    Scenario {
        name: "kbd-hook-fail-invalid-id",
        sim_args: &["kbd-hook-fail", "--mode", "invalid-id"],
        kind: Kind::KbdHookFail,
    },
    Scenario { name: "kbd-raw", sim_args: &["kbd-raw", "--hold-ms", HOLD_MS], kind: Kind::KbdRaw },
    Scenario { name: "kbd-raw-sink", sim_args: &["kbd-raw", "--sink", "--hold-ms", HOLD_MS], kind: Kind::KbdRaw },
    Scenario { name: "kbd-poll", sim_args: &["kbd-poll"], kind: Kind::KbdPoll },
    Scenario { name: "hotkey", sim_args: &["hotkey"], kind: Kind::Hotkey },
    Scenario { name: "short-lived", sim_args: &["short-lived", "--ms", "100"], kind: Kind::ShortLived },
];

/// The scenario with this probe name.
pub fn find(name: &str) -> Option<&'static Scenario> {
    SCENARIOS.iter().find(|s| s.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_every_command_line_parses_in_the_simulator() {
        for (i, s) in SCENARIOS.iter().enumerate() {
            assert!(SCENARIOS[..i].iter().all(|o| o.name != s.name), "duplicate {}", s.name);
            let parsed = r13_sim::cli::parse(s.sim_args);
            assert!(matches!(parsed, Ok(r13_sim::cli::Invocation::Run(_))), "{}: {parsed:?}", s.name);
            assert_eq!(find(s.name), Some(s));
        }
        assert_eq!(find("all-keyboard"), None);
    }
}
