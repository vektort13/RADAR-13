use serde::{Deserialize, Serialize};

/// A sensitive ability of a program that RADAR-13 tracks and that a rule can
/// be about. One rule covers exactly one capability: trust is never granted
/// "for the whole application".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Capability {
    /// Network connections.
    #[serde(rename = "net")]
    Net,
    /// Reading the clipboard.
    #[serde(rename = "clip.read")]
    ClipRead,
    /// Writing the clipboard.
    #[serde(rename = "clip.write")]
    ClipWrite,
    /// Capturing the screen.
    #[serde(rename = "screen")]
    Screen,
    /// Installing a keyboard hook (`SetWindowsHookEx`).
    #[serde(rename = "kbd.hook")]
    KbdHook,
    /// Polling key state (`GetAsyncKeyState` and relatives).
    #[serde(rename = "kbd.poll")]
    KbdPoll,
    /// Registering for raw keyboard input (`RegisterRawInputDevices`).
    #[serde(rename = "kbd.raw")]
    KbdRaw,
    /// Providing or using remote access to this computer.
    #[serde(rename = "remote")]
    Remote,
    #[serde(rename = "cam")]
    Camera,
    #[serde(rename = "mic")]
    Microphone,
    /// Persisting across reboots (services, tasks, Run keys, WMI subscriptions).
    #[serde(rename = "autorun")]
    Autorun,
}

impl Capability {
    pub const ALL: [Capability; 11] = [
        Capability::Net,
        Capability::ClipRead,
        Capability::ClipWrite,
        Capability::Screen,
        Capability::KbdHook,
        Capability::KbdPoll,
        Capability::KbdRaw,
        Capability::Remote,
        Capability::Camera,
        Capability::Microphone,
        Capability::Autorun,
    ];

    /// The wire name, identical to the serde representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Capability::Net => "net",
            Capability::ClipRead => "clip.read",
            Capability::ClipWrite => "clip.write",
            Capability::Screen => "screen",
            Capability::KbdHook => "kbd.hook",
            Capability::KbdPoll => "kbd.poll",
            Capability::KbdRaw => "kbd.raw",
            Capability::Remote => "remote",
            Capability::Camera => "cam",
            Capability::Microphone => "mic",
            Capability::Autorun => "autorun",
        }
    }
}

/// What RADAR-13 is actually able to do about a capability in the running
/// build and configuration. Ordered from weakest to strongest.
///
/// The service reports this per capability in every [`crate::Heartbeat`]; the
/// UI words its buttons from it. A capability at `Warn` must never be offered
/// a button that claims to forbid the action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Enforcement {
    /// Not observed at all in this build: no sensor.
    None,
    /// Seen and recorded; the user is not interrupted.
    Observe,
    /// Seen, recorded and reported after the fact. The action already happened.
    Warn,
    /// After the fact the program's further activity can be restricted
    /// (for example its network access); the observed action is not undone.
    RestrictAfter,
    /// A restriction installed in advance acts before the operation completes.
    PreventBefore,
}

impl Enforcement {
    /// Every level, weakest first (declaration order).
    pub const ALL: [Enforcement; 5] = [
        Enforcement::None,
        Enforcement::Observe,
        Enforcement::Warn,
        Enforcement::RestrictAfter,
        Enforcement::PreventBefore,
    ];
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_names_match_serde() {
        for cap in Capability::ALL {
            let json = serde_json::to_string(&cap).unwrap();
            assert_eq!(json, format!("\"{}\"", cap.as_str()));
            let back: Capability = serde_json::from_str(&json).unwrap();
            assert_eq!(back, cap);
        }
    }

    #[test]
    fn enforcement_is_ordered() {
        assert!(Enforcement::None < Enforcement::Observe);
        assert!(Enforcement::Warn < Enforcement::RestrictAfter);
        assert!(Enforcement::RestrictAfter < Enforcement::PreventBefore);
    }
}
