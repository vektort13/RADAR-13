//! Classification of keyboard-related API calls, shared by risk scoring and
//! the dossier so that both read an observation the same way.
//!
//! The two yes/no questions are answered by the model and by nothing else:
//! "can this hook call see keystrokes" is `hook::call_sees_keystrokes`, and
//! "does this registration make the caller receive keyboard input" is
//! `raw_input::covers_keyboard` (with `raw_input::in_background` for the
//! delivery mode). This module only adds the finer classes that the weight
//! table distinguishes, and a unit test checks that the classes never
//! disagree with the model's answers.

use r13_model::{hook, raw_input};

/// What a `SetWindowsHookEx` call means for keyboard capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HookClass {
    /// `WH_KEYBOARD_LL`: every keystroke of the session, no DLL injection needed.
    LowLevel,
    /// `WH_JOURNALRECORD`: every input message of the session.
    JournalRecord,
    /// `WH_KEYBOARD`: keystrokes of the hooked threads.
    Keyboard,
    /// `WH_GETMESSAGE`: all posted messages of the hooked threads, keystrokes included.
    GetMessage,
    /// `WH_CBT`, `WH_MSGFILTER`, `WH_SYSMSGFILTER` or `WH_DEBUG` with a hook
    /// module outside Windows (`hook::filters_messages`): handed the key
    /// messages of the hooked threads on their way.
    MessageFilter,
    /// A hook call that cannot see keystrokes: recorded, never a keyboard capability.
    Other,
}

/// Classifies a hook call by its raw type and its module (`pstrLib`). The
/// result is [`HookClass::Other`] exactly when `hook::call_sees_keystrokes`
/// is `false` (pinned by a test).
pub(crate) fn hook_class(hook_type: i32, module: Option<&str>) -> HookClass {
    match hook_type {
        hook::WH_KEYBOARD_LL => HookClass::LowLevel,
        hook::WH_JOURNALRECORD => HookClass::JournalRecord,
        hook::WH_KEYBOARD => HookClass::Keyboard,
        hook::WH_GETMESSAGE => HookClass::GetMessage,
        _ if hook::call_sees_keystrokes(hook_type, module) => HookClass::MessageFilter,
        _ => HookClass::Other,
    }
}

/// What a `RegisterRawInputDevices` call means for keyboard capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RawInputClass {
    /// The registration does not cover keyboards.
    OtherDevice,
    /// `RIDEV_REMOVE`: a keyboard registration is being withdrawn.
    Remove,
    /// Keyboard input is delivered even while the caller is in the background,
    /// and the calling thread has no visible window.
    SinkHidden,
    /// Background delivery, and the calling thread has a visible window.
    SinkVisible,
    /// Keyboard input is delivered only while the caller is in the foreground.
    Foreground,
}

/// Classifies one `RAWINPUTDEVICE` entry.
///
/// 1. A removal (`RIDEV_REMOVE`) is [`RawInputClass::Remove`] when the same
///    parameters without the removal bit would cover keyboards, otherwise
///    [`RawInputClass::OtherDevice`]. The model's `covers_keyboard` is `false`
///    for every removal, so the question "was it a keyboard registration" is
///    asked with the bit cleared.
/// 2. Otherwise a registration for which `raw_input::covers_keyboard` is
///    `false` is [`RawInputClass::OtherDevice`].
/// 3. Otherwise the class follows `raw_input::in_background` and the number
///    of visible windows of the calling thread.
pub(crate) const fn raw_input_class(usage_page: u16, usage: u16, flags: u32, visible_windows: u32) -> RawInputClass {
    if flags & raw_input::RIDEV_REMOVE != 0 {
        return if raw_input::covers_keyboard(usage_page, usage, flags & !raw_input::RIDEV_REMOVE) {
            RawInputClass::Remove
        } else {
            RawInputClass::OtherDevice
        };
    }
    if !raw_input::covers_keyboard(usage_page, usage, flags) {
        return RawInputClass::OtherDevice;
    }
    if raw_input::in_background(flags) {
        if visible_windows == 0 { RawInputClass::SinkHidden } else { RawInputClass::SinkVisible }
    } else {
        RawInputClass::Foreground
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FOREIGN: Option<&str> = Some(r"C:\Users\u\AppData\Local\Temp\k.dll");
    const WINDOWS: Option<&str> = Some(r"C:\Windows\System32\msctf.dll");

    #[test]
    fn hook_types() {
        assert_eq!(hook_class(13, None), HookClass::LowLevel);
        assert_eq!(hook_class(2, None), HookClass::Keyboard);
        assert_eq!(hook_class(3, None), HookClass::GetMessage);
        assert_eq!(hook_class(0, None), HookClass::JournalRecord);
        assert_eq!(hook_class(hook::WH_MOUSE_LL, FOREIGN), HookClass::Other);
        assert_eq!(hook_class(1, FOREIGN), HookClass::Other, "WH_JOURNALPLAYBACK injects input, it does not see it");
        assert_eq!(hook_class(i32::MIN, FOREIGN), HookClass::Other);
        assert_eq!(hook::name(hook::WH_JOURNALRECORD), Some("WH_JOURNALRECORD"));
        for hook_type in [hook::WH_CBT, hook::WH_MSGFILTER, hook::WH_SYSMSGFILTER, hook::WH_DEBUG] {
            assert_eq!(hook_class(hook_type, FOREIGN), HookClass::MessageFilter, "{hook_type}");
            assert_eq!(hook_class(hook_type, WINDOWS), HookClass::Other, "{hook_type}");
            assert_eq!(hook_class(hook_type, None), HookClass::Other, "{hook_type}");
        }
    }

    #[test]
    fn hook_classes_agree_with_the_model() {
        // Every documented hook type, a wide band around them, and the extremes.
        let candidates = (-4096..=4096).chain([i32::MIN, i32::MIN + 1, i32::MAX - 1, i32::MAX]);
        let mut keystroke_types = 0;
        for hook_type in candidates {
            for module in [None, WINDOWS, FOREIGN] {
                let sees = hook::call_sees_keystrokes(hook_type, module);
                assert_eq!(hook_class(hook_type, module) != HookClass::Other, sees, "hook type {hook_type}");
                keystroke_types += u32::from(sees && module == FOREIGN);
            }
        }
        assert_eq!(keystroke_types, 8, "the weight table has rows for exactly eight keystroke-seeing types");
    }

    #[test]
    fn keyboard_and_keypad_usages_are_keyboards() {
        assert_eq!(raw_input_class(1, 6, 0, 1), RawInputClass::Foreground);
        assert_eq!(raw_input_class(1, 7, 0, 0), RawInputClass::Foreground);
        assert_eq!(raw_input_class(1, 6, raw_input::RIDEV_NOLEGACY, 1), RawInputClass::Foreground);
    }

    #[test]
    fn sink_flags_split_on_window_visibility() {
        let nolegacy = raw_input::RIDEV_NOLEGACY;
        assert_eq!(raw_input_class(1, 6, raw_input::RIDEV_INPUTSINK, 0), RawInputClass::SinkHidden);
        assert_eq!(raw_input_class(1, 6, raw_input::RIDEV_INPUTSINK, 2), RawInputClass::SinkVisible);
        assert_eq!(raw_input_class(1, 6, raw_input::RIDEV_EXINPUTSINK, 0), RawInputClass::SinkHidden);
        assert_eq!(raw_input_class(1, 6, raw_input::RIDEV_EXINPUTSINK | nolegacy, 1), RawInputClass::SinkVisible);
    }

    #[test]
    fn remove_wins_over_sink() {
        let flags = raw_input::RIDEV_REMOVE | raw_input::RIDEV_INPUTSINK;
        assert_eq!(raw_input_class(1, 6, flags, 0), RawInputClass::Remove);
        // Withdrawing a page-wide registration of the generic page withdraws keyboards too.
        assert_eq!(
            raw_input_class(1, 0, raw_input::RIDEV_REMOVE | raw_input::RIDEV_PAGEONLY, 0),
            RawInputClass::Remove
        );
    }

    #[test]
    fn other_devices_are_not_keyboards() {
        // Mouse, gamepad, a vendor page, and a keyboard usage number on another page.
        assert_eq!(raw_input_class(1, 2, raw_input::RIDEV_INPUTSINK, 0), RawInputClass::OtherDevice);
        assert_eq!(raw_input_class(1, 5, raw_input::RIDEV_INPUTSINK, 0), RawInputClass::OtherDevice);
        assert_eq!(raw_input_class(0xFF00, 6, raw_input::RIDEV_INPUTSINK, 0), RawInputClass::OtherDevice);
        assert_eq!(raw_input_class(12, 6, 0, 0), RawInputClass::OtherDevice);
        // Removing a mouse registration is still "other device".
        assert_eq!(raw_input_class(1, 2, raw_input::RIDEV_REMOVE, 0), RawInputClass::OtherDevice);
    }

    #[test]
    fn page_only_registration_covers_keyboards() {
        let page_only = raw_input::RIDEV_PAGEONLY;
        assert_eq!(raw_input_class(1, 0, page_only, 1), RawInputClass::Foreground);
        assert_eq!(raw_input_class(1, 0, page_only | raw_input::RIDEV_INPUTSINK, 0), RawInputClass::SinkHidden);
        // The whole of another page does not.
        assert_eq!(raw_input_class(12, 0, page_only | raw_input::RIDEV_INPUTSINK, 0), RawInputClass::OtherDevice);
        // Usage 0 without page-only mode is not a keyboard.
        assert_eq!(raw_input_class(1, 0, raw_input::RIDEV_INPUTSINK, 0), RawInputClass::OtherDevice);
    }

    #[test]
    fn excluded_keyboard_collection_is_not_a_capture() {
        assert_eq!(raw_input_class(1, 6, raw_input::RIDEV_EXCLUDE, 0), RawInputClass::OtherDevice);
        // NOLEGACY contains the EXCLUDE bit but is a different mode.
        let flags = raw_input::RIDEV_NOLEGACY | raw_input::RIDEV_INPUTSINK;
        assert_eq!(raw_input_class(1, 6, flags, 0), RawInputClass::SinkHidden);
    }

    #[test]
    fn raw_input_classes_agree_with_the_model() {
        let flag_sets = [
            0,
            raw_input::RIDEV_REMOVE,
            raw_input::RIDEV_EXCLUDE,
            raw_input::RIDEV_PAGEONLY,
            raw_input::RIDEV_NOLEGACY,
            raw_input::RIDEV_INPUTSINK,
            raw_input::RIDEV_EXINPUTSINK,
        ];
        for usage_page in [0u16, 1, 12, 0xFF00] {
            for usage in [0u16, 2, 6, 7, 8] {
                for a in flag_sets {
                    for b in flag_sets {
                        let flags = a | b;
                        for visible in [0u32, 1] {
                            let class = raw_input_class(usage_page, usage, flags, visible);
                            let covers = raw_input::covers_keyboard(usage_page, usage, flags);
                            let receives = !matches!(class, RawInputClass::OtherDevice | RawInputClass::Remove);
                            assert_eq!(receives, covers, "page {usage_page} usage {usage} flags {flags:#x}");
                            if covers {
                                let sink = matches!(class, RawInputClass::SinkHidden | RawInputClass::SinkVisible);
                                assert_eq!(sink, raw_input::in_background(flags));
                            }
                        }
                    }
                }
            }
        }
    }
}
