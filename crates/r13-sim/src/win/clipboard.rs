//! Clipboard calls, split by what they can touch.
//!
//! # Two classes of function
//!
//! *Metadata functions* can run on any window station, including the
//! interactive one. None of them looks at clipboard data:
//!
//! * [`open`] / [`OpenClipboardGuard::close`], [`sequence_number`],
//!   [`register_format`], [`add_listener`] / [`remove_listener`];
//! * [`probe_format_available`] and [`probe_count_formats`] make the call
//!   and throw the answer away;
//! * [`OpenClipboardGuard::request_handle`] calls `GetClipboardData` and
//!   keeps only "a handle came back / it did not". The handle is never
//!   locked, sized or dereferenced. Scenarios call it on the interactive
//!   station only for `CF_LOCALE` and for the never-written format.
//!
//! *Content functions* write, empty or read text. Each takes a
//! `&PrivateStation` (so it cannot be called by code that never attached to
//! a private window station) and starts with
//! [`station::verify_attached`]; on failure it returns
//! [`ContentError::Refused`] without calling any clipboard API:
//!
//! * [`OpenClipboardGuard::empty`] — `EmptyClipboard`;
//! * [`OpenClipboardGuard::set_lab_text`] — `SetClipboardData(CF_UNICODETEXT, h)`
//!   where `h` is a movable global block holding the UTF-16 constant
//!   `"RADAR13-LAB"` and its terminator (24 bytes);
//! * [`OpenClipboardGuard::set_delayed_text`] — `SetClipboardData(CF_UNICODETEXT, NULL)`;
//! * [`OpenClipboardGuard::read_lab_text`] — `GetClipboardData(CF_UNICODETEXT)`,
//!   then compares the first 12 UTF-16 units of the block, in place, with the
//!   constant and returns only the boolean. Nothing is copied out;
//! * [`render_lab_text`] — the `WM_RENDERFORMAT` answer: the same
//!   `SetClipboardData` as `set_lab_text`, without opening the clipboard
//!   (the requester holds it open);
//! * [`owner_pid`] — `GetClipboardOwner` + `GetWindowThreadProcessId`.
//!
//! The only data this module can ever put on a clipboard is
//! [`limits::LAB_TEXT`]; no function takes text from a caller.

use std::marker::PhantomData;

use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND};
use windows::Win32::System::DataExchange::{
    AddClipboardFormatListener, CloseClipboard, CountClipboardFormats, EmptyClipboard, GetClipboardData,
    GetClipboardOwner, GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW,
    RemoveClipboardFormatListener, SetClipboardData,
};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock};
use windows::Win32::System::Ole::{CF_LOCALE, CF_TEXT, CF_UNICODETEXT};
use windows::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId;
use windows::core::PCWSTR;

use super::station::{self, PrivateStation};
use super::{WinResult, clear_last_error, last_error, wide, win};
use crate::error::SimError;
use crate::limits;

/// `CF_UNICODETEXT` (13).
pub(crate) const CF_UNICODETEXT_ID: u32 = CF_UNICODETEXT.0 as u32;
/// `CF_LOCALE` (16): a language identifier, the only standard format ever
/// requested on the interactive station.
pub(crate) const CF_LOCALE_ID: u32 = CF_LOCALE.0 as u32;
/// `CF_TEXT` (1): requested (handle only) by the `clip-relay --reader-ansi`
/// reader on its private station, where Windows synthesizes it from the
/// constant `CF_UNICODETEXT`. Never requested on the interactive station.
pub(crate) const CF_TEXT_ID: u32 = CF_TEXT.0 as u32;

/// Failure of a content function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ContentError {
    /// The private-station check failed; no clipboard API was called.
    Refused(SimError),
    /// The clipboard API was called and failed with this last-error code.
    Api(u32),
}

/// What the `WM_RENDERFORMAT` handler did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RenderOutcome {
    /// `SetClipboardData` succeeded.
    Rendered,
    /// A call failed with this last-error code.
    Failed(u32),
    /// The private-station check failed; nothing was written.
    Refused,
}

/// `GetClipboardSequenceNumber`. 0 means the station denies clipboard access.
pub(crate) fn sequence_number() -> u32 {
    // SAFETY: no preconditions; returns a counter.
    unsafe { GetClipboardSequenceNumber() }
}

/// `RegisterClipboardFormatW`. Returns the format identifier (0xC000..=0xFFFF).
pub(crate) fn register_format(name: &str) -> WinResult<u32> {
    let name_w = wide(name);
    // SAFETY: `name_w` is a NUL-terminated UTF-16 string that outlives the call.
    let id = unsafe { RegisterClipboardFormatW(PCWSTR(name_w.as_ptr())) };
    if id == 0 { Err(last_error()) } else { Ok(id) }
}

/// `IsClipboardFormatAvailable(format)`; the answer is discarded.
pub(crate) fn probe_format_available(format: u32) {
    // SAFETY: no preconditions; the result is dropped unseen.
    let _ = unsafe { IsClipboardFormatAvailable(format) };
}

/// `CountClipboardFormats()`; the answer is discarded.
pub(crate) fn probe_count_formats() {
    // SAFETY: no preconditions; the result is dropped unseen.
    let _ = unsafe { CountClipboardFormats() };
}

/// `AddClipboardFormatListener(window)`.
pub(crate) fn add_listener(window: HWND) -> WinResult<()> {
    // SAFETY: an invalid window handle makes the call fail, nothing else.
    win(unsafe { AddClipboardFormatListener(window) })
}

/// `RemoveClipboardFormatListener(window)`.
pub(crate) fn remove_listener(window: HWND) -> WinResult<()> {
    // SAFETY: an invalid window handle makes the call fail, nothing else.
    win(unsafe { RemoveClipboardFormatListener(window) })
}

/// `OpenClipboard(owner)`. The clipboard is closed when the guard is dropped
/// or [`OpenClipboardGuard::close`]d. Not `Send`: the clipboard is open for
/// the calling thread.
pub(crate) fn open(owner: Option<HWND>) -> WinResult<OpenClipboardGuard> {
    // SAFETY: a null or invalid owner is allowed by the API (null means "no owner window").
    win(unsafe { OpenClipboard(owner) })?;
    Ok(OpenClipboardGuard { closed: false, _not_send: PhantomData })
}

/// An open clipboard. See [`open`].
#[derive(Debug)]
pub(crate) struct OpenClipboardGuard {
    closed: bool,
    _not_send: PhantomData<*const ()>,
}

impl OpenClipboardGuard {
    /// `CloseClipboard()`, reporting its result.
    pub(crate) fn close(mut self) -> WinResult<()> {
        self.closed = true;
        // SAFETY: this thread opened the clipboard (the guard is not Send) and has not closed it yet.
        win(unsafe { CloseClipboard() })
    }

    /// `GetClipboardData(format)`, keeping only whether a handle came back.
    /// The handle belongs to the clipboard and is not touched in any way.
    pub(crate) fn request_handle(&self, format: u32) -> WinResult<()> {
        // SAFETY: the clipboard is open by this thread; the returned handle
        // is neither dereferenced nor freed.
        win(unsafe { GetClipboardData(format) }).map(|_handle| ())
    }

    /// `EmptyClipboard()`. Private station only.
    pub(crate) fn empty(&self, _station: &PrivateStation) -> Result<(), ContentError> {
        station::verify_attached().map_err(ContentError::Refused)?;
        // SAFETY: the clipboard is open by this thread.
        win(unsafe { EmptyClipboard() }).map_err(ContentError::Api)
    }

    /// `SetClipboardData(CF_UNICODETEXT, "RADAR13-LAB")`. Private station only.
    pub(crate) fn set_lab_text(&self, _station: &PrivateStation) -> Result<(), ContentError> {
        station::verify_attached().map_err(ContentError::Refused)?;
        set_lab_text_unchecked().map_err(ContentError::Api)
    }

    /// `SetClipboardData(CF_UNICODETEXT, NULL)`: promise the text, deliver it
    /// on `WM_RENDERFORMAT`. Private station only.
    pub(crate) fn set_delayed_text(&self, _station: &PrivateStation) -> Result<(), ContentError> {
        station::verify_attached().map_err(ContentError::Refused)?;
        clear_last_error();
        // SAFETY: the clipboard is open by this thread; a null handle is the
        // documented way to announce delayed rendering.
        let error = match unsafe { SetClipboardData(CF_UNICODETEXT_ID, None) } {
            Ok(_) => return Ok(()),
            Err(e) => super::code_of(&e),
        };
        // With a null data handle the function returns null on success as
        // well. Success is recognised by its effect: no error was set and
        // the format is now announced on the (private) clipboard.
        // SAFETY: no preconditions.
        let announced = unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT_ID) }.is_ok();
        if error == 0 && announced { Ok(()) } else { Err(ContentError::Api(error)) }
    }

    /// `GetClipboardData(CF_UNICODETEXT)` and compare with the constant.
    /// Returns whether the clipboard text is exactly `"RADAR13-LAB"`.
    /// Private station only; nothing is copied out of the clipboard block.
    pub(crate) fn read_lab_text(&self, _station: &PrivateStation) -> Result<bool, ContentError> {
        station::verify_attached().map_err(ContentError::Refused)?;
        // SAFETY: the clipboard is open by this thread.
        let handle = win(unsafe { GetClipboardData(CF_UNICODETEXT_ID) }).map_err(ContentError::Api)?;
        let block = HGLOBAL(handle.0);
        let expected = wide(limits::LAB_TEXT);
        // SAFETY: `block` is a global memory handle owned by the clipboard,
        // valid while the clipboard stays open (it is: `self` is alive).
        let size = unsafe { GlobalSize(block) };
        // SAFETY: as above; the matching GlobalUnlock is below.
        let data = unsafe { GlobalLock(block) }.cast::<u16>().cast_const();
        if data.is_null() {
            return Err(ContentError::Api(last_error()));
        }
        let matches = size >= std::mem::size_of_val(expected.as_slice()) && {
            // SAFETY: the block is locked and at least `size` bytes long, and
            // `expected.len()` UTF-16 units fit in it (checked just above).
            // Global blocks are aligned for any scalar type.
            let found = unsafe { std::slice::from_raw_parts(data, expected.len()) };
            found == expected.as_slice()
        };
        // SAFETY: balances the GlobalLock above. A "failure" with last error
        // 0 only means the lock count reached zero.
        let _ = unsafe { GlobalUnlock(block) };
        Ok(matches)
    }
}

impl Drop for OpenClipboardGuard {
    fn drop(&mut self) {
        if !self.closed {
            // SAFETY: this thread opened the clipboard and has not closed it yet.
            let _ = unsafe { CloseClipboard() };
        }
    }
}

/// A movable global memory block, freed on drop unless handed to the clipboard.
struct GlobalBlock(HGLOBAL);

impl Drop for GlobalBlock {
    fn drop(&mut self) {
        // SAFETY: the block was allocated by GlobalAlloc, is owned by this
        // value and is freed exactly once.
        let _ = unsafe { GlobalFree(Some(self.0)) };
    }
}

/// A fresh global block holding the lab text as NUL-terminated UTF-16.
fn lab_text_block() -> WinResult<GlobalBlock> {
    let text = wide(limits::LAB_TEXT);
    // SAFETY: plain allocation request.
    let block = GlobalBlock(win(unsafe { GlobalAlloc(GMEM_MOVEABLE, std::mem::size_of_val(text.as_slice())) })?);
    // SAFETY: `block` is a live movable block; the matching GlobalUnlock is below.
    let target = unsafe { GlobalLock(block.0) }.cast::<u16>();
    if target.is_null() {
        return Err(last_error());
    }
    // SAFETY: the block was allocated with exactly `size_of_val(text)` bytes
    // and is locked; source and target are distinct allocations; global
    // blocks are aligned for any scalar type.
    unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), target, text.len()) };
    // SAFETY: balances the GlobalLock above.
    let _ = unsafe { GlobalUnlock(block.0) };
    Ok(block)
}

/// `SetClipboardData(CF_UNICODETEXT, <lab text>)` without the station check.
/// Private to this module; both callers perform the check first.
fn set_lab_text_unchecked() -> WinResult<()> {
    let block = lab_text_block()?;
    // SAFETY: the clipboard is open (by this thread, or by the requester of
    // a WM_RENDERFORMAT this thread is answering) and `block` is a live
    // movable global block.
    match unsafe { SetClipboardData(CF_UNICODETEXT_ID, Some(HANDLE(block.0.0))) } {
        Ok(_) => {
            // The system owns the block now; it must not be freed here.
            std::mem::forget(block);
            Ok(())
        }
        Err(e) => Err(super::code_of(&e)),
    }
}

/// The answer to `WM_RENDERFORMAT(CF_UNICODETEXT)`: put the lab text on the
/// clipboard the requester holds open. Verifies the private station first.
/// Called from the window procedure: never panics.
pub(crate) fn render_lab_text() -> RenderOutcome {
    if station::verify_attached().is_err() {
        return RenderOutcome::Refused;
    }
    match set_lab_text_unchecked() {
        Ok(()) => RenderOutcome::Rendered,
        Err(code) => RenderOutcome::Failed(code),
    }
}

/// PID of the process that owns the clipboard owner window, `None` when the
/// clipboard has no owner. Private station only.
pub(crate) fn owner_pid(_station: &PrivateStation) -> Result<Option<u32>, ContentError> {
    station::verify_attached().map_err(ContentError::Refused)?;
    clear_last_error();
    // SAFETY: no preconditions.
    let owner = match unsafe { GetClipboardOwner() } {
        Ok(window) => window,
        // A null owner with last error 0 means "no owner".
        Err(e) if e.code().0 == 0 => return Ok(None),
        Err(e) => return Err(ContentError::Api(super::code_of(&e))),
    };
    let mut pid = 0u32;
    // SAFETY: `pid` is a live u32; an invalid window makes the call return 0.
    let thread = unsafe { GetWindowThreadProcessId(owner, Some(&mut pid)) };
    if thread == 0 { Err(ContentError::Api(last_error())) } else { Ok(Some(pid)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    // These tests run on the station the developer works on. They call
    // metadata functions only and never open the clipboard for longer than
    // one statement; content functions cannot even be named here without a
    // `PrivateStation`, which the test process never has.

    #[test]
    fn format_constants() {
        assert_eq!(CF_UNICODETEXT_ID, 13);
        assert_eq!(CF_LOCALE_ID, 16);
    }

    #[test]
    fn the_absent_format_registers_to_a_stable_private_id() {
        let first = register_format(limits::ABSENT_FORMAT_NAME).expect("register");
        let second = register_format(limits::ABSENT_FORMAT_NAME).expect("register");
        assert_eq!(first, second, "same name, same atom: no new atom per run");
        assert!((0xC000..=0xFFFF).contains(&first), "{first:#x}");
    }

    #[test]
    fn sequence_number_is_readable_and_probes_return_nothing() {
        let _ = sequence_number();
        probe_count_formats();
        probe_format_available(CF_UNICODETEXT_ID);
    }

    #[test]
    fn listener_on_an_invalid_window_fails_cleanly() {
        let nothing = HWND(std::ptr::null_mut());
        assert!(add_listener(nothing).is_err());
        assert!(remove_listener(nothing).is_err());
    }

    #[test]
    fn render_is_refused_without_a_private_station() {
        assert_eq!(render_lab_text(), RenderOutcome::Refused);
    }

    #[test]
    fn lab_text_block_holds_exactly_the_constant() {
        let block = lab_text_block().expect("block");
        // SAFETY: the block is live; plain size query.
        let size = unsafe { GlobalSize(block.0) };
        assert!(size >= (limits::LAB_TEXT.len() + 1) * 2);
        // SAFETY: the block is live; unlocked below.
        let data = unsafe { GlobalLock(block.0) }.cast::<u16>().cast_const();
        assert!(!data.is_null());
        // SAFETY: the block holds at least LAB_TEXT.len() + 1 units (asserted above).
        let units = unsafe { std::slice::from_raw_parts(data, limits::LAB_TEXT.len() + 1) };
        assert_eq!(String::from_utf16_lossy(&units[..limits::LAB_TEXT.len()]), "RADAR13-LAB");
        assert_eq!(units[limits::LAB_TEXT.len()], 0);
        // SAFETY: balances the lock.
        let _ = unsafe { GlobalUnlock(block.0) };
    }
}
