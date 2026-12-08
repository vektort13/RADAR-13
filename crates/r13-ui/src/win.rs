//! The Win32 calls of the host, each wrapped once: window classes and
//! windows, a window's DPI, frame, monitor work area and placement (the
//! arithmetic is in [`crate::geometry`]), the light title bar, capture
//! exclusion, the single-instance mutex, the notification-area icon and its
//! menu, the icon bitmaps, opening the documentation, the PNG file stream and
//! the per-user data folder.

use std::ffi::c_void;
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{
    COLORREF, CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HINSTANCE, HWND, LPARAM, POINT, RECT, WPARAM,
};
use windows::Win32::Graphics::Dwm::{
    DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, CreateSolidBrush, DIB_RGB_COLORS,
    DeleteObject, GetMonitorInfoW, HBRUSH, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow,
};
use windows::Win32::System::Com::{CoTaskMemFree, IStream, STGM_CREATE, STGM_SHARE_EXCLUSIVE, STGM_WRITE};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForSystem, GetDpiForWindow};
use windows::Win32::UI::Shell::{
    FOLDERID_LocalAppData, KF_FLAG_DEFAULT, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_NOSOUND,
    NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETVERSION, NOTIFYICON_VERSION_4, NOTIFYICONDATAW,
    SHCreateStreamOnFileEx, SHGetKnownFolderPath, Shell_NotifyIconW, ShellExecuteW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    ASFW_ANY, AllowSetForegroundWindow, AppendMenuW, CS_HREDRAW, CS_VREDRAW, CreateIconIndirect, CreatePopupMenu,
    DestroyIcon, DestroyMenu, FindWindowExW, GWL_EXSTYLE, GWL_STYLE, GetClassNameW, GetCursorPos, GetPropW,
    GetWindowDisplayAffinity, GetWindowLongPtrW, GetWindowRect, HCURSOR, HICON, ICONINFO, IDC_ARROW, LoadCursorW,
    MF_SEPARATOR, MF_STRING, PostMessageW, RegisterClassExW, RemovePropW, SW_SHOWNORMAL, SWP_NOACTIVATE, SWP_NOZORDER,
    SetForegroundWindow, SetPropW, SetWindowDisplayAffinity, SetWindowPos, TPM_BOTTOMALIGN, TPM_RETURNCMD,
    TPM_RIGHTBUTTON, TrackPopupMenu, WDA_EXCLUDEFROMCAPTURE, WDA_NONE, WINDOW_EX_STYLE, WINDOW_STYLE, WM_NULL,
    WNDCLASSEXW, WNDPROC,
};
use windows::core::{HSTRING, PCWSTR, w};

use crate::bridge::Website;
use crate::geometry::{self, Area, Frame, Placement};
use crate::icon;

/// `#FDFDFF` (paper) as a `COLORREF` (`0x00BBGGRR`).
pub const PAPER: COLORREF = COLORREF(0x00FF_FDFD);
/// `#16184A` (ink) as a `COLORREF`.
pub const INK: COLORREF = COLORREF(0x004A_1816);

/// Window class of the main window; a second instance finds the first by it.
pub const MAIN_CLASS: PCWSTR = w!("RADAR13.Main.v1");
/// Window class of the prompt window.
pub const POPUP_CLASS: PCWSTR = w!("RADAR13.Popup.v1");
/// Window class of the self-check window (never found by a second instance).
pub const SELF_CHECK_CLASS: PCWSTR = w!("RADAR13.SelfCheck.v1");
/// Window property on a host's main window that names its instance: the
/// [`instance_tag`] of its mutex name. A second start activates only the
/// main window with its own tag, so a developer host never brings up the
/// product's window, or the reverse.
pub const INSTANCE_PROPERTY: PCWSTR = w!("RADAR13.Instance.v1");
/// Most main windows of the class looked at when a second start searches
/// for the window of its instance.
pub const MAX_HOST_WINDOWS: usize = 64;

/// Tray menu command ids.
pub const CMD_OPEN: u32 = 1;
pub const CMD_DOCS: u32 = 2;
pub const CMD_EXIT: u32 = 3;

/// Identifier of the notification-area icon.
const TRAY_ID: u32 = 1;

/// NUL-terminated UTF-16; an interior NUL ends the string there.
pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().take_while(|&unit| unit != 0).chain(std::iter::once(0)).collect()
}

/// The module handle of this exe.
pub fn instance() -> HINSTANCE {
    // SAFETY: `None` asks for the module of the running exe; no pointer is passed.
    unsafe { GetModuleHandleW(None) }.map(Into::into).unwrap_or_default()
}

/// Registers a window class with the paper background and the brand icons.
pub fn register_class(name: PCWSTR, proc: WNDPROC, big: &Icon, small: &Icon) -> bool {
    // SAFETY: plain call; the brush is owned by the class for the life of the process.
    let brush: HBRUSH = unsafe { CreateSolidBrush(PAPER) };
    // SAFETY: the system cursor id is valid; `None` means a system resource.
    let cursor: HCURSOR = unsafe { LoadCursorW(None, IDC_ARROW) }.unwrap_or_default();
    let class = WNDCLASSEXW {
        cbSize: u32::try_from(std::mem::size_of::<WNDCLASSEXW>()).unwrap_or(0),
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: proc,
        hInstance: instance(),
        hIcon: big.handle(),
        hIconSm: small.handle(),
        hCursor: cursor,
        hbrBackground: brush,
        lpszClassName: name,
        ..Default::default()
    };
    // SAFETY: `class` is fully initialised; the name is a static wide literal.
    unsafe { RegisterClassExW(&class) != 0 }
}

/// Light title bar: dark mode off, caption in paper, caption text in ink.
/// Each attribute is best effort (older builds ignore the colours).
pub fn light_title_bar(hwnd: HWND) {
    let dark: i32 = 0;
    let caption = PAPER.0;
    let text = INK.0;
    for (attribute, value) in
        [(DWMWA_USE_IMMERSIVE_DARK_MODE, dark as u32), (DWMWA_CAPTION_COLOR, caption), (DWMWA_TEXT_COLOR, text)]
    {
        // SAFETY: `value` lives across the call and its size is passed.
        let _ = unsafe { DwmSetWindowAttribute(hwnd, attribute, std::ptr::from_ref(&value).cast::<c_void>(), 4) };
    }
}

/// Excludes the window from screen capture (or not) and returns the
/// affinity read back (`WDA_EXCLUDEFROMCAPTURE` = 0x11, `WDA_NONE` = 0).
///
/// The result of the set call itself is not used: the read-back decides. It
/// is what Windows stored for this one window, not a measurement that a
/// capture of it comes out blank.
pub fn set_capture_exclusion(hwnd: HWND, exclude: bool) -> u32 {
    let wanted = if exclude { WDA_EXCLUDEFROMCAPTURE } else { WDA_NONE };
    // SAFETY: `hwnd` is a window of this thread.
    let _ = unsafe { SetWindowDisplayAffinity(hwnd, wanted) };
    let mut actual = 0u32;
    // SAFETY: `actual` is valid for writes.
    let _ = unsafe { GetWindowDisplayAffinity(hwnd, &mut actual) };
    actual
}

/// `WDA_EXCLUDEFROMCAPTURE` as a number, for comparison with [`set_capture_exclusion`].
pub const AFFINITY_EXCLUDED: u32 = WDA_EXCLUDEFROMCAPTURE.0;

/// The single-instance mutex, held for the life of the host.
#[derive(Debug)]
pub struct InstanceLock(HANDLE);

impl Drop for InstanceLock {
    fn drop(&mut self) {
        // SAFETY: the handle was returned by CreateMutexW and is closed once.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Takes the instance mutex `name` (`args::Options::instance_name`, in the
/// session's `Local\` namespace); `None` when another host holds it. The
/// mutex keeps two hosts of one instance apart; it is not a security
/// boundary (any program of the user can create the same name).
pub fn acquire_instance(name: &str) -> Option<InstanceLock> {
    let name = HSTRING::from(name);
    // SAFETY: `name` lives across the call; default security.
    let handle = unsafe { CreateMutexW(None, true, &name) }.ok()?;
    // SAFETY: plain query of this thread's last error, right after the call.
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        // SAFETY: we own the handle and close it once.
        let _ = unsafe { CloseHandle(handle) };
        return None;
    }
    Some(InstanceLock(handle))
}

/// The tag of an instance name stored in [`INSTANCE_PROPERTY`]: FNV-1a
/// over its UTF-8 bytes, never 0 (0 is "no property"). It tells the hosts
/// of one session apart, nothing more.
pub fn instance_tag(name: &str) -> usize {
    let hash = name
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3));
    (hash as usize) | 1
}

/// Marks `hwnd` as the main window of the instance `name`.
pub fn mark_instance(hwnd: HWND, name: &str) -> bool {
    let tag = HANDLE(instance_tag(name) as *mut c_void);
    // SAFETY: a property on our own window; the value is a number, not a pointer anyone follows.
    unsafe { SetPropW(hwnd, INSTANCE_PROPERTY, Some(tag)) }.is_ok()
}

/// Removes the mark of [`mark_instance`] (before the window is destroyed,
/// as `SetPropW` requires).
pub fn unmark_instance(hwnd: HWND) {
    // SAFETY: removes our own property from our own window; the value is not a handle to close.
    let _ = unsafe { RemovePropW(hwnd, INSTANCE_PROPERTY) };
}

/// Asks the running host of the instance `name` to show its window:
/// among at most [`MAX_HOST_WINDOWS`] main windows of the class, the one
/// marked with the instance's tag. `message` is the host's private
/// activation message. `false` when no such window was found.
pub fn activate_existing(name: &str, message: u32) -> bool {
    let tag = instance_tag(name);
    let mut after: Option<HWND> = None;
    for _ in 0..MAX_HOST_WINDOWS {
        // SAFETY: the class name is a static wide literal; `after` is a window found by the previous call.
        let Ok(hwnd) = (unsafe { FindWindowExW(None, after, MAIN_CLASS, PCWSTR::null()) }) else {
            return false;
        };
        // SAFETY: reads a property of a top-level window; the value is compared, never used as a pointer.
        let found = unsafe { GetPropW(hwnd, INSTANCE_PROPERTY) };
        if found.0 as usize == tag {
            // This process was started by the user and may pass the foreground on.
            // SAFETY: plain call.
            let _ = unsafe { AllowSetForegroundWindow(ASFW_ANY) };
            // SAFETY: posting to a window of another process with no pointers.
            return unsafe { PostMessageW(Some(hwnd), message, WPARAM(0), LPARAM(0)) }.is_ok();
        }
        after = Some(hwnd);
    }
    false
}

/// Brings `hwnd` to the front (best effort).
pub fn bring_to_front(hwnd: HWND) {
    // SAFETY: plain call on a window of this thread.
    let _ = unsafe { SetForegroundWindow(hwnd) };
}

/// `%LOCALAPPDATA%` from the shell's known-folder table (not from the
/// environment, which the parent process controls).
pub fn local_app_data() -> Option<PathBuf> {
    // SAFETY: the folder id is a static GUID; the result is freed below.
    let raw = unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, KF_FLAG_DEFAULT, None) }.ok()?;
    // SAFETY: `raw` is a NUL-terminated string from the shell.
    let text = unsafe { raw.to_string() }.ok();
    // SAFETY: the shell allocated `raw` with CoTaskMemAlloc; freed once.
    unsafe { CoTaskMemFree(Some(raw.0 as *const c_void)) };
    text.map(PathBuf::from)
}

/// Opens a local file with its default program (`ShellExecuteW` "open").
/// The path is the host's own choice (see [`crate::layout`]).
pub fn open_file(owner: Option<HWND>, path: &Path) -> bool {
    let file = HSTRING::from(path.as_os_str());
    // SAFETY: the strings live across the call; no parameters, no directory.
    let result = unsafe { ShellExecuteW(owner, w!("open"), &file, PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL) };
    // ShellExecute reports success with a value above 32.
    result.0 as usize > 32
}

/// Opens one of the host's fixed developer HTTPS addresses in the default
/// browser. No URL or arguments supplied by the page reach the shell.
pub fn open_website(owner: Option<HWND>, website: Website) -> bool {
    let url = HSTRING::from(website.url());
    // SAFETY: the URL is a host-owned constant and lives across the call;
    // no parameters or working directory are supplied.
    let result = unsafe { ShellExecuteW(owner, w!("open"), &url, PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL) };
    result.0 as usize > 32
}

/// Opens a fixed Windows settings URI; the page supplies no path or arguments.
pub fn open_windows_security(owner: Option<HWND>) -> bool {
    // SAFETY: all strings are static, there are no parameters from the WebView.
    let result = unsafe {
        ShellExecuteW(
            owner,
            w!("open"),
            w!("ms-settings:windowsdefender"),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    result.0 as isize > 32
}

/// A file stream for the self-check PNG (created or truncated).
pub fn png_stream(path: &Path) -> windows::core::Result<IStream> {
    let file = HSTRING::from(path.as_os_str());
    let mode = STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE;
    // SAFETY: the path lives across the call; no template stream.
    unsafe { SHCreateStreamOnFileEx(&file, mode.0, 0, true, None) }
}

/// An icon created from the brand mark; destroyed on drop.
#[derive(Debug)]
pub struct Icon(HICON);

impl Icon {
    /// The mark at `px × px` (see [`crate::icon`]); `None` when GDI fails.
    pub fn from_mark(px: u32) -> Option<Self> {
        let px = px.clamp(1, icon::MAX_ICON_PX);
        let side = i32::try_from(px).ok()?;
        let pixels = icon::rasterize(px);
        let header = BITMAPINFOHEADER {
            biSize: u32::try_from(std::mem::size_of::<BITMAPINFOHEADER>()).ok()?,
            biWidth: side,
            biHeight: -side, // top-down rows
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        };
        let info = BITMAPINFO { bmiHeader: header, ..Default::default() };
        let mut bits: *mut c_void = std::ptr::null_mut();
        // SAFETY: `info` describes a 32-bit top-down DIB; `bits` receives its memory.
        let colour = unsafe { CreateDIBSection(None, &info, DIB_RGB_COLORS, &mut bits, None, 0) }.ok()?;
        if bits.is_null() {
            // SAFETY: the bitmap was created above and is deleted once.
            let _ = unsafe { DeleteObject(colour.into()) };
            return None;
        }
        // SAFETY: the DIB holds `px * px` 4-byte pixels; `pixels` has exactly that many.
        unsafe { std::ptr::copy_nonoverlapping(pixels.as_ptr().cast::<u8>(), bits.cast::<u8>(), pixels.len() * 4) };
        let mask_bits = vec![0u8; (px as usize).div_ceil(16) * 2 * px as usize];
        // SAFETY: a monochrome bitmap of `px × px` with word-aligned rows from `mask_bits`.
        let mask = unsafe { CreateBitmap(side, side, 1, 1, Some(mask_bits.as_ptr().cast::<c_void>())) };
        let info = ICONINFO { fIcon: true.into(), xHotspot: 0, yHotspot: 0, hbmMask: mask, hbmColor: colour };
        // SAFETY: both bitmaps are valid; the icon copies them.
        let icon = unsafe { CreateIconIndirect(&info) };
        // SAFETY: the bitmaps were created above and are no longer needed.
        unsafe {
            let _ = DeleteObject(colour.into());
            let _ = DeleteObject(mask.into());
        }
        icon.ok().map(Icon)
    }

    pub fn handle(&self) -> HICON {
        self.0
    }
}

impl Drop for Icon {
    fn drop(&mut self) {
        // SAFETY: the icon was created by CreateIconIndirect and is destroyed once.
        let _ = unsafe { DestroyIcon(self.0) };
    }
}

/// The notification-area icon.
#[derive(Debug)]
pub struct Tray {
    hwnd: HWND,
    message: u32,
    added: bool,
}

impl Tray {
    pub fn new(hwnd: HWND, message: u32) -> Self {
        Self { hwnd, message, added: false }
    }

    fn data(&self, icon: Option<&Icon>) -> NOTIFYICONDATAW {
        let mut data = NOTIFYICONDATAW {
            cbSize: u32::try_from(std::mem::size_of::<NOTIFYICONDATAW>()).unwrap_or(0),
            hWnd: self.hwnd,
            uID: TRAY_ID,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP,
            uCallbackMessage: self.message,
            hIcon: icon.map(Icon::handle).unwrap_or_default(),
            ..Default::default()
        };
        for (slot, unit) in data.szTip.iter_mut().zip("RADAR-13".encode_utf16()) {
            *slot = unit;
        }
        data
    }

    /// Adds the icon (again, after Explorer restarted). Returns whether it is shown.
    ///
    /// `TaskbarCreated` may also come while the shell still holds the icon
    /// (any program can broadcast it): then `NIM_ADD` fails for the existing
    /// icon, and `NIM_MODIFY` succeeding says it is there. Only when both fail
    /// is the icon missing; closing the main window then ends the host
    /// instead of hiding it where it could not be found again.
    pub fn add(&mut self, icon: &Icon) -> bool {
        let mut data = self.data(Some(icon));
        // SAFETY: `data` is fully initialised for this window.
        self.added = unsafe { Shell_NotifyIconW(NIM_ADD, &data) }.as_bool()
            // SAFETY: as above.
            || unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) }.as_bool();
        if self.added {
            data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            // SAFETY: as above.
            let _ = unsafe { Shell_NotifyIconW(NIM_SETVERSION, &data) };
        }
        self.added
    }

    pub fn is_added(&self) -> bool {
        self.added
    }

    /// A read-only finding notification; Windows owns display timing and dismissal.
    pub fn finding(&self, title: &str, text: &str) -> bool {
        if !self.added {
            return false;
        }
        fn copy<const N: usize>(out: &mut [u16; N], text: &str) {
            let mut at = 0;
            for ch in text.chars().filter(|c| !c.is_control()) {
                let mut units = [0; 2];
                let encoded = ch.encode_utf16(&mut units);
                if at + encoded.len() >= N {
                    break;
                }
                out[at..at + encoded.len()].copy_from_slice(encoded);
                at += encoded.len();
            }
        }
        let mut data = self.data(None);
        data.uFlags = NIF_INFO;
        data.dwInfoFlags = NIIF_WARNING | NIIF_NOSOUND;
        copy(&mut data.szInfoTitle, title);
        copy(&mut data.szInfo, text);
        // SAFETY: initialized fixed-size notification buffers and this host's icon.
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) }.as_bool()
    }

    pub fn remove(&mut self) {
        if self.added {
            let data = self.data(None);
            // SAFETY: as above.
            let _ = unsafe { Shell_NotifyIconW(NIM_DELETE, &data) };
            self.added = false;
        }
    }
}

/// Shows the notification-area menu of `hwnd` at the cursor and returns the
/// chosen command (0 for none). `TrackPopupMenu` runs its own message loop
/// until the menu closes: the caller must not hold the window side's state
/// meanwhile (`app` calls it from the window procedure, outside the event
/// queue's borrow, so events keep being handled while the menu is open).
pub fn tray_menu(hwnd: HWND, labels: [&str; 3]) -> u32 {
    // SAFETY: plain call; the menu is destroyed below.
    let Ok(menu) = (unsafe { CreatePopupMenu() }) else {
        return 0;
    };
    let texts: Vec<Vec<u16>> = labels.iter().map(|label| wide(label)).collect();
    // SAFETY: the texts live until the menu is destroyed.
    unsafe {
        let _ = AppendMenuW(menu, MF_STRING, CMD_OPEN as usize, PCWSTR(texts[0].as_ptr()));
        let _ = AppendMenuW(menu, MF_STRING, CMD_DOCS as usize, PCWSTR(texts[1].as_ptr()));
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(menu, MF_STRING, CMD_EXIT as usize, PCWSTR(texts[2].as_ptr()));
    }
    let mut point = POINT::default();
    // SAFETY: `point` is valid for writes.
    let _ = unsafe { GetCursorPos(&mut point) };
    // The documented dance for notification-area menus: foreground
    // first, then a WM_NULL after the menu so it closes properly.
    // SAFETY: plain calls on our window and menu.
    let chosen = unsafe {
        let _ = SetForegroundWindow(hwnd);
        let chosen =
            TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, point.x, point.y, None, hwnd, None);
        let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
        let _ = DestroyMenu(menu);
        chosen
    };
    u32::try_from(chosen.0).unwrap_or(0)
}

/// The DPI of a window (96 = 100 %): of the monitor it is on; the system's
/// when Windows does not say.
pub fn dpi_of(hwnd: HWND) -> u32 {
    // SAFETY: plain query; an invalid window gives 0.
    match unsafe { GetDpiForWindow(hwnd) } {
        0 => system_dpi(),
        dpi => dpi,
    }
}

/// The system DPI (the primary monitor's at sign-in), 96 when unknown.
pub fn system_dpi() -> u32 {
    // SAFETY: plain query.
    match unsafe { GetDpiForSystem() } {
        0 => geometry::BASE_DPI,
        dpi => dpi,
    }
}

/// What the frame of a window with these styles adds to its client area at `dpi`.
pub fn frame_for(style: WINDOW_STYLE, ex_style: WINDOW_EX_STYLE, dpi: u32) -> Frame {
    let mut rect = RECT::default();
    // SAFETY: `rect` is valid for writes; no menu.
    if unsafe { AdjustWindowRectExForDpi(&mut rect, style, false, ex_style, dpi) }.is_err() {
        return Frame::default();
    }
    Frame { width: rect.right - rect.left, height: rect.bottom - rect.top }
}

/// What the frame of `hwnd` (its own styles) adds to its client area at `dpi`.
pub fn frame_of(hwnd: HWND, dpi: u32) -> Frame {
    // SAFETY: plain queries on a window of this thread.
    let (style, ex_style) = unsafe { (GetWindowLongPtrW(hwnd, GWL_STYLE), GetWindowLongPtrW(hwnd, GWL_EXSTYLE)) };
    // The styles are 32-bit values stored in a pointer-sized slot.
    frame_for(WINDOW_STYLE(style as u32), WINDOW_EX_STYLE(ex_style as u32), dpi)
}

/// The work area (the screen without the taskbar) of the monitor nearest to `hwnd`.
pub fn work_area_of(hwnd: HWND) -> Area {
    // SAFETY: plain call; NEAREST always names a monitor.
    let monitor = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    let mut info =
        MONITORINFO { cbSize: u32::try_from(std::mem::size_of::<MONITORINFO>()).unwrap_or(0), ..Default::default() };
    // SAFETY: `info` is valid for writes and its size is set.
    let rect = if unsafe { GetMonitorInfoW(monitor, &mut info) }.as_bool() { info.rcWork } else { work_area() };
    Area { left: rect.left, top: rect.top, right: rect.right, bottom: rect.bottom }
}

/// The top left corner of `hwnd`'s outer rectangle.
pub fn origin_of(hwnd: HWND) -> (i32, i32) {
    let mut rect = RECT::default();
    // SAFETY: `rect` is valid for writes.
    let _ = unsafe { GetWindowRect(hwnd, &mut rect) };
    (rect.left, rect.top)
}

/// Moves and sizes `hwnd` (no z-order change, no activation).
pub fn set_placement(hwnd: HWND, placement: Placement) {
    // SAFETY: plain call on a window of this thread.
    let _ = unsafe {
        SetWindowPos(
            hwnd,
            None,
            placement.x,
            placement.y,
            placement.width,
            placement.height,
            SWP_NOZORDER | SWP_NOACTIVATE,
        )
    };
}

/// Whether `hwnd` is of the window class `class` (a static wide literal).
pub fn is_class(hwnd: HWND, class: PCWSTR) -> bool {
    let mut buffer = [0u16; 64];
    // SAFETY: the buffer is valid for writes and its length is passed.
    let length = usize::try_from(unsafe { GetClassNameW(hwnd, &mut buffer) }).unwrap_or(0);
    // SAFETY: the class names of this module are NUL-terminated static literals.
    let wanted = unsafe { class.as_wide() };
    length > 0 && buffer.get(..length) == Some(wanted)
}

impl Drop for Tray {
    fn drop(&mut self) {
        self.remove();
    }
}

/// The work area of the primary monitor.
pub fn work_area() -> RECT {
    use windows::Win32::UI::WindowsAndMessaging::{
        SPI_GETWORKAREA, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SystemParametersInfoW,
    };
    let mut rect = RECT { left: 0, top: 0, right: 1280, bottom: 800 };
    // SAFETY: `rect` is valid for writes and has the size SPI_GETWORKAREA expects.
    let _ = unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some(std::ptr::from_mut(&mut rect).cast::<c_void>()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    };
    rect
}

/// Client-area motion follows the user's Windows setting. Remote sessions
/// skip the extra rendering and the delay before a window is hidden.
/// This is a query only; the host never changes system animation settings.
pub fn client_area_animations_enabled() -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_REMOTESESSION, SPI_GETCLIENTAREAANIMATION, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
        SystemParametersInfoW,
    };
    use windows::core::BOOL;
    // SAFETY: a plain metric query.
    if unsafe { GetSystemMetrics(SM_REMOTESESSION) } != 0 {
        return false;
    }
    let mut enabled = BOOL(0);
    // SAFETY: `enabled` is the BOOL output SPI_GETCLIENTAREAANIMATION expects.
    unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            Some(std::ptr::from_mut(&mut enabled).cast::<c_void>()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    }
    .is_ok()
        && enabled.as_bool()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_strings_end_at_the_first_nul() {
        assert_eq!(wide("ab"), vec![97, 98, 0]);
        assert_eq!(wide("a\0b"), vec![97, 0]);
        assert_eq!(wide(""), vec![0]);
    }

    #[test]
    fn colours_are_the_design_tokens() {
        assert_eq!(PAPER.0 & 0xFF, 0xFD);
        assert_eq!((PAPER.0 >> 16) & 0xFF, 0xFF);
        assert_eq!(INK.0, 0x16 | (0x18 << 8) | (0x4A << 16));
    }

    #[test]
    fn instances_have_their_own_mutex_and_tag() {
        let unique = format!("Local\\RADAR-13.ui.test.{}-{:?}", std::process::id(), std::thread::current().id());
        let first = acquire_instance(&unique).expect("the first start takes the name");
        assert!(acquire_instance(&unique).is_none(), "a second start of the same instance does not");
        let other = acquire_instance(&format!("{unique}.other")).expect("another instance is independent");
        drop(first);
        assert!(acquire_instance(&unique).is_some(), "the name is free once the host ended");
        drop(other);

        let product = instance_tag(r"Local\RADAR-13.ui.v1");
        assert_ne!(product, instance_tag(r"Local\RADAR-13.ui.dev.radar13-dev-v1"));
        assert_ne!(product, instance_tag(r"Local\RADAR-13.ui.demo.v1"));
        assert_eq!(product, instance_tag(r"Local\RADAR-13.ui.v1"), "stable across processes");
        assert_eq!(instance_tag("") & 1, 1, "never 0, which reads as no mark");
    }

    #[test]
    fn a_second_start_finds_only_the_window_of_its_own_instance() {
        let unique = format!("Local\\RADAR-13.ui.test.window.{}", std::process::id());
        // SAFETY: a hidden window of the static class used for the self-check, owned by this test.
        let hwnd = unsafe {
            windows::Win32::UI::WindowsAndMessaging::CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("STATIC"),
                w!("RADAR-13 test"),
                WINDOW_STYLE(0),
                0,
                0,
                1,
                1,
                None,
                None,
                None,
                None,
            )
        }
        .expect("window");
        assert!(mark_instance(hwnd, &unique));
        // SAFETY: reads the property of our own window.
        assert_eq!(unsafe { GetPropW(hwnd, INSTANCE_PROPERTY) }.0 as usize, instance_tag(&unique));
        unmark_instance(hwnd);
        // SAFETY: as above.
        assert!(unsafe { GetPropW(hwnd, INSTANCE_PROPERTY) }.is_invalid(), "removed before the window goes");
        // SAFETY: destroys the window this test created, on its own thread.
        let _ = unsafe { windows::Win32::UI::WindowsAndMessaging::DestroyWindow(hwnd) };
        assert!(!activate_existing(&unique, 0), "no main window carries the tag of this test instance");
    }
}
