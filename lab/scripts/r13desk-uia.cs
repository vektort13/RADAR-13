// r13desk-uia.cs -- window, capture and UI Automation helpers of lab\scripts\desktop-live.ps1.
//
// Compiled at run time by Windows PowerShell 5.1 (Add-Type, C# 5: no string interpolation, no `?.`).
// Everything here acts only on windows of one process id the caller passes (RADAR-13's own host), except two
// read-only queries of the shell: Shell_NotifyIconGetRect for RADAR-13's own icon identifier, and a UI Automation
// search of the taskbar for an element with RADAR-13's tooltip name.
//
// What it never does: SendInput, keybd_event, mouse_event, cursor moves, clipboard access, screen capture
// (PrintWindow renders ONE window into a bitmap: nothing else on the screen is read).
//
// UI Automation: the managed client (System.Windows.Automation). WebView2 content is reached through its own
// provider; Invoke on a link or button is the provider's default action, and ScrollTo sets the page's scroll
// position through the provider's ScrollPattern (no input is synthesised in either case). Win32 menus
// are NOT invoked through UI Automation here (the managed client-side menu proxy may click with the mouse): the
// tray menu is read with MN_GETHMENU + GetMenuState and driven with window messages posted to RADAR-13's own
// menu window (see desktop-live.ps1).
//
// DPI: the PowerShell process is DPI-unaware; every call that reads or sets window geometry or renders a window
// switches the calling thread to per-monitor-aware-v2 for its duration, so sizes are physical pixels.

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Automation;

public static class R13Desk
{
    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int L, T, R, B; }

    [StructLayout(LayoutKind.Sequential)]
    struct NOTIFYICONIDENTIFIER { public uint cbSize; public IntPtr hWnd; public uint uID; public Guid guidItem; }

    delegate bool EnumProc(IntPtr h, IntPtr l);

    static readonly IntPtr PerMonitorV2 = new IntPtr(-4);

    [DllImport("user32.dll")] static extern IntPtr SetThreadDpiAwarenessContext(IntPtr ctx);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "GetClassNameW")] static extern int GetClassName(IntPtr h, StringBuilder sb, int n);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] static extern bool GetClientRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint flags);
    [DllImport("user32.dll", EntryPoint = "PostMessageW")] static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
    [DllImport("user32.dll", EntryPoint = "SendMessageTimeoutW")] static extern IntPtr SendMessageTimeout(IntPtr h, uint m, IntPtr w, IntPtr l, uint flags, uint timeout, out IntPtr result);
    [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] static extern uint GetDpiForWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();
    [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr h, int attr, out RECT r, int size);
    [DllImport("shell32.dll")] static extern int Shell_NotifyIconGetRect(ref NOTIFYICONIDENTIFIER id, out RECT r);
    [DllImport("user32.dll")] static extern int GetMenuItemCount(IntPtr m);
    [DllImport("user32.dll")] static extern uint GetMenuState(IntPtr m, uint id, uint flags);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "GetMenuStringW")] static extern int GetMenuString(IntPtr m, uint id, StringBuilder sb, int max, uint flags);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "FindWindowW")] static extern IntPtr FindWindow(string cls, string name);

    const uint SWP_NOSIZE = 0x0001, SWP_NOMOVE = 0x0002, SWP_NOZORDER = 0x0004, SWP_NOACTIVATE = 0x0010;
    const uint MF_BYPOSITION = 0x0400, MF_HILITE = 0x0080, MF_SEPARATOR = 0x0800;
    const uint MN_GETHMENU = 0x01E1, SMTO_ABORTIFHUNG = 0x0002;

    // ------------------------------------------------------------------ windows

    /// Top-level windows of process `pid` with class `cls` (null = any), optionally only visible ones.
    public static IntPtr[] Windows(uint pid, string cls, bool visibleOnly)
    {
        List<IntPtr> found = new List<IntPtr>();
        EnumWindows(delegate (IntPtr h, IntPtr l)
        {
            uint p;
            GetWindowThreadProcessId(h, out p);
            if (pid != 0 && p != pid) return true;
            if (cls != null)
            {
                StringBuilder sb = new StringBuilder(256);
                GetClassName(h, sb, 256);
                if (sb.ToString() != cls) return true;
            }
            if (visibleOnly && !IsWindowVisible(h)) return true;
            found.Add(h);
            return true;
        }, IntPtr.Zero);
        return found.ToArray();
    }

    /// Number of top-level windows of class `cls` in any process.
    public static int CountClass(string cls) { return Windows(0, cls, false).Length; }

    public static uint ProcessOf(IntPtr h) { uint p; GetWindowThreadProcessId(h, out p); return p; }

    /// Window rectangle in physical pixels: L, T, R, B.
    public static int[] Rect(IntPtr h)
    {
        IntPtr old = SetThreadDpiAwarenessContext(PerMonitorV2);
        try
        {
            RECT r;
            if (!GetWindowRect(h, out r)) return null;
            return new int[] { r.L, r.T, r.R, r.B };
        }
        finally { SetThreadDpiAwarenessContext(old); }
    }

    public static uint Dpi(IntPtr h)
    {
        IntPtr old = SetThreadDpiAwarenessContext(PerMonitorV2);
        try { return GetDpiForWindow(h); } finally { SetThreadDpiAwarenessContext(old); }
    }

    /// Resizes the window to `logicalW` x `logicalH` at its own DPI (without moving or activating it).
    /// Returns "w x h" in physical pixels, or an error text.
    public static string ResizeLogical(IntPtr h, int logicalW, int logicalH)
    {
        IntPtr old = SetThreadDpiAwarenessContext(PerMonitorV2);
        try
        {
            uint dpi = GetDpiForWindow(h);
            if (dpi == 0) dpi = 96;
            int w = (int)Math.Round(logicalW * dpi / 96.0);
            int ht = (int)Math.Round(logicalH * dpi / 96.0);
            if (!SetWindowPos(h, IntPtr.Zero, 0, 0, w, ht, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE)) return "error: SetWindowPos";
            return w + "x" + ht;
        }
        finally { SetThreadDpiAwarenessContext(old); }
    }

    /// Resizes the window so that its CLIENT area (what the page gets) is `logicalW` x `logicalH` at the
    /// window's own DPI, without moving or activating it. The frame is measured on the window itself
    /// (window rectangle minus client rectangle). Returns "w x h" of the client in physical pixels as
    /// requested, or an error text. The window may refuse a size below its own minimum.
    public static string ResizeClientLogical(IntPtr h, int logicalW, int logicalH)
    {
        IntPtr old = SetThreadDpiAwarenessContext(PerMonitorV2);
        try
        {
            uint dpi = GetDpiForWindow(h);
            if (dpi == 0) dpi = 96;
            RECT win, client;
            if (!GetWindowRect(h, out win) || !GetClientRect(h, out client)) return "error: GetWindowRect";
            int frameW = (win.R - win.L) - (client.R - client.L);
            int frameH = (win.B - win.T) - (client.B - client.T);
            int w = (int)Math.Round(logicalW * dpi / 96.0);
            int ht = (int)Math.Round(logicalH * dpi / 96.0);
            if (!SetWindowPos(h, IntPtr.Zero, 0, 0, w + frameW, ht + frameH, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE)) return "error: SetWindowPos";
            return w + "x" + ht;
        }
        finally { SetThreadDpiAwarenessContext(old); }
    }

    /// The client area in LOGICAL pixels at the window's DPI: { width, height, dpi }.
    public static int[] ClientLogical(IntPtr h)
    {
        IntPtr old = SetThreadDpiAwarenessContext(PerMonitorV2);
        try
        {
            uint dpi = GetDpiForWindow(h);
            if (dpi == 0) dpi = 96;
            RECT client;
            if (!GetClientRect(h, out client)) return null;
            return new int[] {
                (int)Math.Round((client.R - client.L) * 96.0 / dpi),
                (int)Math.Round((client.B - client.T) * 96.0 / dpi),
                (int)dpi,
            };
        }
        finally { SetThreadDpiAwarenessContext(old); }
    }

    /// Puts the window back to a rectangle read with Rect (physical pixels).
    public static bool SetRect(IntPtr h, int l, int t, int r, int b)
    {
        IntPtr old = SetThreadDpiAwarenessContext(PerMonitorV2);
        try { return SetWindowPos(h, IntPtr.Zero, l, t, r - l, b - t, SWP_NOZORDER | SWP_NOACTIVATE); }
        finally { SetThreadDpiAwarenessContext(old); }
    }

    public static bool Post(IntPtr h, uint msg, long w, long l) { return PostMessage(h, msg, new IntPtr(w), new IntPtr(l)); }

    // ------------------------------------------------------------------ capture

    /// Renders ONE window with PrintWindow(PW_RENDERFULLCONTENT) into a PNG, cropped to the visible frame
    /// (DWMWA_EXTENDED_FRAME_BOUNDS). Returns "ok WxH mean=M dark=D% paper=P%" or "error: ...".
    public static string Capture(IntPtr h, string path)
    {
        IntPtr old = SetThreadDpiAwarenessContext(PerMonitorV2);
        try
        {
            RECT wr;
            if (!GetWindowRect(h, out wr)) return "error: GetWindowRect";
            int w = wr.R - wr.L, ht = wr.B - wr.T;
            if (w <= 0 || ht <= 0 || w > 16384 || ht > 16384) return "error: window size " + w + "x" + ht;
            using (Bitmap bmp = new Bitmap(w, ht, PixelFormat.Format32bppRgb))
            {
                bool ok;
                using (Graphics g = Graphics.FromImage(bmp))
                {
                    IntPtr hdc = g.GetHdc();
                    try { ok = PrintWindow(h, hdc, 2); } finally { g.ReleaseHdc(hdc); }
                }
                if (!ok) return "error: PrintWindow";
                Rectangle crop = new Rectangle(0, 0, w, ht);
                RECT fr;
                if (DwmGetWindowAttribute(h, 9, out fr, Marshal.SizeOf(typeof(RECT))) == 0)
                {
                    Rectangle f = new Rectangle(fr.L - wr.L, fr.T - wr.T, fr.R - fr.L, fr.B - fr.T);
                    f.Intersect(crop);
                    if (f.Width > 0 && f.Height > 0) crop = f;
                }
                using (Bitmap c = bmp.Clone(crop, PixelFormat.Format24bppRgb))
                {
                    c.Save(path, ImageFormat.Png);
                    return "ok " + Stats(c);
                }
            }
        }
        catch (Exception e) { return "error: " + e.GetType().Name + ": " + e.Message; }
        finally { SetThreadDpiAwarenessContext(old); }
    }

    /// Coarse picture statistics on a 64 x 64 grid: size, mean luminance, share of dark and of near-white pixels.
    static string Stats(Bitmap b)
    {
        int n = 0, dark = 0, paper = 0;
        double sum = 0;
        for (int gy = 0; gy < 64; gy++)
        {
            for (int gx = 0; gx < 64; gx++)
            {
                int x = (int)((gx + 0.5) * b.Width / 64.0), y = (int)((gy + 0.5) * b.Height / 64.0);
                Color c = b.GetPixel(Math.Min(x, b.Width - 1), Math.Min(y, b.Height - 1));
                double lum = 0.2126 * c.R + 0.7152 * c.G + 0.0722 * c.B;
                sum += lum; n++;
                if (lum < 48) dark++;
                if (lum > 235) paper++;
            }
        }
        return b.Width + "x" + b.Height + " mean=" + Math.Round(sum / n) + " dark=" + (100 * dark / n) + "% paper=" + (100 * paper / n) + "%";
    }

    // ------------------------------------------------------------------ notification area (read only)

    /// Whether the shell knows RADAR-13's icon (hWnd + uID): "found", or "absent 0x..." with the HRESULT.
    public static string TrayRect(IntPtr h, uint id)
    {
        NOTIFYICONIDENTIFIER n = new NOTIFYICONIDENTIFIER();
        n.cbSize = (uint)Marshal.SizeOf(typeof(NOTIFYICONIDENTIFIER));
        n.hWnd = h;
        n.uID = id;
        n.guidItem = Guid.Empty;
        RECT r;
        int hr = Shell_NotifyIconGetRect(ref n, out r);
        return hr == 0 ? "found" : ("absent 0x" + hr.ToString("X8"));
    }

    /// UI Automation search of the taskbar and the notification overflow for an element named `name`.
    /// Returns the window class where it was found, or null.
    public static string TrayUia(string name)
    {
        string[] classes = { "Shell_TrayWnd", "TopLevelWindowForOverflowXamlIsland", "NotifyIconOverflowWindow" };
        foreach (string c in classes)
        {
            IntPtr w = FindWindow(c, null);
            if (w == IntPtr.Zero) continue;
            try
            {
                AutomationElement e = AutomationElement.FromHandle(w).FindFirst(TreeScope.Descendants,
                    new PropertyCondition(AutomationElement.NameProperty, name, PropertyConditionFlags.IgnoreCase));
                if (e != null) return c;
            }
            catch (Exception) { }
        }
        return null;
    }

    // ------------------------------------------------------------------ a Win32 popup menu of RADAR-13 (read only)

    /// Items of the menu shown in menu window `menuWnd`: "hilite|separator|text" per item; null if unreadable.
    public static string[] MenuItems(IntPtr menuWnd)
    {
        IntPtr hm;
        if (SendMessageTimeout(menuWnd, MN_GETHMENU, IntPtr.Zero, IntPtr.Zero, SMTO_ABORTIFHUNG, 2000, out hm) == IntPtr.Zero || hm == IntPtr.Zero) return null;
        int count = GetMenuItemCount(hm);
        if (count < 0) return null;
        string[] items = new string[count];
        for (int i = 0; i < count; i++)
        {
            StringBuilder sb = new StringBuilder(128);
            GetMenuString(hm, (uint)i, sb, 128, MF_BYPOSITION);
            uint st = GetMenuState(hm, (uint)i, MF_BYPOSITION);
            items[i] = (((st & MF_HILITE) != 0) ? "1" : "0") + "|" + (((st & MF_SEPARATOR) != 0) ? "1" : "0") + "|" + sb.ToString();
        }
        return items;
    }

    // ------------------------------------------------------------------ UI Automation of a RADAR-13 window

    /// Every element under the window (raw view): "ControlType|ClassName|Name", at most `max`.
    public static string[] Elements(IntPtr h, int max)
    {
        List<string> o = new List<string>();
        try
        {
            AutomationElement root = AutomationElement.FromHandle(h);
            CacheRequest cr = new CacheRequest();
            cr.Add(AutomationElement.NameProperty);
            cr.Add(AutomationElement.ControlTypeProperty);
            cr.Add(AutomationElement.ClassNameProperty);
            cr.TreeFilter = Automation.RawViewCondition;
            cr.AutomationElementMode = AutomationElementMode.None;
            using (cr.Activate())
            {
                AutomationElementCollection all = root.FindAll(TreeScope.Descendants, Condition.TrueCondition);
                foreach (AutomationElement e in all)
                {
                    if (o.Count >= max) break;
                    ControlType ct = e.Cached.ControlType;
                    string type = ct == null ? "" : ct.ProgrammaticName.Replace("ControlType.", "");
                    string cls = e.Cached.ClassName ?? "";
                    string name = e.Cached.Name ?? "";
                    o.Add(type + "|" + cls.Replace("|", "/") + "|" + name);
                }
            }
        }
        catch (Exception ex) { o.Add("Error||" + ex.GetType().Name + ": " + ex.Message); }
        return o.ToArray();
    }

    /// Invokes the first link or button (`kind` = "Hyperlink" or "Button") whose class attribute contains
    /// `requireClass` and whose name equals `name` (or contains it, case-insensitively, with `contains`; an empty
    /// `name` with `contains` matches any name). Nothing else is ever invoked.
    /// Returns "ok", "not_found", "disabled", "no_invoke_pattern" or "error: ...".
    public static string Invoke(IntPtr h, string kind, string name, bool contains, string requireClass)
    {
        try
        {
            if (String.IsNullOrEmpty(requireClass)) return "error: a class is required";
            ControlType ct = kind == "Hyperlink" ? ControlType.Hyperlink : ControlType.Button;
            AutomationElementCollection all = AutomationElement.FromHandle(h).FindAll(TreeScope.Descendants,
                new PropertyCondition(AutomationElement.ControlTypeProperty, ct));
            AutomationElement pick = null;
            foreach (AutomationElement e in all)
            {
                if ((e.Current.ClassName ?? "").IndexOf(requireClass, StringComparison.Ordinal) < 0) continue;
                string n = e.Current.Name ?? "";
                bool match = contains ? n.IndexOf(name ?? "", StringComparison.OrdinalIgnoreCase) >= 0 : n == name;
                if (match) { pick = e; break; }
            }
            if (pick == null) return "not_found";
            if (!pick.Current.IsEnabled) return "disabled";
            object p;
            if (!pick.TryGetCurrentPattern(InvokePattern.Pattern, out p)) return "no_invoke_pattern";
            ((InvokePattern)p).Invoke();
            return "ok";
        }
        catch (Exception ex) { return "error: " + ex.GetType().Name + ": " + ex.Message; }
    }

    /// Scrolls the page of the window: the largest vertically scrollable element under it (by its bounding
    /// rectangle) is set to `percent` (0..100) of its vertical range through the ScrollPattern of its UI Automation
    /// provider (the provider scrolls; no input is synthesised, nothing else is touched).
    /// Returns "ok <position %> <view size %>", "not_scrollable" or "error: ...".
    public static string ScrollTo(IntPtr h, double percent)
    {
        try
        {
            AutomationElementCollection all = AutomationElement.FromHandle(h).FindAll(TreeScope.Descendants,
                new PropertyCondition(AutomationElement.IsScrollPatternAvailableProperty, true));
            ScrollPattern best = null;
            double bestArea = 0;
            foreach (AutomationElement e in all)
            {
                object p;
                if (!e.TryGetCurrentPattern(ScrollPattern.Pattern, out p)) continue;
                ScrollPattern sp = (ScrollPattern)p;
                if (!sp.Current.VerticallyScrollable) continue;
                System.Windows.Rect r = e.Current.BoundingRectangle;
                double area = r.IsEmpty ? 0 : r.Width * r.Height;
                if (best == null || area > bestArea) { best = sp; bestArea = area; }
            }
            if (best == null) return "not_scrollable";
            best.SetScrollPercent(ScrollPattern.NoScroll, Math.Max(0.0, Math.Min(100.0, percent)));
            System.Globalization.CultureInfo inv = System.Globalization.CultureInfo.InvariantCulture;
            return "ok " + best.Current.VerticalScrollPercent.ToString("F1", inv) + " " + best.Current.VerticalViewSize.ToString("F1", inv);
        }
        catch (Exception ex) { return "error: " + ex.GetType().Name + ": " + ex.Message; }
    }
}
