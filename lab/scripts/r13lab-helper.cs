// r13lab-helper.cs -- test subject for the RADAR-13 Win32k ETW lab (C# 5, in-box csc, builds x64 and x86).
//
// It performs HARMLESS Win32 calls whose ETW footprint is being measured, and logs every call as
//     STEP|<pid>|<name>|<t0 utc>|<t1 utc>|<result>
// so the harness can map each ETW event to the exact API call that produced it.
//
// Safety design (the machine is the owner's working PC):
//   * Every clipboard write / EmptyClipboard / delayed render / OLE set runs ONLY inside a private window station
//     ("R13Lab-<pid>") and desktop ("R13LabDesk"). The "host" mode creates them (CreateWindowStationW +
//     SetProcessWindowStation + CreateDesktopW + SetThreadDesktop) and starts the scenario process directly on that
//     desktop (STARTUPINFO.lpDesktop); the scenario process repeats the four calls and then ASSERTS (AssertIsolated)
//     before every clipboard-modifying call that its process window station is the private one and not WinSta0.
//     The clipboard is per window station, so the interactive clipboard is never touched.
//   * The only text ever written is the constant "RADAR13-LAB". Clipboard content is never printed: reads in the
//     private station only report "match"/"MISMATCH".
//   * On the interactive window station ("direct" mode) the only clipboard format ever requested is CF_LOCALE (16).
//   * Hooks are no-op (CallNextHookEx only), removed at once or after <= 150 ms, always in try/finally.
//     All hook-type tests run on the private desktop, where no user input exists.
//   * GetAsyncKeyState / GetKeyState / GetKeyboardState results are discarded (never stored, compared or printed).
//   * SendInput injects only VK_F24 (0x87); a budget file enforces <= 20 injections in total.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;
using System.Threading;

internal static class Lab
{
    public static string LogPath;
    public static readonly int Pid = Process.GetCurrentProcess().Id;
    public static int Gap = 150;
    static readonly Mutex mx = new Mutex(false, "R13LabLogMutex");

    [DllImport("kernel32.dll")] static extern void GetSystemTimePreciseAsFileTime(out long ft);
    public static long Now() { long ft; GetSystemTimePreciseAsFileTime(out ft); return ft; }
    public static string Iso(long ft) { return DateTime.FromFileTimeUtc(ft).ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'"); }

    public static void Out(string s)
    {
        try { mx.WaitOne(); } catch (AbandonedMutexException) { }
        try
        {
            if (LogPath != null) File.AppendAllText(LogPath, s + "\r\n", new UTF8Encoding(false));
            else Console.WriteLine(s);
        }
        finally { mx.ReleaseMutex(); }
    }
    public static void Info(string key, string val) { Out("INFO|" + Pid + "|" + key + "|" + val); }
    public static void Step(string name, Func<string> body) { Thread.Sleep(Gap); StepNoGap(name, body); }
    public static void StepNoGap(string name, Func<string> body)
    {
        long t0 = Now(); string r;
        try { r = body(); } catch (Exception e) { r = "EXC " + e.GetType().Name + ": " + e.Message; }
        long t1 = Now();
        Out("STEP|" + Pid + "|" + name + "|" + Iso(t0) + "|" + Iso(t1) + "|" + r);
    }
}

[ComVisible(true)]
internal sealed class LabEnumFormatEtc : IEnumFORMATETC
{
    readonly FORMATETC[] f; int pos;
    public LabEnumFormatEtc(FORMATETC[] f, int pos) { this.f = f; this.pos = pos; }
    public int Next(int celt, FORMATETC[] rgelt, int[] pceltFetched)
    {
        int n = 0;
        while (n < celt && pos < f.Length && rgelt != null && n < rgelt.Length) { rgelt[n++] = f[pos++]; }
        if (pceltFetched != null && pceltFetched.Length > 0) pceltFetched[0] = n;
        return n == celt ? 0 : 1;
    }
    public int Skip(int celt) { pos += celt; return pos <= f.Length ? 0 : 1; }
    public int Reset() { pos = 0; return 0; }
    public void Clone(out IEnumFORMATETC e) { e = new LabEnumFormatEtc(f, pos); }
}

// Minimal data object offering exactly one format: CF_UNICODETEXT / TYMED_HGLOBAL = "RADAR13-LAB".
[ComVisible(true)]
internal sealed class LabDataObject : System.Runtime.InteropServices.ComTypes.IDataObject
{
    public string Tag = "ole";
    static bool Ok(ref FORMATETC f)
    {
        return f.cfFormat == 13 && (f.tymed & TYMED.TYMED_HGLOBAL) != 0 && f.dwAspect == DVASPECT.DVASPECT_CONTENT;
    }
    public void GetData(ref FORMATETC format, out STGMEDIUM medium)
    {
        long t0 = Lab.Now();
        medium = new STGMEDIUM();
        bool ok = Ok(ref format);
        if (ok)
        {
            medium.tymed = TYMED.TYMED_HGLOBAL;
            medium.unionmember = P.HU();
            medium.pUnkForRelease = null;
        }
        long t1 = Lab.Now();
        Lab.Out("STEP|" + Lab.Pid + "|" + Tag + " [owner callback] IDataObject::GetData(cf=" + format.cfFormat + ")|" + Lab.Iso(t0) + "|" + Lab.Iso(t1) + "|served=" + ok);
        if (!ok) Marshal.ThrowExceptionForHR(unchecked((int)0x80040064)); // DV_E_FORMATETC
    }
    public void GetDataHere(ref FORMATETC format, ref STGMEDIUM medium) { Marshal.ThrowExceptionForHR(unchecked((int)0x80004001)); }
    public int QueryGetData(ref FORMATETC format)
    {
        bool ok = Ok(ref format);
        Lab.Info(Tag + " [owner callback] IDataObject::QueryGetData", "cf=" + format.cfFormat + " ok=" + ok + " at=" + Lab.Iso(Lab.Now()));
        return ok ? 0 : unchecked((int)0x80040064);
    }
    public int GetCanonicalFormatEtc(ref FORMATETC formatIn, out FORMATETC formatOut)
    {
        formatOut = formatIn; formatOut.ptd = IntPtr.Zero; return 0x00040130; // DATA_S_SAMEFORMATETC
    }
    public void SetData(ref FORMATETC formatIn, ref STGMEDIUM medium, bool release) { Marshal.ThrowExceptionForHR(unchecked((int)0x80004001)); }
    public IEnumFORMATETC EnumFormatEtc(DATADIR direction)
    {
        Lab.Info(Tag + " [owner callback] IDataObject::EnumFormatEtc", "dir=" + direction + " at=" + Lab.Iso(Lab.Now()));
        if (direction != DATADIR.DATADIR_GET) Marshal.ThrowExceptionForHR(unchecked((int)0x80004001));
        FORMATETC f = new FORMATETC();
        f.cfFormat = 13; f.ptd = IntPtr.Zero; f.dwAspect = DVASPECT.DVASPECT_CONTENT; f.lindex = -1; f.tymed = TYMED.TYMED_HGLOBAL;
        return new LabEnumFormatEtc(new FORMATETC[] { f }, 0);
    }
    public int DAdvise(ref FORMATETC pFormatetc, ADVF advf, IAdviseSink adviseSink, out int connection) { connection = 0; return unchecked((int)0x80040003); }
    public void DUnadvise(int connection) { Marshal.ThrowExceptionForHR(unchecked((int)0x80040003)); }
    public int EnumDAdvise(out IEnumSTATDATA enumAdvise) { enumAdvise = null; return unchecked((int)0x80040003); }
}

internal static class P
{
    // ------------------------------------------------------------------ constants
    const string LabText = "RADAR13-LAB";
    const string DeskName = "R13LabDesk";
    const uint MAXIMUM_ALLOWED = 0x02000000;
    const uint CF_TEXT = 1, CF_OEMTEXT = 7, CF_WAVE = 12, CF_UNICODETEXT = 13, CF_LOCALE = 16;
    const int VK_F24 = 0x87;       // the ONLY key ever injected
    const int MaxF24 = 20;
    const uint WM_DESTROY = 0x0002, WM_TIMER = 0x0113, WM_RENDERFORMAT = 0x0305, WM_RENDERALLFORMATS = 0x0306,
               WM_DESTROYCLIPBOARD = 0x0307, WM_DRAWCLIPBOARD = 0x0308, WM_CHANGECBCHAIN = 0x030D,
               WM_CLIPBOARDUPDATE = 0x031D, WM_HOTKEY = 0x0312;

    // ------------------------------------------------------------------ P/Invoke
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateWindowStationW(string name, uint flags, uint access, IntPtr sa);
    [DllImport("user32.dll", SetLastError = true)] static extern bool SetProcessWindowStation(IntPtr h);
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr GetProcessWindowStation();
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateDesktopW(string desk, string dev, IntPtr devmode, uint flags, uint access, IntPtr sa);
    [DllImport("user32.dll", SetLastError = true)] static extern bool SetThreadDesktop(IntPtr h);
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr GetThreadDesktop(uint tid);
    [DllImport("user32.dll", SetLastError = true)] static extern bool GetUserObjectInformationW(IntPtr h, int idx, byte[] buf, int len, out int needed);
    [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr GetModuleHandleW(string n);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, BestFitMapping = false)] static extern IntPtr GetProcAddress(IntPtr h, string name);

    [DllImport("user32.dll", SetLastError = true)] static extern bool OpenClipboard(IntPtr hWnd);
    [DllImport("user32.dll", SetLastError = true)] static extern bool CloseClipboard();
    [DllImport("user32.dll", SetLastError = true)] static extern bool EmptyClipboard();
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr SetClipboardData(uint fmt, IntPtr h);
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr GetClipboardData(uint fmt);
    [DllImport("user32.dll", SetLastError = true)] static extern bool IsClipboardFormatAvailable(uint fmt);
    [DllImport("user32.dll", SetLastError = true)] static extern uint EnumClipboardFormats(uint fmt);
    [DllImport("user32.dll", SetLastError = true)] static extern int CountClipboardFormats();
    [DllImport("user32.dll")] static extern uint GetClipboardSequenceNumber();
    [DllImport("user32.dll", SetLastError = true)] static extern bool AddClipboardFormatListener(IntPtr hwnd);
    [DllImport("user32.dll", SetLastError = true)] static extern bool RemoveClipboardFormatListener(IntPtr hwnd);
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr GetClipboardOwner();
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr GetOpenClipboardWindow();
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr GetClipboardViewer();
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr SetClipboardViewer(IntPtr hwnd);
    [DllImport("user32.dll", SetLastError = true)] static extern bool ChangeClipboardChain(IntPtr hwndRemove, IntPtr hwndNext);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern int GetClipboardFormatNameW(uint fmt, StringBuilder sb, int cch);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern uint RegisterClipboardFormatW(string name);
    [DllImport("user32.dll", SetLastError = true)] static extern int GetPriorityClipboardFormat(uint[] list, int n);
    [DllImport("user32.dll", SetLastError = true)] static extern bool GetUpdatedClipboardFormats(uint[] list, uint n, out uint written);

    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr GlobalAlloc(uint flags, UIntPtr bytes);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr GlobalLock(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GlobalUnlock(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr GlobalFree(IntPtr h);

    delegate IntPtr WndProcD(IntPtr hwnd, uint msg, IntPtr wp, IntPtr lp);
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct WNDCLASSEXW
    {
        public uint cbSize; public uint style; public IntPtr lpfnWndProc; public int cbClsExtra; public int cbWndExtra;
        public IntPtr hInstance; public IntPtr hIcon; public IntPtr hCursor; public IntPtr hbrBackground;
        public string lpszMenuName; public string lpszClassName; public IntPtr hIconSm;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct MSG { public IntPtr hwnd; public uint message; public IntPtr wParam; public IntPtr lParam; public uint time; public int ptx; public int pty; public uint lPrivate; }
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern ushort RegisterClassExW(ref WNDCLASSEXW wc);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateWindowExW(uint ex, string cls, string name, uint style, int x, int y, int w, int h, IntPtr parent, IntPtr menu, IntPtr inst, IntPtr param);
    [DllImport("user32.dll", SetLastError = true)] static extern bool DestroyWindow(IntPtr hwnd);
    [DllImport("user32.dll")] static extern IntPtr DefWindowProcW(IntPtr hwnd, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll")] static extern bool PeekMessageW(out MSG m, IntPtr hwnd, uint min, uint max, uint remove);
    [DllImport("user32.dll")] static extern IntPtr DispatchMessageW(ref MSG m);
    [DllImport("user32.dll")] static extern uint MsgWaitForMultipleObjects(uint n, IntPtr[] h, bool all, uint ms, uint wake);
    [DllImport("user32.dll", SetLastError = true)] static extern UIntPtr SetTimer(IntPtr hwnd, UIntPtr id, uint ms, IntPtr proc);
    [DllImport("user32.dll", SetLastError = true)] static extern bool KillTimer(IntPtr hwnd, UIntPtr id);

    delegate IntPtr HookProc(int code, IntPtr w, IntPtr l);
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr SetWindowsHookExW(int id, HookProc fn, IntPtr hMod, uint tid);
    [DllImport("user32.dll", EntryPoint = "SetWindowsHookExW", SetLastError = true)] static extern IntPtr SetWindowsHookExRaw(int id, IntPtr fn, IntPtr hMod, uint tid);
    [DllImport("user32.dll", SetLastError = true)] static extern bool UnhookWindowsHookEx(IntPtr h);
    [DllImport("user32.dll")] static extern IntPtr CallNextHookEx(IntPtr h, int code, IntPtr w, IntPtr l);

    delegate void WinEventProc(IntPtr hHook, uint ev, IntPtr hwnd, int idObject, int idChild, uint thread, uint time);
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr SetWinEventHook(uint evMin, uint evMax, IntPtr hmod, WinEventProc proc, uint pid, uint tid, uint flags);
    [DllImport("user32.dll", SetLastError = true)] static extern bool UnhookWinEvent(IntPtr h);
    static void WinEventNoop(IntPtr hHook, uint ev, IntPtr hwnd, int idObject, int idChild, uint thread, uint time) { }
    static readonly WinEventProc winEventKeep = new WinEventProc(WinEventNoop);

    [DllImport("user32.dll")] static extern short GetAsyncKeyState(int vk);
    [DllImport("user32.dll")] static extern short GetKeyState(int vk);
    [DllImport("user32.dll")] static extern bool GetKeyboardState(byte[] buf);
    [DllImport("user32.dll", SetLastError = true)] static extern bool RegisterHotKey(IntPtr hwnd, int id, uint mods, uint vk);
    [DllImport("user32.dll", SetLastError = true)] static extern bool UnregisterHotKey(IntPtr hwnd, int id);
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [StructLayout(LayoutKind.Sequential)] struct LASTINPUTINFO { public uint cbSize; public uint dwTime; }
    [DllImport("user32.dll")] static extern bool GetLastInputInfo(ref LASTINPUTINFO lii);
    [DllImport("kernel32.dll")] static extern uint GetTickCount();

    [StructLayout(LayoutKind.Sequential)] struct MOUSEINPUT { public int dx; public int dy; public uint mouseData; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Sequential)] struct KEYBDINPUT { public ushort wVk; public ushort wScan; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }
    [StructLayout(LayoutKind.Explicit)] struct InputUnion { [FieldOffset(0)] public MOUSEINPUT mi; [FieldOffset(0)] public KEYBDINPUT ki; }
    [StructLayout(LayoutKind.Sequential)] struct INPUT { public uint type; public InputUnion u; }
    [DllImport("user32.dll", SetLastError = true)] static extern uint SendInput(uint n, INPUT[] inputs, int cb);

    [StructLayout(LayoutKind.Sequential)] struct RAWINPUTDEVICE { public ushort UsagePage; public ushort Usage; public uint Flags; public IntPtr Target; }
    [DllImport("user32.dll", SetLastError = true)] static extern bool RegisterRawInputDevices(RAWINPUTDEVICE[] d, uint n, uint cb);

    [DllImport("ole32.dll")] static extern int OleInitialize(IntPtr r);
    [DllImport("ole32.dll")] static extern void OleUninitialize();
    [DllImport("ole32.dll")] static extern int OleSetClipboard(System.Runtime.InteropServices.ComTypes.IDataObject d);
    [DllImport("ole32.dll")] static extern int OleGetClipboard(out System.Runtime.InteropServices.ComTypes.IDataObject d);
    [DllImport("ole32.dll")] static extern int OleFlushClipboard();
    [DllImport("ole32.dll")] static extern int OleIsCurrentClipboard(System.Runtime.InteropServices.ComTypes.IDataObject d);
    [DllImport("ole32.dll")] static extern void ReleaseStgMedium(ref STGMEDIUM m);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFOW
    {
        public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow; public short cbReserved2; public IntPtr lpReserved2;
        public IntPtr hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFOW si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateJobObjectW(IntPtr sa, string name);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetInformationJobObject(IntPtr job, int cls, ref uint info, uint cb);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool result);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool TerminateProcess(IntPtr h, uint code);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CloseHandle(IntPtr h);

    // ------------------------------------------------------------------ state
    static readonly Dictionary<string, string> Opt = new Dictionary<string, string>();
    static string[] RawArgs;
    static string WsName;
    static readonly string Exe = Process.GetCurrentProcess().MainModule.FileName;
    static uint Custom;
    static uint DelayedFmt;
    static string Tag = "";
    static int ClipUpdates, TimerCalls, RenderCalls;
    static readonly WndProcD wndProcKeep = new WndProcD(WndProc);
    static readonly HookProc hookKeep = new HookProc(HookNoop);
    static bool classRegistered;

    static string Get(string k, string def) { string v; return Opt.TryGetValue(k, out v) ? v : def; }
    static string Q(string s) { return "\"" + s + "\""; }
    static uint Seq() { return GetClipboardSequenceNumber(); }

    // ------------------------------------------------------------------ entry
    // The main thread is deliberately NOT an STA: an STA thread owns a hidden COM window, and a thread that owns a
    // window cannot change desktop. "host" and "direct" run on this window-less thread. "run"/"child" processes are
    // born on the private desktop (lpDesktop), so there the work is done on an STA thread (needed for OLE).
    static int Main(string[] args)
    {
        int rc = 3;
        ThreadStart body = delegate
        {
            try { rc = Run(args); }
            catch (Exception e)
            {
                try { Lab.Out("FATAL|" + Lab.Pid + "|" + e.ToString().Replace("\r", " ").Replace("\n", " ")); } catch { }
                rc = 3;
            }
        };
        if (args.Length > 0 && (args[0] == "run" || args[0] == "child"))
        {
            Thread t = new Thread(body);
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
            t.Join();
        }
        else body();
        return rc;
    }

    static int Run(string[] args)
    {
        if (args.Length < 1) { Console.WriteLine("usage: r13lab-helper host|run|child|direct --log FILE --scenario NAME ..."); return 2; }
        RawArgs = args;
        string mode = args[0];
        for (int i = 1; i + 1 < args.Length; i += 2)
        {
            if (!args[i].StartsWith("--")) throw new ArgumentException("bad option " + args[i]);
            Opt[args[i].Substring(2)] = args[i + 1];
        }
        Lab.LogPath = Get("log", null);
        Lab.Gap = int.Parse(Get("gap", "150"));
        Tag = Get("tag", "");
        Lab.Info("start", "mode=" + mode + " bits=" + (IntPtr.Size * 8) + " scenario=" + Get("scenario", "-") + " role=" + Get("role", "-") + " tag=" + Tag);
        switch (mode)
        {
            case "host": return Host();
            case "run":
                Isolate(Opt["ws"]);
                RunScenario(true);
                return 0;
            case "child":
                Isolate(Opt["ws"]);
                RunChild();
                return 0;
            case "direct":
                Lab.Info("winsta", ObjName(GetProcessWindowStation()) + " (interactive, not isolated)");
                RunScenario(false);
                return 0;
        }
        throw new ArgumentException("unknown mode " + mode);
    }

    static void RunScenario(bool isolated)
    {
        string sc = Opt["scenario"];
        if (isolated)
        {
            switch (sc)
            {
                case "q1": ScQ1(); return;
                case "q2a": ScQ2a(); return;
                case "q2b": ScQ2b(); return;
                case "q2c": ScQ2c(); return;
                case "q2d": ScQ2d(); return;
                case "q2e": ScQ2e(); return;
                case "readbasic": ScReadBasic(); return;
                case "q1job": ScQ1Job(); return;
                case "stress": ScStress(); return;
                case "hooks": ScHooks(); return;
                case "hotkey": ScHotkey(); return;
                case "gaks-private": ScGaksPrivate(); return;
            }
        }
        else
        {
            switch (sc)
            {
                case "locale": ScLocale(); return;
                case "hookll-instant": ScHookInstant(); return;
                case "hotkey": ScHotkey(); return;
                case "rawinput": ScRawInput(); return;
                case "rawinput-arrays": ScRawInputArrays(); return;
                case "gaks": ScGaks(); return;
            }
        }
        throw new ArgumentException("scenario " + sc + " not available in this mode (isolated=" + isolated + ")");
    }

    // ------------------------------------------------------------------ isolation
    static string ObjName(IntPtr h)
    {
        if (h == IntPtr.Zero) return null;
        byte[] buf = new byte[1024]; int need;
        if (!GetUserObjectInformationW(h, 2 /*UOI_NAME*/, buf, buf.Length, out need)) return null;
        string s = Encoding.Unicode.GetString(buf);
        int z = s.IndexOf('\0');
        return z >= 0 ? s.Substring(0, z) : s;
    }

    static void Fatal(string msg)
    {
        Lab.Out("FATAL|" + Lab.Pid + "|" + msg);
        Environment.Exit(99);
    }

    static void Isolate(string ws)
    {
        if (ws == null || !ws.StartsWith("R13Lab-")) Fatal("refusing window station name " + ws);
        WsName = ws;
        IntPtr hws = CreateWindowStationW(ws, 0, MAXIMUM_ALLOWED, IntPtr.Zero);
        int e = Marshal.GetLastWin32Error();
        if (hws == IntPtr.Zero) Fatal("CreateWindowStationW failed err=" + e);
        if (!SetProcessWindowStation(hws)) Fatal("SetProcessWindowStation failed err=" + Marshal.GetLastWin32Error());
        IntPtr hd = CreateDesktopW(DeskName, null, IntPtr.Zero, 0, MAXIMUM_ALLOWED, IntPtr.Zero);
        e = Marshal.GetLastWin32Error();
        if (hd == IntPtr.Zero) Fatal("CreateDesktopW failed err=" + e);
        // In "run"/"child" the thread already lives on this very desktop (process was started with lpDesktop) and may
        // own a COM window, in which case SetThreadDesktop reports failure; AssertIsolated below is the real gate.
        bool std = SetThreadDesktop(hd);
        e = Marshal.GetLastWin32Error();
        AssertIsolated();
        Lab.Info("isolated", "winsta=" + ObjName(GetProcessWindowStation()) + " desktop=" + ObjName(GetThreadDesktop(GetCurrentThreadId())) +
                 " SetThreadDesktop=" + std + (std ? "" : " err=" + e) + " private.seq=" + Seq());
    }

    // Hard gate in front of every clipboard-modifying call.
    static void AssertIsolated()
    {
        string ws = ObjName(GetProcessWindowStation());
        string dk = ObjName(GetThreadDesktop(GetCurrentThreadId()));
        bool ok = ws != null && WsName != null && ws.Equals(WsName, StringComparison.OrdinalIgnoreCase) && ws.StartsWith("R13Lab-")
                  && ws.IndexOf("WinSta0", StringComparison.OrdinalIgnoreCase) < 0 && dk == DeskName;
        if (!ok) Fatal("ISOLATION ASSERT FAILED winsta=" + ws + " desktop=" + dk);
    }

    static IntPtr SpawnOnDesktop(string cmdLine, string desktop, out int pid)
    {
        STARTUPINFOW si = new STARTUPINFOW();
        si.cb = Marshal.SizeOf(typeof(STARTUPINFOW));
        si.lpDesktop = desktop;
        PROCESS_INFORMATION pi;
        StringBuilder sb = new StringBuilder(cmdLine, cmdLine.Length + 16);
        if (!CreateProcessW(null, sb, IntPtr.Zero, IntPtr.Zero, false, 0x08000000 /*CREATE_NO_WINDOW*/, IntPtr.Zero, null, ref si, out pi))
            throw new Exception("CreateProcessW failed err=" + Marshal.GetLastWin32Error() + " cmd=" + cmdLine);
        CloseHandle(pi.hThread);
        pid = pi.dwProcessId;
        return pi.hProcess;
    }

    static int Host()
    {
        string ws = "R13Lab-" + Lab.Pid;
        Isolate(ws);   // creates the private window station + desktop and moves this (throw-away) host process into them
        StringBuilder cmd = new StringBuilder(Q(Exe) + " run --ws " + ws);
        for (int i = 1; i < RawArgs.Length; i++) cmd.Append(' ').Append(Q(RawArgs[i]));
        int pid;
        IntPtr hp = SpawnOnDesktop(cmd.ToString(), ws + "\\" + DeskName, out pid);
        Lab.Info("host.spawned", "run.pid=" + pid + " desktop=" + ws + "\\" + DeskName);
        uint timeout = (uint)(int.Parse(Get("timeout", "120")) * 1000);
        uint w = WaitForSingleObject(hp, timeout);
        if (w != 0) { TerminateProcess(hp, 98); Lab.Info("host", "scenario process timed out and was terminated"); }
        uint code; GetExitCodeProcess(hp, out code); CloseHandle(hp);
        Lab.Info("host.done", "run.exit=" + code);
        return (int)code;
    }

    // ------------------------------------------------------------------ child management (multi-process scenarios)
    sealed class Kid
    {
        public IntPtr hProcess; public int Pid; public string Id;
        public EventWaitHandle Ready, Cmd, Quit;
    }
    static int kidSeq;
    static readonly List<Kid> kids = new List<Kid>();

    static Kid StartKid(string role, string tag, string extra)
    {
        Kid k = new Kid();
        k.Id = Lab.Pid + "-" + (++kidSeq);
        k.Ready = new EventWaitHandle(false, EventResetMode.ManualReset, "R13Lab-ready-" + k.Id);
        k.Cmd = new EventWaitHandle(false, EventResetMode.AutoReset, "R13Lab-cmd-" + k.Id);
        k.Quit = new EventWaitHandle(false, EventResetMode.ManualReset, "R13Lab-quit-" + k.Id);
        string cmd = Q(Exe) + " child --ws " + WsName + " --log " + Q(Lab.LogPath) + " --gap " + Lab.Gap + " --id " + k.Id + " --role " + role + " --tag " + tag + " " + extra;
        k.hProcess = SpawnOnDesktop(cmd, WsName + "\\" + DeskName, out k.Pid);
        kids.Add(k);
        Lab.Info("child.started", "tag=" + tag + " role=" + role + " pid=" + k.Pid + " " + extra);
        if (!k.Ready.WaitOne(20000)) throw new Exception("child " + tag + " did not become ready");
        return k;
    }
    static void CmdKid(Kid k)
    {
        k.Ready.Reset(); k.Cmd.Set();
        if (!k.Ready.WaitOne(20000)) throw new Exception("child did not answer command");
    }
    static void StopKid(Kid k)
    {
        if (k.hProcess == IntPtr.Zero) return;
        k.Quit.Set();
        uint w = WaitForSingleObject(k.hProcess, 20000);
        if (w != 0) TerminateProcess(k.hProcess, 97);
        uint code; GetExitCodeProcess(k.hProcess, out code);
        CloseHandle(k.hProcess); k.hProcess = IntPtr.Zero;
        Lab.Info("child.exited", "pid=" + k.Pid + " exit=" + code + " at=" + Lab.Iso(Lab.Now()));
    }
    static void StopAllKids() { foreach (Kid k in kids) { try { StopKid(k); } catch { } } }

    // child side
    static EventWaitHandle cReady, cCmd, cQuit;
    static void ChildOpenEvents()
    {
        string id = Opt["id"];
        cReady = EventWaitHandle.OpenExisting("R13Lab-ready-" + id);
        cCmd = EventWaitHandle.OpenExisting("R13Lab-cmd-" + id);
        cQuit = EventWaitHandle.OpenExisting("R13Lab-quit-" + id);
    }
    // returns 0 = cmd, 1 = quit, -1 = timeout
    static int ChildWait()
    {
        IntPtr[] h = new IntPtr[] { cCmd.SafeWaitHandle.DangerousGetHandle(), cQuit.SafeWaitHandle.DangerousGetHandle() };
        return Pump(h, 40000);
    }

    static void RunChild()
    {
        ChildOpenEvents();
        Custom = RegisterClipboardFormatW("R13LabFormat");
        switch (Opt["role"])
        {
            case "writer": RoleWriter(); break;
            case "oleowner": RoleOleOwner(); break;
            default: throw new ArgumentException("role");
        }
    }

    // ------------------------------------------------------------------ window + pump
    static IntPtr MakeWindow()
    {
        IntPtr inst = GetModuleHandleW(null);
        if (!classRegistered)
        {
            WNDCLASSEXW wc = new WNDCLASSEXW();
            wc.cbSize = (uint)Marshal.SizeOf(typeof(WNDCLASSEXW));
            wc.lpfnWndProc = Marshal.GetFunctionPointerForDelegate(wndProcKeep);
            wc.hInstance = inst;
            wc.lpszClassName = "R13LabWnd";
            if (RegisterClassExW(ref wc) == 0) throw new Exception("RegisterClassExW err=" + Marshal.GetLastWin32Error());
            classRegistered = true;
        }
        // never shown, never activated: style 0, size 0
        IntPtr h = CreateWindowExW(0, "R13LabWnd", "R13Lab", 0, 0, 0, 0, 0, IntPtr.Zero, IntPtr.Zero, inst, IntPtr.Zero);
        if (h == IntPtr.Zero) throw new Exception("CreateWindowExW err=" + Marshal.GetLastWin32Error());
        return h;
    }

    static IntPtr WndProc(IntPtr hwnd, uint msg, IntPtr wp, IntPtr lp)
    {
        switch (msg)
        {
            case WM_RENDERFORMAT:
                {
                    uint fmt = (uint)wp.ToInt64();
                    RenderCalls++;
                    Lab.StepNoGap(Tag + " [owner callback] WM_RENDERFORMAT(" + FmtName(fmt) + ") -> SetClipboardData", delegate
                    {
                        AssertIsolated();
                        IntPtr r = SetClipboardData(fmt, fmt == 13 ? HU() : HA());
                        int e = Marshal.GetLastWin32Error();
                        return "ret!=0:" + (r != IntPtr.Zero) + " err=" + e + " seq=" + Seq();
                    });
                    return IntPtr.Zero;
                }
            case WM_RENDERALLFORMATS:
                {
                    Lab.StepNoGap(Tag + " [owner callback] WM_RENDERALLFORMATS -> Open+Set+Close", delegate
                    {
                        AssertIsolated();
                        if (!OpenClipboard(hwnd)) return "open failed err=" + Marshal.GetLastWin32Error();
                        string r;
                        try
                        {
                            if (GetClipboardOwner() == hwnd && DelayedFmt != 0)
                            {
                                IntPtr s = SetClipboardData(DelayedFmt, DelayedFmt == 13 ? HU() : HA());
                                r = "rendered ret!=0:" + (s != IntPtr.Zero);
                            }
                            else r = "not owner any more";
                        }
                        finally { CloseClipboard(); }
                        return r + " seq=" + Seq();
                    });
                    return IntPtr.Zero;
                }
            case WM_DESTROYCLIPBOARD:
                Lab.Info(Tag + " [owner callback] WM_DESTROYCLIPBOARD", "at=" + Lab.Iso(Lab.Now()));
                return IntPtr.Zero;
            case WM_CLIPBOARDUPDATE:
                ClipUpdates++;
                return IntPtr.Zero;
            case WM_TIMER:
                for (int i = 0; i < TimerBurst; i++) GetAsyncKeyState(VK_F24);   // results discarded
                TimerCalls++;
                return IntPtr.Zero;
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    }

    // returns index of the signalled handle, -1 on timeout
    static int Pump(IntPtr[] handles, int timeoutMs)
    {
        Stopwatch sw = Stopwatch.StartNew();
        uint n = (uint)(handles == null ? 0 : handles.Length);
        while (true)
        {
            long left = timeoutMs - sw.ElapsedMilliseconds;
            if (left <= 0) return -1;
            uint r = MsgWaitForMultipleObjects(n, handles, false, (uint)left, 0x04FF);
            if (r < n) return (int)r;
            if (r == n)
            {
                MSG m;
                while (PeekMessageW(out m, IntPtr.Zero, 0, 0, 1)) DispatchMessageW(ref m);
                continue;
            }
            if (r == 0x102) return -1;
            throw new Exception("MsgWaitForMultipleObjects failed r=" + r);
        }
    }

    // ------------------------------------------------------------------ clipboard primitives (private station only)
    internal static IntPtr HU()
    {
        byte[] b = Encoding.Unicode.GetBytes(LabText + "\0");
        IntPtr h = GlobalAlloc(2, (UIntPtr)(uint)b.Length);
        IntPtr p = GlobalLock(h); Marshal.Copy(b, 0, p, b.Length); GlobalUnlock(h);
        return h;
    }
    static IntPtr HA()
    {
        byte[] b = Encoding.ASCII.GetBytes(LabText + "\0");
        IntPtr h = GlobalAlloc(2, (UIntPtr)(uint)b.Length);
        IntPtr p = GlobalLock(h); Marshal.Copy(b, 0, p, b.Length); GlobalUnlock(h);
        return h;
    }
    static string MatchU(IntPtr h)
    {
        IntPtr p = GlobalLock(h);
        if (p == IntPtr.Zero) return "lock-failed";
        string s = Marshal.PtrToStringUni(p);
        GlobalUnlock(h);
        return s == LabText ? "content=match(RADAR13-LAB)" : "content=MISMATCH";
    }
    static string FmtName(uint f)
    {
        switch (f)
        {
            case 1: return "CF_TEXT";
            case 7: return "CF_OEMTEXT";
            case 12: return "CF_WAVE";
            case 13: return "CF_UNICODETEXT";
            case 16: return "CF_LOCALE";
        }
        return f == Custom ? "R13LabFormat(" + f + ")" : "fmt" + f;
    }
    static string B(bool ok) { int e = Marshal.GetLastWin32Error(); return "ok=" + ok + (ok ? "" : " err=" + e) + " seq=" + Seq(); }
    static string DoOpen(IntPtr hwnd) { AssertIsolated(); return B(OpenClipboard(hwnd)); }
    static string DoClose() { AssertIsolated(); return B(CloseClipboard()); }
    static string DoEmpty() { AssertIsolated(); return B(EmptyClipboard()); }
    static string DoSet(uint fmt, IntPtr h)
    {
        AssertIsolated();
        IntPtr r = SetClipboardData(fmt, h);
        int e = Marshal.GetLastWin32Error();
        if (r == IntPtr.Zero && h != IntPtr.Zero) GlobalFree(h);
        return "ret!=0:" + (r != IntPtr.Zero) + " err=" + e + " seq=" + Seq();
    }
    static string DoGet(uint fmt)
    {
        AssertIsolated();
        IntPtr h = GetClipboardData(fmt);
        int e = Marshal.GetLastWin32Error();
        string s = "handle!=0:" + (h != IntPtr.Zero) + (h == IntPtr.Zero ? " err=" + e : "") + " seq=" + Seq();
        if (h != IntPtr.Zero && fmt == 13) s += " " + MatchU(h);
        return s;
    }
    static void ReadOnce(string tag, uint fmt)
    {
        Lab.Step(tag + " OpenClipboard(NULL)", delegate { return DoOpen(IntPtr.Zero); });
        Lab.Step(tag + " GetClipboardData(" + FmtName(fmt) + ")", delegate { return DoGet(fmt); });
        Lab.Step(tag + " CloseClipboard", DoClose);
    }
    static void WriteSeq(string tag, IntPtr hwnd, bool empty, uint fmt, bool delayed)
    {
        Lab.Step(tag + " OpenClipboard(" + (hwnd == IntPtr.Zero ? "NULL" : "hwnd") + ")", delegate { return DoOpen(hwnd); });
        if (empty) Lab.Step(tag + " EmptyClipboard", DoEmpty);
        if (delayed)
        {
            DelayedFmt = fmt;
            Lab.Step(tag + " SetClipboardData(" + FmtName(fmt) + ", NULL) [delayed rendering]", delegate { return DoSet(fmt, IntPtr.Zero); });
        }
        else Lab.Step(tag + " SetClipboardData(" + FmtName(fmt) + ")", delegate { return DoSet(fmt, fmt == 13 ? HU() : HA()); });
        Lab.Step(tag + " CloseClipboard", DoClose);
    }

    // ------------------------------------------------------------------ child roles
    static void RoleWriter()
    {
        bool win = Get("own", "window") == "window";
        bool empty = Get("empty", "1") == "1";
        bool delayed = Get("delayed", "0") == "1";
        uint fmt = Get("fmt", "unicode") == "custom" ? Custom : 13;
        string oncmd = Get("oncmd", "rewrite");
        string onquit = Get("onquit", "destroy");
        uint uilimit = uint.Parse(Get("uilimit", "0"));
        IntPtr hwnd = win ? MakeWindow() : IntPtr.Zero;
        if (uilimit != 0)
        {
            // Put THIS test process (and only it) into a fresh job object with UI restrictions
            // (JOB_OBJECT_UILIMIT_READCLIPBOARD = 2, JOB_OBJECT_UILIMIT_WRITECLIPBOARD = 4).
            bool inJob; IsProcessInJob(GetCurrentProcess(), IntPtr.Zero, out inJob);
            IntPtr job = CreateJobObjectW(IntPtr.Zero, null);
            uint cls = uilimit;
            bool s1 = SetInformationJobObject(job, 4 /*JobObjectBasicUIRestrictions*/, ref cls, 4); int e1 = Marshal.GetLastWin32Error();
            bool s2 = AssignProcessToJobObject(job, GetCurrentProcess()); int e2 = Marshal.GetLastWin32Error();
            Lab.Info(Tag + " job", "alreadyInJob=" + inJob + " SetInformationJobObject(UIRestrictions=0x" + uilimit.ToString("X") + ")=" + s1 + (s1 ? "" : " err=" + e1) + " AssignProcessToJobObject=" + s2 + (s2 ? "" : " err=" + e2));
        }
        WriteSeq(Tag, hwnd, empty, fmt, delayed);
        if (Get("thenread", "0") == "1") ReadOnce(Tag + " then read:", 13);
        cReady.Set();
        while (true)
        {
            int i = ChildWait();
            if (i != 0) break;
            if (oncmd == "rewrite") WriteSeq(Tag + " (rewrite)", hwnd, empty, fmt, delayed);
            else if (oncmd == "destroywindow" && hwnd != IntPtr.Zero)
            {
                IntPtr hh = hwnd; hwnd = IntPtr.Zero;
                Lab.Step(Tag + " DestroyWindow(owner window), process stays alive", delegate { return "ok=" + DestroyWindow(hh) + " seq=" + Seq(); });
            }
            cReady.Set();
        }
        if (hwnd != IntPtr.Zero && onquit == "destroy")
        {
            IntPtr hh = hwnd;
            Lab.Step(Tag + " DestroyWindow(owner window) before exit", delegate { return "ok=" + DestroyWindow(hh) + " seq=" + Seq(); });
        }
        Lab.Info(Tag + " exiting", "onquit=" + onquit + " renderCalls=" + RenderCalls + " at=" + Lab.Iso(Lab.Now()));
    }

    static void RoleOleOwner()
    {
        string onquit = Get("onquit", "setnull");
        int hr = OleInitialize(IntPtr.Zero);
        Lab.Info(Tag + " OleInitialize", "hr=0x" + hr.ToString("X8"));
        LabDataObject dobj = new LabDataObject(); dobj.Tag = Tag;
        Lab.Step(Tag + " OleSetClipboard(dataObject)", delegate { AssertIsolated(); int h = OleSetClipboard(dobj); return "hr=0x" + h.ToString("X8") + " seq=" + Seq(); });
        cReady.Set();
        while (true)
        {
            int i = ChildWait();
            if (i != 0) break;
            Lab.Step(Tag + " OleFlushClipboard", delegate { AssertIsolated(); int h = OleFlushClipboard(); return "hr=0x" + h.ToString("X8") + " seq=" + Seq(); });
            cReady.Set();
        }
        if (onquit == "setnull")
        {
            Lab.Step(Tag + " OleSetClipboard(NULL) if still current", delegate
            {
                AssertIsolated();
                int cur = OleIsCurrentClipboard(dobj);
                if (cur != 0) return "not current (OleIsCurrentClipboard=0x" + cur.ToString("X8") + ") seq=" + Seq();
                int h = OleSetClipboard(null);
                return "was current; hr=0x" + h.ToString("X8") + " seq=" + Seq();
            });
        }
        Lab.Step(Tag + " OleUninitialize", delegate { OleUninitialize(); return "done seq=" + Seq(); });
        Lab.Info(Tag + " exiting", "onquit=" + onquit + " at=" + Lab.Iso(Lab.Now()));
    }

    // ------------------------------------------------------------------ Q1: clipboard writes
    static void ScQ1()
    {
        IntPtr hwnd = MakeWindow();
        Custom = RegisterClipboardFormatW("R13LabFormat");
        Tag = "q1";
        Lab.Info("q1", "custom.format.id=" + Custom + " hwnd=0x" + hwnd.ToInt64().ToString("X") + " tid=" + GetCurrentThreadId());
        IntPtr z = IntPtr.Zero;

        Lab.Step("A1 OpenClipboard(NULL)", delegate { return DoOpen(z); });
        Lab.Step("A2 CloseClipboard (nothing changed)", DoClose);

        Lab.Step("B1 OpenClipboard(NULL)", delegate { return DoOpen(z); });
        Lab.Step("B2 EmptyClipboard (clipboard was already empty)", DoEmpty);
        Lab.Step("B3 CloseClipboard", DoClose);

        Lab.Step("C1 OpenClipboard(NULL)", delegate { return DoOpen(z); });
        Lab.Step("C2 SetClipboardData(CF_UNICODETEXT) without EmptyClipboard", delegate { return DoSet(13, HU()); });
        Lab.Step("C3 CloseClipboard", DoClose);

        Lab.Step("D1 OpenClipboard(hwnd)", delegate { return DoOpen(hwnd); });
        Lab.Step("D2 EmptyClipboard", DoEmpty);
        Lab.Step("D3 SetClipboardData(CF_UNICODETEXT)", delegate { return DoSet(13, HU()); });
        Lab.Step("D4 SetClipboardData(CF_TEXT)", delegate { return DoSet(1, HA()); });
        Lab.Step("D5 SetClipboardData(" + FmtName(Custom) + ")", delegate { return DoSet(Custom, HA()); });
        Lab.Step("D6 CloseClipboard", DoClose);

        Lab.Step("E1 OpenClipboard(hwnd)", delegate { return DoOpen(hwnd); });
        Lab.Step("E2 SetClipboardData(CF_UNICODETEXT) again (replace, no EmptyClipboard)", delegate { return DoSet(13, HU()); });
        Lab.Step("E3 CloseClipboard", DoClose);

        Lab.Step("F1 OpenClipboard(hwnd)", delegate { return DoOpen(hwnd); });
        Lab.Step("F2 EmptyClipboard (clipboard held 3 formats)", DoEmpty);
        Lab.Step("F3 CloseClipboard", DoClose);

        Lab.Step("G1 OpenClipboard(hwnd)", delegate { return DoOpen(hwnd); });
        Lab.Step("G2 EmptyClipboard", DoEmpty);
        DelayedFmt = 13;
        Lab.Step("G3 SetClipboardData(CF_UNICODETEXT, NULL) [delayed rendering]", delegate { return DoSet(13, z); });
        Lab.Step("G4 CloseClipboard", DoClose);

        Lab.Step("H1 OpenClipboard(hwnd)", delegate { return DoOpen(hwnd); });
        Lab.Step("H2 GetClipboardData(CF_UNICODETEXT) by the owner itself (forces WM_RENDERFORMAT to self)", delegate { return DoGet(13); });
        Lab.Step("H3 CloseClipboard", DoClose);

        Lab.Step("I1 SetClipboardData(CF_UNICODETEXT) with clipboard NOT open (must fail)", delegate { return DoSet(13, HU()); });
        Lab.Step("I2 EmptyClipboard with clipboard NOT open (must fail)", DoEmpty);

        Lab.Step("J1 OpenClipboard(hwnd)", delegate { return DoOpen(hwnd); });
        Lab.Step("J2 20x SetClipboardData(CF_UNICODETEXT) in a tight loop", delegate
        {
            AssertIsolated(); int ok = 0;
            for (int i = 0; i < 20; i++) { IntPtr h = HU(); if (SetClipboardData(13, h) != IntPtr.Zero) ok++; else GlobalFree(h); }
            return "succeeded=" + ok + " seq=" + Seq();
        });
        Lab.Step("J3 CloseClipboard", DoClose);

        Lab.Step("K1 OpenClipboard(hwnd)", delegate { return DoOpen(hwnd); });
        Lab.Step("K2 EmptyClipboard (final cleanup)", DoEmpty);
        Lab.Step("K3 CloseClipboard", DoClose);
        Lab.Step("L1 DestroyWindow", delegate { return "ok=" + DestroyWindow(hwnd); });
    }

    // ------------------------------------------------------------------ Q2a: read semantics (owner = another process)
    static void ScQ2a()
    {
        Custom = RegisterClipboardFormatW("R13LabFormat");
        Tag = "q2a";
        IntPtr z = IntPtr.Zero;
        try
        {
            Kid w = StartKid("writer", "Wa", "--own window --empty 1 --fmt unicode --delayed 0");
            ReadOnce("a1 single read:", 13);

            Lab.Step("a2 OpenClipboard(NULL)", delegate { return DoOpen(z); });
            Lab.Step("a2 GetClipboardData(CF_UNICODETEXT) #1 (same open)", delegate { return DoGet(13); });
            Lab.Step("a2 GetClipboardData(CF_UNICODETEXT) #2 (same open)", delegate { return DoGet(13); });
            Lab.Step("a2 GetClipboardData(CF_UNICODETEXT) #3 (same open)", delegate { return DoGet(13); });
            Lab.Step("a2 CloseClipboard", DoClose);

            ReadOnce("a3 repeat read, same sequence number #1:", 13);
            ReadOnce("a3 repeat read, same sequence number #2:", 13);

            ReadOnce("a4 synthesized format:", CF_TEXT);
            ReadOnce("a5 synthesized format:", CF_LOCALE);
            ReadOnce("a6 synthesized format:", CF_OEMTEXT);
            ReadOnce("a7 FAILED read, format absent:", CF_WAVE);
            ReadOnce("a8 FAILED read, registered format absent:", Custom);
            Lab.Step("a9 FAILED read: GetClipboardData(CF_UNICODETEXT) without OpenClipboard", delegate { return DoGet(13); });

            Lab.Step("a10 OpenClipboard(NULL)", delegate { return DoOpen(z); });
            Lab.Step("a10 20x GetClipboardData(CF_UNICODETEXT) tight loop, one open", delegate
            {
                AssertIsolated(); int ok = 0;
                for (int i = 0; i < 20; i++) if (GetClipboardData(13) != IntPtr.Zero) ok++;
                return "succeeded=" + ok;
            });
            Lab.Step("a10 CloseClipboard", DoClose);

            Lab.Step("a11 20x (OpenClipboard, GetClipboardData(CF_UNICODETEXT), CloseClipboard) tight loop", delegate
            {
                AssertIsolated(); int ok = 0;
                for (int i = 0; i < 20; i++)
                {
                    if (!OpenClipboard(z)) continue;
                    if (GetClipboardData(13) != IntPtr.Zero) ok++;
                    CloseClipboard();
                }
                return "succeeded=" + ok;
            });
            StopKid(w);
        }
        finally { StopAllKids(); }
    }

    // ------------------------------------------------------------------ Q2b: APIs expected to be invisible
    static void ScQ2b()
    {
        Custom = RegisterClipboardFormatW("R13LabFormat");
        Tag = "q2b";
        IntPtr z = IntPtr.Zero;
        IntPtr hwnd = MakeWindow();
        try
        {
            Kid w = StartKid("writer", "Wb", "--own window --empty 1 --fmt unicode --delayed 0 --oncmd rewrite");
            Lab.Step("b1 OpenClipboard(NULL) + CloseClipboard", delegate { AssertIsolated(); bool o = OpenClipboard(z); bool c = CloseClipboard(); return "open=" + o + " close=" + c; });
            Lab.Step("b2 OpenClipboard(hwnd) + CloseClipboard", delegate { AssertIsolated(); bool o = OpenClipboard(hwnd); bool c = CloseClipboard(); return "open=" + o + " close=" + c; });
            Lab.Step("b3 IsClipboardFormatAvailable(CF_UNICODETEXT)", delegate { return "ret=" + IsClipboardFormatAvailable(13); });
            Lab.Step("b4 IsClipboardFormatAvailable(CF_WAVE) [absent]", delegate { return "ret=" + IsClipboardFormatAvailable(12); });
            Lab.Step("b5 CountClipboardFormats", delegate { return "ret=" + CountClipboardFormats(); });
            Lab.Step("b6 OpenClipboard(NULL)", delegate { return DoOpen(z); });
            Lab.Step("b6 EnumClipboardFormats (full enumeration)", delegate
            {
                StringBuilder sb = new StringBuilder(); uint f = 0; int n = 0;
                while ((f = EnumClipboardFormats(f)) != 0 && n < 64) { sb.Append(f).Append(' '); n++; }
                return "count=" + n + " formats=" + sb.ToString().Trim();
            });
            Lab.Step("b6 CloseClipboard", DoClose);
            Lab.Step("b7 GetClipboardSequenceNumber", delegate { return "ret=" + Seq(); });
            Lab.Step("b8 GetClipboardOwner", delegate { IntPtr o = GetClipboardOwner(); uint p = 0; if (o != z) GetWindowThreadProcessId(o, out p); return "owner!=0:" + (o != z) + " ownerPid=" + p; });
            Lab.Step("b9 GetOpenClipboardWindow", delegate { return "ret!=0:" + (GetOpenClipboardWindow() != z); });
            Lab.Step("b10 GetPriorityClipboardFormat({CF_UNICODETEXT,CF_TEXT})", delegate { return "ret=" + GetPriorityClipboardFormat(new uint[] { 13, 1 }, 2); });
            Lab.Step("b11 GetUpdatedClipboardFormats", delegate { uint[] a = new uint[32]; uint n; bool ok = GetUpdatedClipboardFormats(a, 32, out n); return "ok=" + ok + " n=" + n; });
            Lab.Step("b12 GetClipboardFormatNameW(custom)", delegate { StringBuilder sb = new StringBuilder(128); int n = GetClipboardFormatNameW(Custom, sb, 128); return "len=" + n; });
            Lab.Step("b13 RegisterClipboardFormatW(R13LabFormat2)", delegate { return "ret=" + RegisterClipboardFormatW("R13LabFormat2"); });
            Lab.Step("b14 AddClipboardFormatListener(hwnd)", delegate { return B(AddClipboardFormatListener(hwnd)); });
            ClipUpdates = 0;
            CmdKid(w);   // the writer rewrites the clipboard -> our listener must get WM_CLIPBOARDUPDATE
            Lab.Step("b15 message pump 300 ms as registered listener (after the writer rewrote the clipboard)", delegate { Pump(null, 300); return "WM_CLIPBOARDUPDATE received=" + ClipUpdates; });
            Lab.Step("b16 RemoveClipboardFormatListener(hwnd)", delegate { return B(RemoveClipboardFormatListener(hwnd)); });
            IntPtr next = z;
            Lab.Step("b17 SetClipboardViewer(hwnd)", delegate { next = SetClipboardViewer(hwnd); return "prev!=0:" + (next != z); });
            Lab.Step("b18 GetClipboardViewer", delegate { return "isUs=" + (GetClipboardViewer() == hwnd); });
            Lab.Step("b19 ChangeClipboardChain(hwnd, next)", delegate { return "ret=" + ChangeClipboardChain(hwnd, next); });
            StopKid(w);
        }
        finally { StopAllKids(); }
    }

    // ------------------------------------------------------------------ Q2c: what is OwnerPid
    static void ScQ2c()
    {
        Custom = RegisterClipboardFormatW("R13LabFormat");
        Tag = "q2c";
        IntPtr hwnd = MakeWindow();
        try
        {
            // c1/c2: owner window in another process, alive, then exited
            Kid w1 = StartKid("writer", "W1", "--own window --empty 1 --fmt unicode --onquit destroy");
            ReadOnce("c1 owner W1 (window owner) alive:", 13);
            StopKid(w1);
            ReadOnce("c2 owner W1 has EXITED (window destroyed first):", 13);

            // c3/c4: writer used OpenClipboard(NULL): there is no owner window at all
            Kid w2 = StartKid("writer", "W2", "--own null --empty 1 --fmt unicode");
            ReadOnce("c3 writer W2 used OpenClipboard(NULL), alive:", 13);
            StopKid(w2);
            ReadOnce("c4 writer W2 (NULL owner) has EXITED:", 13);

            // c5: owner W3 (window, Empty+Set unicode); then W4 ADDS a custom format without EmptyClipboard
            Kid w3 = StartKid("writer", "W3", "--own window --empty 1 --fmt unicode --onquit exit");
            Kid w4 = StartKid("writer", "W4", "--own null --empty 0 --fmt custom");
            ReadOnce("c5 read custom format written by W4 while clipboard owner is W3:", Custom);
            ReadOnce("c5 read CF_UNICODETEXT written by owner W3:", 13);
            StopKid(w4);
            ReadOnce("c6 W4 exited, owner W3 alive, read custom:", Custom);
            StopKid(w3);
            ReadOnce("c7 owner W3 exited WITHOUT DestroyWindow (process exit), read CF_UNICODETEXT:", 13);

            // c8: owner window destroyed but owner process still alive
            Kid w5 = StartKid("writer", "W5", "--own window --empty 1 --fmt unicode --oncmd destroywindow");
            ReadOnce("c8 owner W5 alive:", 13);
            CmdKid(w5);
            ReadOnce("c9 W5 destroyed its owner window but the PROCESS is alive:", 13);
            StopKid(w5);

            // c10: caller == owner
            WriteSeq("c10 self-write", hwnd, true, 13, false);
            ReadOnce("c10 self-read (caller is the owner):", 13);

            Lab.Step("c11 OpenClipboard(hwnd)", delegate { return DoOpen(hwnd); });
            Lab.Step("c11 EmptyClipboard (cleanup)", DoEmpty);
            Lab.Step("c11 CloseClipboard", DoClose);
        }
        finally { StopAllKids(); }
    }

    // ------------------------------------------------------------------ Q2d: delayed rendering
    static void ScQ2d()
    {
        Custom = RegisterClipboardFormatW("R13LabFormat");
        Tag = "q2d";
        try
        {
            Kid w6 = StartKid("writer", "W6", "--own window --empty 1 --fmt unicode --delayed 1 --onquit destroy");
            ReadOnce("d1 first read of a DELAYED format (owner W6 must render):", 13);
            ReadOnce("d2 second read (already rendered):", 13);
            StopKid(w6);
            ReadOnce("d3 read after owner W6 exited:", 13);

            Kid w7 = StartKid("writer", "W7", "--own window --empty 1 --fmt unicode --delayed 1 --onquit destroy");
            Lab.Step("d4 nothing read; owner W7 is now told to quit (expects WM_RENDERALLFORMATS)", delegate { return "seq=" + Seq(); });
            StopKid(w7);
            ReadOnce("d5 read after W7 rendered on exit:", 13);

            Kid w8 = StartKid("writer", "W8", "--own window --empty 1 --fmt unicode --delayed 1 --onquit destroy");
            ReadOnce("d6 read SYNTHESIZED CF_TEXT from a delayed CF_UNICODETEXT:", CF_TEXT);
            StopKid(w8);

            Kid w9 = StartKid("writer", "W9", "--own window --empty 1 --fmt unicode --delayed 1 --onquit exit");
            Lab.Step("d7 nothing read; owner W9 exits WITHOUT DestroyWindow", delegate { return "seq=" + Seq(); });
            StopKid(w9);
            ReadOnce("d8 read after W9 process exit with unrendered delayed format:", 13);
        }
        finally { StopAllKids(); }
    }

    // ------------------------------------------------------------------ Q2e: OLE clipboard
    static string OleRead(string label)
    {
        System.Runtime.InteropServices.ComTypes.IDataObject d = null;
        Lab.Step(label + " OleGetClipboard", delegate { AssertIsolated(); int hr = OleGetClipboard(out d); return "hr=0x" + hr.ToString("X8") + " obj=" + (d != null); });
        if (d == null) return "no object";
        FORMATETC f = new FORMATETC();
        f.cfFormat = 13; f.ptd = IntPtr.Zero; f.dwAspect = DVASPECT.DVASPECT_CONTENT; f.lindex = -1; f.tymed = TYMED.TYMED_HGLOBAL;
        Lab.Step(label + " IDataObject::QueryGetData(CF_UNICODETEXT)", delegate { int hr = d.QueryGetData(ref f); return "hr=0x" + hr.ToString("X8"); });
        Lab.Step(label + " IDataObject::EnumFormatEtc + Next", delegate
        {
            IEnumFORMATETC en = d.EnumFormatEtc(DATADIR.DATADIR_GET);
            FORMATETC[] one = new FORMATETC[1]; int[] got = new int[1]; int n = 0; StringBuilder sb = new StringBuilder();
            while (en.Next(1, one, got) == 0 && n < 64) { sb.Append((ushort)one[0].cfFormat).Append(' '); n++; }
            Marshal.ReleaseComObject(en);
            return "formats=" + sb.ToString().Trim();
        });
        Lab.Step(label + " IDataObject::GetData(CF_UNICODETEXT, TYMED_HGLOBAL)", delegate
        {
            STGMEDIUM m; d.GetData(ref f, out m);
            string r = "tymed=" + m.tymed + " " + (m.unionmember != IntPtr.Zero ? MatchU(m.unionmember) : "null");
            ReleaseStgMedium(ref m);
            return r;
        });
        Lab.Step(label + " release IDataObject", delegate { return "refs=" + Marshal.ReleaseComObject(d); });
        return "ok";
    }
    static void ScQ2e()
    {
        Custom = RegisterClipboardFormatW("R13LabFormat");
        Tag = "q2e";
        int hr0 = OleInitialize(IntPtr.Zero);
        Lab.Info("q2e reader OleInitialize", "hr=0x" + hr0.ToString("X8"));
        try
        {
            Kid o1 = StartKid("oleowner", "O1", "--onquit setnull");
            OleRead("e1 owner O1 alive, NOT flushed:");
            ReadOnce("e2 raw read while OLE-owned (not flushed):", 13);
            CmdKid(o1);   // OleFlushClipboard in the owner
            OleRead("e3 after OleFlushClipboard:");
            ReadOnce("e4 raw read after OleFlushClipboard:", 13);
            StopKid(o1);
            ReadOnce("e5 raw read after O1 exited (flushed data stays):", 13);

            Kid o2 = StartKid("oleowner", "O2", "--onquit setnull");
            Lab.Step("e6 nothing read; O2 is told to quit (OleSetClipboard(NULL))", delegate { return "seq=" + Seq(); });
            StopKid(o2);
            ReadOnce("e7 raw read after O2 removed its data object (expected to fail):", 13);

            Kid o3 = StartKid("oleowner", "O3", "--onquit none");
            Lab.Step("e8 nothing read; O3 is told to quit with only OleUninitialize", delegate { return "seq=" + Seq(); });
            StopKid(o3);
            ReadOnce("e9 raw read after O3 exit without flush:", 13);
        }
        finally { StopAllKids(); OleUninitialize(); }
    }

    // ------------------------------------------------------------------ compact read+write scenario (used for WOW64 and Kernel-Clipboard runs)
    static void ScReadBasic()
    {
        Custom = RegisterClipboardFormatW("R13LabFormat");
        Tag = "rb";
        IntPtr hwnd = MakeWindow();
        try
        {
            Kid w = StartKid("writer", "Wr", "--own window --empty 1 --fmt unicode");
            ReadOnce("rb1 read data owned by child Wr:", 13);
            ReadOnce("rb2 FAILED read, format absent:", CF_WAVE);
            StopKid(w);
            WriteSeq("rb3 self-write", hwnd, true, 13, false);
            ReadOnce("rb4 self-read:", 13);
            Lab.Step("rb5 OpenClipboard(hwnd)", delegate { return DoOpen(hwnd); });
            Lab.Step("rb5 EmptyClipboard (cleanup)", DoEmpty);
            Lab.Step("rb5 CloseClipboard", DoClose);
        }
        finally { StopAllKids(); }
    }

    // ------------------------------------------------------------------ Q8: event-loss stress (reads only, private station)
    // N failed GetClipboardData calls in a tight loop (the format is absent, so nothing is read and nothing is
    // modified); Q2 showed that every such call still produces one event 463, so the trace should hold exactly N.
    static void ScStress()
    {
        Tag = "stress";
        int n = int.Parse(Get("n", "100000"));
        Lab.Step("s1 OpenClipboard(NULL)", delegate { return DoOpen(IntPtr.Zero); });
        Lab.Step("s2 " + n + " x GetClipboardData(CF_WAVE) tight loop (format absent: every call fails)", delegate
        {
            AssertIsolated();
            int nulls = 0;
            for (int i = 0; i < n; i++) if (GetClipboardData(CF_WAVE) == IntPtr.Zero) nulls++;
            return "calls=" + n + " failed=" + nulls + " seq=" + Seq();
        });
        Lab.Step("s3 CloseClipboard", DoClose);
    }

    // ------------------------------------------------------------------ Q1 (459): clipboard access denied by a job-object UI limit
    static void ScQ1Job()
    {
        Custom = RegisterClipboardFormatW("R13LabFormat");
        Tag = "q1job";
        IntPtr hwnd = MakeWindow();
        try
        {
            WriteSeq("j0 unrestricted orchestrator write", hwnd, true, 13, false);
            Kid j1 = StartKid("writer", "J1", "--own window --empty 1 --fmt unicode --uilimit 4 --thenread 1");
            StopKid(j1);
            ReadOnce("j1 orchestrator read after J1 (did the restricted write change anything?):", 13);
            Kid j2 = StartKid("writer", "J2", "--own window --empty 1 --fmt unicode --uilimit 2 --thenread 1");
            StopKid(j2);
            WriteSeq("j2 unrestricted orchestrator re-write", hwnd, true, 13, false);
            Kid j3 = StartKid("writer", "J3", "--own null --empty 0 --fmt unicode --uilimit 6 --thenread 1");
            StopKid(j3);
            Lab.Step("j9 OpenClipboard(hwnd)", delegate { return DoOpen(hwnd); });
            Lab.Step("j9 EmptyClipboard (cleanup)", DoEmpty);
            Lab.Step("j9 CloseClipboard", DoClose);
        }
        finally { StopAllKids(); }
    }

    // ------------------------------------------------------------------ Q5: hooks (private desktop)
    static IntPtr HookNoop(int code, IntPtr w, IntPtr l) { return CallNextHookEx(IntPtr.Zero, code, w, l); }

    static string HookName(int id)
    {
        switch (id)
        {
            case -1: return "WH_MSGFILTER(-1)"; case 0: return "WH_JOURNALRECORD(0)"; case 2: return "WH_KEYBOARD(2)";
            case 3: return "WH_GETMESSAGE(3)"; case 4: return "WH_CALLWNDPROC(4)"; case 5: return "WH_CBT(5)";
            case 7: return "WH_MOUSE(7)"; case 9: return "WH_DEBUG(9)"; case 10: return "WH_SHELL(10)";
            case 11: return "WH_FOREGROUNDIDLE(11)"; case 12: return "WH_CALLWNDPROCRET(12)";
            case 13: return "WH_KEYBOARD_LL(13)"; case 14: return "WH_MOUSE_LL(14)";
        }
        return "hook(" + id + ")";
    }

    static void HookPair(int id, bool threadLocal, bool withModule, bool instant)
    {
        IntPtr h = IntPtr.Zero;
        IntPtr mod = withModule ? GetModuleHandleW(null) : IntPtr.Zero;
        uint tid = threadLocal ? GetCurrentThreadId() : 0;
        string what = HookName(id) + (threadLocal ? " thread-local" : " GLOBAL") + (withModule ? " hmod=exe" : " hmod=NULL");
        try
        {
            if (instant)
            {
                Lab.Step("SetWindowsHookExW " + what + " + immediate UnhookWindowsHookEx", delegate
                {
                    h = SetWindowsHookExW(id, hookKeep, mod, tid);
                    int e = Marshal.GetLastWin32Error();
                    if (h == IntPtr.Zero) return "FAILED err=" + e;
                    string r = "handle=0x" + h.ToInt64().ToString("X");
                    bool u = UnhookWindowsHookEx(h); h = IntPtr.Zero;
                    return r + " unhook=" + u;
                });
                return;
            }
            Lab.Step("SetWindowsHookExW " + what, delegate
            {
                h = SetWindowsHookExW(id, hookKeep, mod, tid);
                int e = Marshal.GetLastWin32Error();
                return h == IntPtr.Zero ? "FAILED err=" + e : "handle=0x" + h.ToInt64().ToString("X") + " pfn=0x" + Marshal.GetFunctionPointerForDelegate(hookKeep).ToInt64().ToString("X");
            });
            if (h != IntPtr.Zero)
            {
                IntPtr hh = h;
                Lab.Step("UnhookWindowsHookEx " + HookName(id), delegate { bool u = UnhookWindowsHookEx(hh); return "ok=" + u; });
                h = IntPtr.Zero;
            }
        }
        finally { if (h != IntPtr.Zero) UnhookWindowsHookEx(h); }
    }

    static void ScHooks()
    {
        AssertIsolated();   // all hook-type tests live on the private desktop: no user input can ever reach them
        Tag = "hooks";
        MakeWindow();       // make sure the thread is a full GUI thread
        HookPair(13, false, true, false);
        HookPair(14, false, true, false);
        HookPair(2, true, false, false);
        HookPair(3, true, false, false);
        HookPair(7, true, false, false);
        HookPair(4, true, false, false);
        HookPair(12, true, false, false);
        HookPair(5, true, false, false);
        HookPair(10, true, false, false);
        HookPair(11, true, false, false);
        HookPair(9, true, false, false);
        HookPair(-1, true, false, false);
        // global DLL-style registrations (hmod given, thread 0), removed in the same instant
        HookPair(2, false, true, true);
        HookPair(3, false, true, true);
        HookPair(0, false, true, true);
        // Module-backed registrations: hmod = user32.dll and a procedure address INSIDE that module, which is what a
        // real DLL-based hook looks like to the kernel (a CLR thunk lies outside every module). The address is never
        // called: the hook is removed in the same instant, on the private desktop, and no message is pumped in between.
        IntPtr u32 = GetModuleHandleW("user32.dll");
        IntPtr inMod = GetProcAddress(u32, "CallNextHookEx");
        Lab.Info("hooks", "user32 hmod=0x" + u32.ToInt64().ToString("X") + " in-module address=0x" + inMod.ToInt64().ToString("X") + " exe hmod=0x" + GetModuleHandleW(null).ToInt64().ToString("X"));
        int[] ids = new int[] { 3, 3, 2, 13 };
        uint[] tids = new uint[] { GetCurrentThreadId(), 0, 0, 0 };
        for (int i = 0; i < ids.Length; i++)
        {
            int id = ids[i]; uint tid = tids[i];
            Lab.Step("MODULE-BACKED SetWindowsHookExW " + HookName(id) + (tid == 0 ? " GLOBAL" : " thread-local") + " hmod=user32 pfn inside user32 + immediate UnhookWindowsHookEx", delegate
            {
                IntPtr h = SetWindowsHookExRaw(id, inMod, u32, tid);
                int e = Marshal.GetLastWin32Error();
                if (h == IntPtr.Zero) return "FAILED err=" + e;
                bool u = UnhookWindowsHookEx(h);
                return "handle=0x" + h.ToInt64().ToString("X") + " unhook=" + u;
            });
        }
        Lab.Step("MIXED SetWindowsHookExW WH_KEYBOARD_LL(13) GLOBAL hmod=user32 but pfn OUTSIDE user32 (CLR thunk) + immediate UnhookWindowsHookEx", delegate
        {
            IntPtr h = SetWindowsHookExW(13, hookKeep, u32, 0);
            int e = Marshal.GetLastWin32Error();
            if (h == IntPtr.Zero) return "FAILED err=" + e;
            bool u = UnhookWindowsHookEx(h);
            return "handle=0x" + h.ToInt64().ToString("X") + " unhook=" + u + " pfn=0x" + Marshal.GetFunctionPointerForDelegate(hookKeep).ToInt64().ToString("X");
        });
        // failing calls
        Lab.Step("FAIL-1 SetWindowsHookExW WH_KEYBOARD(2) GLOBAL with hmod=NULL (expect 1428)", delegate
        {
            IntPtr h = SetWindowsHookExW(2, hookKeep, IntPtr.Zero, 0); int e = Marshal.GetLastWin32Error();
            if (h != IntPtr.Zero) { UnhookWindowsHookEx(h); return "UNEXPECTED success, unhooked"; }
            return "FAILED err=" + e;
        });
        Lab.Step("FAIL-2 SetWindowsHookExW WH_KEYBOARD_LL(13) with a thread id (expect 1429)", delegate
        {
            IntPtr h = SetWindowsHookExW(13, hookKeep, GetModuleHandleW(null), GetCurrentThreadId()); int e = Marshal.GetLastWin32Error();
            if (h != IntPtr.Zero) { UnhookWindowsHookEx(h); return "UNEXPECTED success, unhooked"; }
            return "FAILED err=" + e;
        });
        Lab.Step("FAIL-3 SetWindowsHookExW invalid hook id 99 (expect 1426)", delegate
        {
            IntPtr h = SetWindowsHookExW(99, hookKeep, IntPtr.Zero, GetCurrentThreadId()); int e = Marshal.GetLastWin32Error();
            if (h != IntPtr.Zero) { UnhookWindowsHookEx(h); return "UNEXPECTED success, unhooked"; }
            return "FAILED err=" + e;
        });
        Lab.Step("FAIL-4 SetWindowsHookExW WH_KEYBOARD(2) for a non-existent thread id (expect 1444)", delegate
        {
            IntPtr h = SetWindowsHookExW(2, hookKeep, IntPtr.Zero, 0x7FFFFFF0); int e = Marshal.GetLastWin32Error();
            if (h != IntPtr.Zero) { UnhookWindowsHookEx(h); return "UNEXPECTED success, unhooked"; }
            return "FAILED err=" + e;
        });
        Lab.Step("FAIL-5 SetWindowsHookExW WH_KEYBOARD_LL(13) with NULL hook procedure (expect 1427)", delegate
        {
            IntPtr h = SetWindowsHookExRaw(13, IntPtr.Zero, GetModuleHandleW(null), 0); int e = Marshal.GetLastWin32Error();
            if (h != IntPtr.Zero) { UnhookWindowsHookEx(h); return "UNEXPECTED success, unhooked"; }
            return "FAILED err=" + e;
        });
        Lab.Step("FAIL-6 UnhookWindowsHookEx(invalid handle)", delegate { bool u = UnhookWindowsHookEx(new IntPtr(0x12345)); return "ok=" + u + " err=" + Marshal.GetLastWin32Error(); });
        // SetWinEventHook is a different API (manifest event 1000 looks like its audit record): no-op callback, private desktop
        IntPtr we = IntPtr.Zero;
        try
        {
            Lab.Step("SetWinEventHook(EVENT_SYSTEM_FOREGROUND 3..3, WINEVENT_OUTOFCONTEXT, all processes/threads)", delegate
            {
                we = SetWinEventHook(3, 3, IntPtr.Zero, winEventKeep, 0, 0, 0);
                return we == IntPtr.Zero ? "FAILED err=" + Marshal.GetLastWin32Error() : "handle=0x" + we.ToInt64().ToString("X");
            });
            if (we != IntPtr.Zero)
            {
                IntPtr w2 = we;
                Lab.Step("UnhookWinEvent", delegate { bool u = UnhookWinEvent(w2); return "ok=" + u; });
                we = IntPtr.Zero;
            }
        }
        finally { if (we != IntPtr.Zero) UnhookWinEvent(we); }
    }

    // interactive desktop: WH_KEYBOARD_LL set and removed in the same instant (same thing the smoke test did)
    static void ScHookInstant()
    {
        Tag = "hookll";
        IntPtr h = IntPtr.Zero;
        try
        {
            Lab.Step("SetWindowsHookExW WH_KEYBOARD_LL(13) GLOBAL on the interactive desktop + immediate UnhookWindowsHookEx", delegate
            {
                h = SetWindowsHookExW(13, hookKeep, GetModuleHandleW(null), 0);
                int e = Marshal.GetLastWin32Error();
                if (h == IntPtr.Zero) return "FAILED err=" + e;
                string r = "handle=0x" + h.ToInt64().ToString("X") + " pfn=0x" + Marshal.GetFunctionPointerForDelegate(hookKeep).ToInt64().ToString("X") + " hmod=0x" + GetModuleHandleW(null).ToInt64().ToString("X");
                bool u = UnhookWindowsHookEx(h); h = IntPtr.Zero;
                return r + " unhook=" + u;
            });
        }
        finally { if (h != IntPtr.Zero) UnhookWindowsHookEx(h); }
    }

    // ------------------------------------------------------------------ Q6: hot key
    static void ScHotkey()
    {
        Tag = "hotkey";
        bool reg = false;
        try
        {
            // MOD_ALT|MOD_CONTROL|MOD_SHIFT|MOD_NOREPEAT + VK_F24: a combination nobody can type
            Lab.Step("RegisterHotKey(NULL, 0xB13, CTRL+ALT+SHIFT+NOREPEAT, VK_F24)", delegate { reg = RegisterHotKey(IntPtr.Zero, 0xB13, 0x4007, VK_F24); return "ok=" + reg + (reg ? "" : " err=" + Marshal.GetLastWin32Error()); });
            Lab.Step("UnregisterHotKey(NULL, 0xB13)", delegate { bool u = UnregisterHotKey(IntPtr.Zero, 0xB13); if (u) reg = false; return "ok=" + u; });
            IntPtr hwnd = MakeWindow();
            Lab.Step("RegisterHotKey(hwnd, 0xB14, CTRL+ALT+SHIFT+NOREPEAT, VK_F24)", delegate { reg = RegisterHotKey(hwnd, 0xB14, 0x4007, VK_F24); return "ok=" + reg + (reg ? "" : " err=" + Marshal.GetLastWin32Error()); });
            Lab.Step("UnregisterHotKey(hwnd, 0xB14)", delegate { bool u = UnregisterHotKey(hwnd, 0xB14); if (u) reg = false; return "ok=" + u; });
            DestroyWindow(hwnd);
        }
        finally { if (reg) { UnregisterHotKey(IntPtr.Zero, 0xB13); } }
    }

    // ------------------------------------------------------------------ interactive CF_LOCALE read (the only interactive clipboard read)
    static void ScLocale()
    {
        Tag = "locale";
        // No gaps between open and close: the interactive clipboard is held open for microseconds only.
        uint seq = GetClipboardSequenceNumber();
        bool opened = false;
        try
        {
            Lab.Step("interactive OpenClipboard(NULL)", delegate { opened = OpenClipboard(IntPtr.Zero); return "ok=" + opened + (opened ? "" : " err=" + Marshal.GetLastWin32Error()) + " seq=" + seq; });
            if (opened)
            {
                Lab.StepNoGap("interactive IsClipboardFormatAvailable(CF_LOCALE)", delegate { return "ret=" + IsClipboardFormatAvailable(CF_LOCALE); });
                Lab.StepNoGap("interactive GetClipboardData(CF_LOCALE)  [the only format ever requested]", delegate
                {
                    IntPtr h = GetClipboardData(CF_LOCALE); int e = Marshal.GetLastWin32Error();
                    return "handle!=0:" + (h != IntPtr.Zero) + (h == IntPtr.Zero ? " err=" + e : "");
                });
            }
        }
        finally { if (opened) Lab.StepNoGap("interactive CloseClipboard", delegate { return "ok=" + CloseClipboard(); }); }
        Lab.Info("locale", "interactive seq before=" + seq + " after=" + GetClipboardSequenceNumber());
    }

    static void ScRawInput()
    {
        Tag = "rawinput";
        Lab.Step("RegisterRawInputDevices(UsagePage=1, Usage=6 keyboard, Flags=0, hwndTarget=NULL)", delegate
        {
            RAWINPUTDEVICE[] d = new RAWINPUTDEVICE[1]; d[0].UsagePage = 1; d[0].Usage = 6; d[0].Flags = 0; d[0].Target = IntPtr.Zero;
            bool ok = RegisterRawInputDevices(d, 1, (uint)Marshal.SizeOf(typeof(RAWINPUTDEVICE)));
            return "ok=" + ok + (ok ? "" : " err=" + Marshal.GetLastWin32Error());
        });
        Lab.Step("RegisterRawInputDevices(UsagePage=1, Usage=6, Flags=RIDEV_REMOVE)", delegate
        {
            RAWINPUTDEVICE[] d = new RAWINPUTDEVICE[1]; d[0].UsagePage = 1; d[0].Usage = 6; d[0].Flags = 1; d[0].Target = IntPtr.Zero;
            bool ok = RegisterRawInputDevices(d, 1, (uint)Marshal.SizeOf(typeof(RAWINPUTDEVICE)));
            return "ok=" + ok + (ok ? "" : " err=" + Marshal.GetLastWin32Error());
        });
    }

    // Q10: one RegisterRawInputDevices call with several entries. Does Win32k write one 1001 event per entry,
    // or one per call (and then for which entry)? Each array is registered (flags 0, no target window, so the
    // registration follows the keyboard focus and this window-less process receives nothing), then removed.
    static string RegisterArray(ushort[] usages, uint flags)
    {
        RAWINPUTDEVICE[] d = new RAWINPUTDEVICE[usages.Length];
        for (int i = 0; i < usages.Length; i++) { d[i].UsagePage = 1; d[i].Usage = usages[i]; d[i].Flags = flags; d[i].Target = IntPtr.Zero; }
        bool ok = RegisterRawInputDevices(d, (uint)d.Length, (uint)Marshal.SizeOf(typeof(RAWINPUTDEVICE)));
        return "ok=" + ok + (ok ? "" : " err=" + Marshal.GetLastWin32Error());
    }

    static void ScRawInputArrays()
    {
        Tag = "rawinput-arrays";
        ushort[][] arrays = new ushort[][] {
            new ushort[] { 2, 6 },      // mouse, keyboard (keyboard last)
            new ushort[] { 6, 2 },      // keyboard, mouse (keyboard first)
            new ushort[] { 2, 6, 5 },   // mouse, keyboard, gamepad (keyboard in the middle)
        };
        foreach (ushort[] usages in arrays)
        {
            string list = string.Join(",", Array.ConvertAll(usages, u => u.ToString()));
            ushort[] copy = usages;
            Lab.Step("RegisterRawInputDevices([" + list + "] page 1, Flags=0, hwndTarget=NULL)", delegate { return RegisterArray(copy, 0); });
            Lab.Step("RegisterRawInputDevices([" + list + "] page 1, Flags=RIDEV_REMOVE)", delegate { return RegisterArray(copy, 1); });
        }
    }

    // ------------------------------------------------------------------ Q4: GetAsyncKeyState
    static void PollOne(int vk, int count, int sleepMs)
    {
        for (int i = 0; i < count; i++)
        {
            GetAsyncKeyState(vk);               // result discarded
            if (sleepMs > 0) Thread.Sleep(sleepMs);
        }
    }
    static readonly int[] Letters = BuildLetters();
    static int[] BuildLetters()
    {
        List<int> l = new List<int>();
        for (int v = 0x41; v <= 0x5A; v++) l.Add(v);   // VK_A..VK_Z
        l.Add(0x10);                                    // VK_SHIFT
        return l.ToArray();
    }
    static int PollLetters(int rounds, int sleepMs)
    {
        int calls = 0;
        for (int r = 0; r < rounds; r++)
        {
            for (int i = 0; i < Letters.Length; i++) { GetAsyncKeyState(Letters[i]); calls++; }   // results discarded
            if (sleepMs > 0) Thread.Sleep(sleepMs);
        }
        return calls;
    }
    // press=false -> key down, press=true -> key up. Only VK_F24, budget enforced on key-down.
    static bool F24(bool up)
    {
        if (!up) SpendBudget();
        INPUT[] a = new INPUT[1];
        a[0].type = 1; a[0].u.ki.wVk = (ushort)VK_F24; a[0].u.ki.dwFlags = up ? 2u : 0u;
        return SendInput(1, a, Marshal.SizeOf(typeof(INPUT))) == 1;
    }
    static bool F24Tap()
    {
        SpendBudget();
        INPUT[] a = new INPUT[2];
        a[0].type = 1; a[0].u.ki.wVk = (ushort)VK_F24; a[0].u.ki.dwFlags = 0;
        a[1].type = 1; a[1].u.ki.wVk = (ushort)VK_F24; a[1].u.ki.dwFlags = 2;
        return SendInput(2, a, Marshal.SizeOf(typeof(INPUT))) == 2;
    }
    static void SpendBudget()
    {
        string path = Get("budget", null);
        if (path == null) throw new InvalidOperationException("no --budget file: refusing to inject");
        int used = 0;
        if (File.Exists(path)) int.TryParse(File.ReadAllText(path).Trim(), out used);
        if (used >= MaxF24) throw new InvalidOperationException("F24 injection budget exhausted (" + used + "/" + MaxF24 + ")");
        File.WriteAllText(path, (used + 1).ToString());
        Lab.Info("f24.budget", "used=" + (used + 1) + "/" + MaxF24);
    }
    static void HoldF24(Action body)
    {
        bool down = false;
        try
        {
            Lab.StepNoGap("SendInput VK_F24 DOWN", delegate { down = F24(false); return "sent=" + down + (down ? "" : " err=" + Marshal.GetLastWin32Error()); });
            body();
        }
        finally
        {
            if (down) Lab.StepNoGap("SendInput VK_F24 UP", delegate { return "sent=" + F24(true); });
        }
    }
    static void FgInfo(string label)
    {
        IntPtr fg = GetForegroundWindow(); uint fpid = 0;
        if (fg != IntPtr.Zero) GetWindowThreadProcessId(fg, out fpid);
        LASTINPUTINFO lii = new LASTINPUTINFO(); lii.cbSize = 8; GetLastInputInfo(ref lii);
        uint age = GetTickCount() - lii.dwTime;
        Lab.Info("context." + label, "foreground.pid=" + fpid + " callerIsForeground=" + (fpid == (uint)Lab.Pid) + " msSinceLastUserInput=" + age + " at=" + Lab.Iso(Lab.Now()));
    }

    static void ScGaks()
    {
        string c = Opt["case"];
        int n = int.Parse(Get("n", "1000"));
        int hold = int.Parse(Get("hold", "60"));
        Tag = "gaks." + c;
        FgInfo("start");
        switch (c)
        {
            case "baseline":
                Lab.Step("poll VK_F24 x" + n + " tight loop, no key injected", delegate { PollOne(VK_F24, n, 0); return "calls=" + n + " (results discarded)"; });
                break;
            case "vk":
                {
                    // one arbitrary virtual key, tight loop, nothing injected (used to probe user32's user-mode key-state cache)
                    int vk = Convert.ToInt32(Opt["vk"], 16);
                    Lab.Step("poll vKey=0x" + vk.ToString("X2") + " x" + n + " tight loop, no key injected", delegate { PollOne(vk, n, 0); return "calls=" + n + " (results discarded)"; });
                    break;
                }
            case "letters":
                Lab.Step("poll VK_A..VK_Z+VK_SHIFT, " + n + " rounds tight loop, no key injected", delegate { int k = PollLetters(n, 0); return "calls=" + k + " (results discarded)"; });
                break;
            case "hold":
                // slow polling while a key is held: 10 calls spread over ~150 ms
                HoldF24(delegate
                {
                    Thread.Sleep(60);
                    Lab.StepNoGap("poll VK_F24 x10 @~10ms WHILE F24 is held down", delegate { PollOne(VK_F24, 10, 10); return "calls=10 (results discarded)"; });
                });
                Lab.Step("poll VK_F24 x10 @~10ms after release", delegate { PollOne(VK_F24, 10, 10); return "calls=10 (results discarded)"; });
                break;
            case "tap":
                Lab.Step("poll VK_F24 x100 tight, before the tap", delegate { PollOne(VK_F24, 100, 0); return "calls=100"; });
                Lab.Step("SendInput VK_F24 DOWN+UP in one call (tap)", delegate { return "sent=" + F24Tap(); });
                Lab.StepNoGap("poll VK_F24 x10 @~10ms right after the tap (key is up, only the 'pressed since last call' bit can be set)", delegate { PollOne(VK_F24, 10, 10); return "calls=10 (results discarded)"; });
                break;
            case "burst":
                // key event K1 (F24 down) -> wait 'hold' ms -> N calls in a tight loop -> key event K2 (F24 up)
                HoldF24(delegate
                {
                    if (hold > 0) Thread.Sleep(hold);
                    Lab.StepNoGap("poll VK_F24 x" + n + " tight loop between F24 DOWN and F24 UP (hold=" + hold + "ms)", delegate { PollOne(VK_F24, n, 0); return "calls=" + n + " (results discarded)"; });
                });
                break;
            case "burst-letters":
                HoldF24(delegate
                {
                    if (hold > 0) Thread.Sleep(hold);
                    Lab.StepNoGap("poll VK_A..VK_Z+VK_SHIFT x" + n + " rounds tight between F24 DOWN and F24 UP (F24 itself NOT polled)", delegate { int k = PollLetters(n, 0); return "calls=" + k + " (results discarded)"; });
                });
                break;
            case "counter":
                Lab.Step("K0: SendInput VK_F24 DOWN+UP (tap) to reset the kernel's 'last key event' time", delegate { return "sent=" + F24Tap(); });
                Lab.Step("A: poll VK_F24 x5000 tight, no key down", delegate { PollOne(VK_F24, 5000, 0); return "calls=5000"; });
                Thread.Sleep(300);
                HoldF24(delegate
                {
                    Thread.Sleep(40);
                    Lab.StepNoGap("B: poll VK_F24 x3000 tight while F24 is held", delegate { PollOne(VK_F24, 3000, 0); return "calls=3000"; });
                });
                Lab.Step("C: single GetAsyncKeyState(VK_F24) after release (count=1 stays pending)", delegate { GetAsyncKeyState(VK_F24); return "discarded"; });
                break;
            case "gui-timer":
                {
                    IntPtr hwnd = MakeWindow();     // hidden, never shown or activated
                    TimerBurst = n;
                    UIntPtr t = SetTimer(hwnd, (UIntPtr)1u, 10, IntPtr.Zero);
                    try
                    {
                        HoldF24(delegate
                        {
                            Lab.StepNoGap("GUI thread: message loop " + Math.Max(hold, 200) + " ms; each WM_TIMER does " + n + " GetAsyncKeyState(VK_F24) calls; F24 held", delegate { TimerCalls = 0; Pump(null, Math.Max(hold, 200)); return "timerTicks=" + TimerCalls + " calls=" + (TimerCalls * n); });
                        });
                    }
                    finally { KillTimer(hwnd, (UIntPtr)1u); DestroyWindow(hwnd); }
                    break;
                }
            case "getkeystate":
                HoldF24(delegate
                {
                    if (hold > 0) Thread.Sleep(hold);
                    Lab.StepNoGap("GetKeyState(VK_F24) x" + n + " tight while F24 is held (no GetAsyncKeyState in this process)", delegate
                    {
                        for (int i = 0; i < n; i++) GetKeyState(VK_F24);
                        return "calls=" + n + " (results discarded)";
                    });
                    Lab.StepNoGap("GetKeyboardState x" + n + " tight while F24 is held", delegate
                    {
                        byte[] buf = new byte[256];
                        for (int i = 0; i < n; i++) GetKeyboardState(buf);
                        Array.Clear(buf, 0, buf.Length);
                        return "calls=" + n + " (buffer wiped, never read)";
                    });
                });
                break;
            case "hold-go":
                {
                    // Holds F24 while ANOTHER helper process polls (attribution test: who is named in the event?).
                    string evName = Opt["go"];
                    EventWaitHandle go = EventWaitHandle.OpenExisting(evName);
                    EventWaitHandle done = EventWaitHandle.OpenExisting(evName + "-done");
                    HoldF24(delegate
                    {
                        Thread.Sleep(40);
                        go.Set();
                        bool ok = done.WaitOne(3000);
                        Lab.Info("hold-go", "other poller finished=" + ok);
                    });
                    break;
                }
            case "poll-on-go":
                {
                    // Interactive-desktop poller that never injects anything: waits for the holder, polls, reports back.
                    string evName = Opt["go"];
                    EventWaitHandle go = EventWaitHandle.OpenExisting(evName);
                    EventWaitHandle done = EventWaitHandle.OpenExisting(evName + "-done");
                    if (!go.WaitOne(20000)) throw new Exception("go event timeout");
                    Lab.StepNoGap("poll VK_F24 x" + n + " tight from a process that injects nothing (another process holds F24)", delegate { PollOne(VK_F24, n, 0); return "calls=" + n + " (results discarded)"; });
                    done.Set();
                    break;
                }
            default: throw new ArgumentException("case");
        }
        FgInfo("end");
    }
    static int TimerBurst = 1;

    // run in host/run mode: this process is on the PRIVATE desktop and polls; nothing is injected here
    // (SendInput from a non-input desktop is not possible); the harness injects from a second, interactive helper.
    static void ScGaksPrivate()
    {
        Tag = "gaks.private";
        int n = int.Parse(Get("n", "5000"));
        string evName = Get("go", null);
        EventWaitHandle go = EventWaitHandle.OpenExisting(evName);
        EventWaitHandle done = EventWaitHandle.OpenExisting(evName + "-done");
        Lab.Info("gaks.private", "waiting for go");
        if (!go.WaitOne(20000)) throw new Exception("go event timeout");
        Lab.StepNoGap("poll VK_F24 x" + n + " tight from a PRIVATE (non-input) desktop while F24 is held by the interactive helper", delegate { PollOne(VK_F24, n, 0); return "calls=" + n + " (results discarded)"; });
        done.Set();
    }
}
