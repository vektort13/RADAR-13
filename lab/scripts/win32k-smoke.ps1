$ErrorActionPreference = 'Stop'
# Harmless smoke probe of Microsoft-Windows-Win32k (clipboard and keyboard API
# auditing events). Requires an elevated PowerShell. It never reads clipboard
# content (only CF_LOCALE, a language id), installs a no-op hook for a moment
# and polls the state of F24, a key nobody types.
$sp = Join-Path $PSScriptRoot '..\results\26200.9974\raw'
New-Item -ItemType Directory -Force $sp | Out-Null
$etl = Join-Path $sp 'r13-smoke.etl'
$xml = Join-Path $sp 'r13-smoke.xml'
Remove-Item $etl, $xml -ErrorAction SilentlyContinue

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class R13Smoke {
  [DllImport("user32.dll", SetLastError=true)] public static extern bool OpenClipboard(IntPtr hWnd);
  [DllImport("user32.dll", SetLastError=true)] public static extern bool CloseClipboard();
  [DllImport("user32.dll", SetLastError=true)] public static extern IntPtr GetClipboardData(uint fmt);
  [DllImport("user32.dll")] public static extern bool IsClipboardFormatAvailable(uint fmt);
  [DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();
  [DllImport("user32.dll")] public static extern short GetAsyncKeyState(int vk);
  public delegate IntPtr HookProc(int code, IntPtr w, IntPtr l);
  [DllImport("user32.dll", SetLastError=true)] public static extern IntPtr SetWindowsHookExW(int id, HookProc fn, IntPtr hMod, uint tid);
  [DllImport("user32.dll", SetLastError=true)] public static extern bool UnhookWindowsHookEx(IntPtr h);
  [DllImport("user32.dll")] public static extern IntPtr CallNextHookEx(IntPtr h, int code, IntPtr w, IntPtr l);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr GetModuleHandleW(string n);
  [StructLayout(LayoutKind.Sequential)] public struct RAWINPUTDEVICE { public ushort UsagePage; public ushort Usage; public uint Flags; public IntPtr Target; }
  [DllImport("user32.dll", SetLastError=true)] public static extern bool RegisterRawInputDevices(RAWINPUTDEVICE[] d, uint n, uint cb);
  [StructLayout(LayoutKind.Sequential)] public struct KEYBDINPUT { public ushort wVk; public ushort wScan; public uint dwFlags; public uint time; public IntPtr dwExtraInfo; }
  [StructLayout(LayoutKind.Explicit, Size=40)] public struct INPUT { [FieldOffset(0)] public uint type; [FieldOffset(8)] public KEYBDINPUT ki; }
  [DllImport("user32.dll", SetLastError=true)] public static extern uint SendInput(uint n, INPUT[] inputs, int cb);
  static HookProc keep;
  static IntPtr Proc(int code, IntPtr w, IntPtr l) { return CallNextHookEx(IntPtr.Zero, code, w, l); }
  public static string Hook() {
    keep = new HookProc(Proc);
    IntPtr h = SetWindowsHookExW(13, keep, GetModuleHandleW(null), 0);
    int err = Marshal.GetLastWin32Error();
    if (h == IntPtr.Zero) return "hook failed " + err;
    bool un = UnhookWindowsHookEx(h);
    return "hook ok, unhook=" + un;
  }
  public static string ClipReadLocale() {
    uint seq = GetClipboardSequenceNumber();
    if (!OpenClipboard(IntPtr.Zero)) return "open failed " + Marshal.GetLastWin32Error();
    bool avail = IsClipboardFormatAvailable(16);
    IntPtr h = GetClipboardData(16);
    int err = Marshal.GetLastWin32Error();
    CloseClipboard();
    return "CF_LOCALE avail=" + avail + " handle=" + (h != IntPtr.Zero) + " err=" + err + " seq=" + seq;
  }
  public static int Poll(int n) { int c = 0; for (int i = 0; i < n; i++) { GetAsyncKeyState(0x87); c++; System.Threading.Thread.Sleep(5); } return c; }
  public static string Raw() {
    RAWINPUTDEVICE[] d = new RAWINPUTDEVICE[1]; d[0].UsagePage = 1; d[0].Usage = 6; d[0].Flags = 0; d[0].Target = IntPtr.Zero;
    bool ok = RegisterRawInputDevices(d, 1, (uint)Marshal.SizeOf(typeof(RAWINPUTDEVICE)));
    int err = Marshal.GetLastWin32Error();
    d[0].Flags = 1;
    bool ok2 = RegisterRawInputDevices(d, 1, (uint)Marshal.SizeOf(typeof(RAWINPUTDEVICE)));
    return "raw register=" + ok + " err=" + err + " remove=" + ok2;
  }
  public static uint PressF24() {
    INPUT[] a = new INPUT[2];
    a[0].type = 1; a[0].ki.wVk = 0x87; a[0].ki.dwFlags = 0;
    a[1].type = 1; a[1].ki.wVk = 0x87; a[1].ki.dwFlags = 2;
    return SendInput(2, a, Marshal.SizeOf(typeof(INPUT)));
  }
}
'@

"PID=$PID"
logman stop r13smoke -ets 2>$null | Out-Null
logman start r13smoke -p "Microsoft-Windows-Win32k" 0xC0000000400 0x5 -o $etl -ets | Out-Null
logman update r13smoke -p "Microsoft-Windows-Kernel-Clipboard" 0xFFFFFFFFFFFFFFFF 0x5 -ets | Out-Null
Start-Sleep -Milliseconds 500

"1) " + [R13Smoke]::ClipReadLocale()
Start-Sleep -Milliseconds 200
"2) " + [R13Smoke]::Hook()
Start-Sleep -Milliseconds 200
"3) " + [R13Smoke]::Raw()
Start-Sleep -Milliseconds 200
"4) poll " + [R13Smoke]::Poll(100)
"5) F24 injected: " + [R13Smoke]::PressF24()
"6) poll " + [R13Smoke]::Poll(200)
Start-Sleep -Milliseconds 800

logman stop r13smoke -ets | Out-Null
"ETL bytes: " + (Get-Item $etl).Length
tracerpt $etl -o $xml -of XML -lr -y | Out-Null
"XML bytes: " + (Get-Item $xml).Length

[xml]$doc = Get-Content $xml -Raw
$ns = New-Object System.Xml.XmlNamespaceManager($doc.NameTable)
$ns.AddNamespace('e', 'http://schemas.microsoft.com/win/2004/08/events/event')
$events = $doc.SelectNodes('//e:Event', $ns)
"total events: " + $events.Count
$summary = @{}
foreach ($ev in $events) {
  $prov = $ev.System.Provider.Name
  $id = $ev.System.EventID.'#text'; if (-not $id) { $id = $ev.System.EventID }
  $k = "$prov / $id"
  if ($summary.ContainsKey($k)) { $summary[$k]++ } else { $summary[$k] = 1 }
}
$summary.GetEnumerator() | Sort-Object Name | ForEach-Object { "{0,6}  {1}" -f $_.Value, $_.Name }

"=== events from our PID ($PID) or naming it"
$shown = 0
foreach ($ev in $events) {
  $epid = $ev.System.Execution.ProcessID
  $txt = $ev.OuterXml
  if (($epid -eq "$PID") -or ($txt -match ">$PID<")) {
    $id = $ev.System.EventID.'#text'; if (-not $id) { $id = $ev.System.EventID }
    $data = @()
    foreach ($d in $ev.EventData.Data) { $data += ("{0}={1}" -f $d.Name, $d.'#text') }
    "[{0}] id={1} execPid={2} :: {3}" -f $ev.System.Provider.Name, $id, $epid, ($data -join '; ')
    $shown++
    if ($shown -ge 40) { "... (truncated)"; break }
  }
}

"=== Kernel-Clipboard/Operational channel, newest 3"
wevtutil qe "Microsoft-Windows-Kernel-Clipboard/Operational" /c:3 /rd:true /f:text
