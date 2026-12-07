param(
    [string]$OutputPath = (Join-Path $PSScriptRoot '../../target/window-motion.json')
)

$ErrorActionPreference = 'Stop'

# Exercise only the installed host's own window messages. This does not
# terminate a process, write its memory, or change any Windows policy.
if (-not ('Radar13WindowMotionProbe' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class Radar13WindowMotionProbe {
    public sealed class Window {
        public IntPtr Handle;
        public uint ProcessId;
        public string Image;
    }
    private delegate bool EnumProc(IntPtr hwnd, IntPtr parameter);
    [DllImport("user32.dll")] private static extern bool EnumWindows(EnumProc callback, IntPtr parameter);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] private static extern int GetClassNameW(IntPtr hwnd, StringBuilder name, int count);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint processId);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hwnd);
    [DllImport("user32.dll", SetLastError=true)] private static extern bool PostMessageW(IntPtr hwnd, uint message, IntPtr wparam, IntPtr lparam);
    [DllImport("user32.dll")] public static extern bool ShowWindowAsync(IntPtr hwnd, int command);
    [DllImport("kernel32.dll", SetLastError=true)] private static extern IntPtr OpenProcess(uint access, bool inherit, uint processId);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, StringBuilder image, ref uint size);
    [DllImport("kernel32.dll", SetLastError=true)] private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);

    private static string ImageName(uint processId) {
        IntPtr process = OpenProcess(0x1000, false, processId); // QUERY_LIMITED_INFORMATION
        if (process == IntPtr.Zero) return null;
        try {
            StringBuilder image = new StringBuilder(32768);
            uint count = (uint)image.Capacity;
            return QueryFullProcessImageNameW(process, 0, image, ref count) ? image.ToString() : null;
        } finally { CloseHandle(process); }
    }

    public static Window FindInstalled() {
        Window found = null;
        bool ambiguous = false;
        EnumProc callback = delegate(IntPtr hwnd, IntPtr ignored) {
            StringBuilder name = new StringBuilder(128);
            if (GetClassNameW(hwnd, name, name.Capacity) == 0 || name.ToString() != "RADAR13.Main.v1") return true;
            uint processId;
            GetWindowThreadProcessId(hwnd, out processId);
            string image = ImageName(processId);
            if (!String.Equals(image, @"C:\Program Files\RADAR-13\radar13.exe", StringComparison.OrdinalIgnoreCase)) return true;
            if (found != null) { ambiguous = true; return false; }
            found = new Window { Handle = hwnd, ProcessId = processId, Image = image };
            return true;
        };
        EnumWindows(callback, IntPtr.Zero);
        GC.KeepAlive(callback);
        if (ambiguous) throw new InvalidOperationException("More than one installed main window is present on this desktop.");
        if (found == null) throw new InvalidOperationException("The installed RADAR-13 main window is not present on this desktop.");
        return found;
    }

    public static void Post(IntPtr hwnd, uint message) {
        if (!PostMessageW(hwnd, message, IntPtr.Zero, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    public static bool IsSameLiveProcess(uint processId) {
        if (!String.Equals(ImageName(processId), @"C:\Program Files\RADAR-13\radar13.exe", StringComparison.OrdinalIgnoreCase)) return false;
        IntPtr process = OpenProcess(0x1000, false, processId);
        if (process == IntPtr.Zero) return false;
        try {
            uint exitCode;
            return GetExitCodeProcess(process, out exitCode) && exitCode == 259; // STILL_ACTIVE
        } finally { CloseHandle(process); }
    }
}
'@
}

function Wait-WindowState {
    param([IntPtr]$WindowHandle, [bool]$Visible, [bool]$Restored = $false)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    do {
        $shown = [Radar13WindowMotionProbe]::IsWindowVisible($WindowHandle)
        $minimized = [Radar13WindowMotionProbe]::IsIconic($WindowHandle)
        if ($shown -eq $Visible -and (-not $Restored -or -not $minimized)) {
            return [math]::Round($watch.Elapsed.TotalMilliseconds, 1)
        }
        Start-Sleep -Milliseconds 10
    } while ($watch.ElapsedMilliseconds -lt 2000)
    throw "Window state did not settle within 2000 ms (visible=$Visible, restored=$Restored)."
}

$report = [ordered]@{
    ok = $false
    checked_at = [DateTime]::UtcNow.ToString('o')
    executable = 'C:\Program Files\RADAR-13\radar13.exe'
    process_id = $null
    window = $null
    original = $null
    checks = [ordered]@{}
    restored = $false
    error = $null
}
$window = $null
$originalVisible = $false
$originalMinimized = $false
try {
    $window = [Radar13WindowMotionProbe]::FindInstalled()
    $originalVisible = [Radar13WindowMotionProbe]::IsWindowVisible($window.Handle)
    $originalMinimized = [Radar13WindowMotionProbe]::IsIconic($window.Handle)
    $report.process_id = $window.ProcessId
    $report.window = '0x{0:X}' -f $window.Handle.ToInt64()
    $report.original = @{ visible = $originalVisible; minimized = $originalMinimized }

    [Radar13WindowMotionProbe]::Post($window.Handle, 0x8003) # WM_APP_ACTIVATE
    $report.checks.initial_show_ms = Wait-WindowState $window.Handle $true $true

    [Radar13WindowMotionProbe]::Post($window.Handle, 0x0010) # WM_CLOSE: hide to notification area
    $report.checks.close_hide_ms = Wait-WindowState $window.Handle $false
    [Radar13WindowMotionProbe]::Post($window.Handle, 0x8003)
    $report.checks.reopen_ms = Wait-WindowState $window.Handle $true $true

    $race = [Diagnostics.Stopwatch]::StartNew()
    [Radar13WindowMotionProbe]::Post($window.Handle, 0x0010)
    Start-Sleep -Milliseconds 35
    [Radar13WindowMotionProbe]::Post($window.Handle, 0x8003)
    $report.checks.race_reopen_ms = Wait-WindowState $window.Handle $true $true
    Start-Sleep -Milliseconds 350
    $report.checks.visible_after_old_timer = [Radar13WindowMotionProbe]::IsWindowVisible($window.Handle) -and
        -not [Radar13WindowMotionProbe]::IsIconic($window.Handle)
    $report.checks.race_observation_ms = [math]::Round($race.Elapsed.TotalMilliseconds, 1)
    $report.checks.original_process_alive = [Radar13WindowMotionProbe]::IsSameLiveProcess($window.ProcessId)
    if (-not $report.checks.visible_after_old_timer) { throw 'A late hide timer hid the reopened window.' }
    if (-not $report.checks.original_process_alive) { throw 'The original installed UI process is no longer running.' }
    $report.ok = $true
} catch {
    $report.error = $_.Exception.Message
} finally {
    if ($null -ne $window -and [Radar13WindowMotionProbe]::IsSameLiveProcess($window.ProcessId)) {
        try {
            if ($originalMinimized) {
                $null = [Radar13WindowMotionProbe]::ShowWindowAsync($window.Handle, 7) # SW_SHOWMINNOACTIVE
                $restoreWatch = [Diagnostics.Stopwatch]::StartNew()
                while (-not [Radar13WindowMotionProbe]::IsIconic($window.Handle) -and $restoreWatch.ElapsedMilliseconds -lt 2000) {
                    Start-Sleep -Milliseconds 10
                }
            }
            if (-not $originalVisible) {
                [Radar13WindowMotionProbe]::Post($window.Handle, 0x0010)
                $null = Wait-WindowState $window.Handle $false
            } elseif (-not $originalMinimized) {
                [Radar13WindowMotionProbe]::Post($window.Handle, 0x8003)
                $null = Wait-WindowState $window.Handle $true $true
            }
            $report.restored = ([Radar13WindowMotionProbe]::IsWindowVisible($window.Handle) -eq $originalVisible) -and
                ([Radar13WindowMotionProbe]::IsIconic($window.Handle) -eq $originalMinimized)
            if (-not $report.restored) { throw 'The original window visibility/minimized state was not restored.' }
        } catch {
            $report.ok = $false
            $report.error = @($report.error, $_.Exception.Message | Where-Object { $_ }) -join '; '
        }
    } elseif ($null -ne $window) {
        $report.ok = $false
        $report.error = @($report.error, 'The original installed UI process exited before its window state could be restored.' | Where-Object { $_ }) -join '; '
    }
    $absoluteOutput = [IO.Path]::GetFullPath($OutputPath)
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($absoluteOutput))
    $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $absoluteOutput -Encoding UTF8
}

$report | ConvertTo-Json -Depth 8
if (-not $report.ok) { exit 1 }
