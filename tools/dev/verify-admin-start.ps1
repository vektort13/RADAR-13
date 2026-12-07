# Run from an elevated PowerShell in a desktop session with an unelevated Explorer.
# Duplicates that desktop token for four short launch probes; no account changes.
param([string]$ProductDir = (Join-Path $PSScriptRoot '..\..\target\debug'))
$ErrorActionPreference = 'Stop'
$ProductDir = (Resolve-Path -LiteralPath $ProductDir).Path
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class RadarLaunchCheck {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct STARTUPINFO { public int cb; public string reserved, desktop, title; public int x,y,w,h,cx,cy,fill,flags; public short show, reservedSize; public IntPtr reserved2, stdin, stdout, stderr; }
    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION { public IntPtr process, thread; public int pid, tid; }
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", EntryPoint="GetTokenInformation", SetLastError=true)] static extern bool TokenElevation(IntPtr token, int type, out int info, int size, out int returned);
    [DllImport("advapi32.dll", EntryPoint="GetTokenInformation", SetLastError=true)] static extern bool TokenBuffer(IntPtr token, int type, IntPtr info, int size, out int returned);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attributes, int level, int type, out IntPtr result);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateProcessWithTokenW(IntPtr token, int flags, string app, StringBuilder command, uint creation, IntPtr environment, string directory, ref STARTUPINFO startup, out PROCESS_INFORMATION process);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr handle, uint timeout);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr handle, out uint exit);
    [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr handle, uint exit);
    public static string Check(string exe, bool compatibility) {
        return Probe(exe, compatibility, "--invalid-launch-check", 5, true);
    }
    public static string CheckTask(string exe, string arguments) {
        return Probe(exe, false, arguments, 0, false);
    }
    static string Probe(string exe, bool compatibility, string arguments, uint expectedExit, bool manifest) {
        IntPtr full, limited;
        if (!OpenProcessToken(GetCurrentProcess(), 0x000B, out full)) throw new Exception("OpenProcessToken: " + Marshal.GetLastWin32Error());
        try {
            limited = IntPtr.Zero;
            foreach (var explorer in System.Diagnostics.Process.GetProcessesByName("explorer")) {
                if (explorer.SessionId != System.Diagnostics.Process.GetCurrentProcess().SessionId) continue;
                IntPtr process = OpenProcess(0x1000, false, explorer.Id);
                if (process == IntPtr.Zero) continue;
                try {
                    IntPtr token;
                    if (!OpenProcessToken(process, 0xB, out token)) continue;
                    try {
                        int elevation, returned;
                        if (TokenElevation(token, 20, out elevation, 4, out returned) && elevation == 0) {
                            if (!DuplicateTokenEx(token, 0x02000000, IntPtr.Zero, 2, 1, out limited)) throw new Exception("DuplicateTokenEx: " + Marshal.GetLastWin32Error());
                            break;
                        }
                    } finally { CloseHandle(token); }
                } finally { CloseHandle(process); }
            }
            if (limited == IntPtr.Zero) throw new Exception("No interactive unelevated explorer token");
            try {
                string prior = Environment.GetEnvironmentVariable("__COMPAT_LAYER");
                try {
                    Environment.SetEnvironmentVariable("__COMPAT_LAYER", compatibility ? "RunAsInvoker" : null);
                    STARTUPINFO startup = new STARTUPINFO(); startup.cb = Marshal.SizeOf(startup);
                    PROCESS_INFORMATION child;
                    var entries = new System.Collections.Generic.List<string>();
                    foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables()) entries.Add((string)entry.Key + "=" + (string)entry.Value);
                    entries.Sort(StringComparer.OrdinalIgnoreCase);
                    string block = String.Join("\0", entries.ToArray()) + "\0\0";
                    IntPtr environment = Marshal.StringToHGlobalUni(block);
                    bool created;
                    int creationError;
                    try {
                        created = CreateProcessWithTokenW(limited, 0, exe, new StringBuilder("\"" + exe + "\" " + arguments), 0x08000400, environment, Environment.GetFolderPath(Environment.SpecialFolder.System), ref startup, out child);
                        creationError = Marshal.GetLastWin32Error();
                    }
                    finally { Marshal.FreeHGlobal(environment); }
                    if (!created) {
                        int error = creationError;
                        if (error != 740 || !manifest) throw new Exception("Unexpected creation error: " + error + " exe=" + exe);
                        return "manifest denied creation (740)";
                    }
                    try {
                        if (WaitForSingleObject(child.process, 10000) != 0) { TerminateProcess(child.process, 99); throw new Exception("Unprivileged child stayed running"); }
                        uint exit; if (!GetExitCodeProcess(child.process, out exit)) throw new Exception("GetExitCodeProcess failed");
                        if (exit != expectedExit) throw new Exception("Unexpected child exit=" + exit + " expected=" + expectedExit);
                        return manifest ? "runtime guard denied startup (5)" : "task access denied (5)";
                    } finally { CloseHandle(child.thread); CloseHandle(child.process); }
                } finally { Environment.SetEnvironmentVariable("__COMPAT_LAYER", prior); }
            } finally { CloseHandle(limited); }
        } finally { CloseHandle(full); }
    }
    public static string Facts(int pid) {
        IntPtr process = OpenProcess(0x1000, false, pid);
        if (process == IntPtr.Zero) throw new Exception("OpenProcess: " + Marshal.GetLastWin32Error());
        try {
            IntPtr token;
            bool duplicate = OpenProcessToken(process, 0xA, out token);
            if (!duplicate && !OpenProcessToken(process, 8, out token)) throw new Exception("OpenProcessToken failed");
            try {
                int elevation, returned;
                if (!TokenElevation(token, 20, out elevation, 4, out returned)) throw new Exception("TokenElevation failed");
                int size;
                TokenBuffer(token, 1, IntPtr.Zero, 0, out size);
                IntPtr user = Marshal.AllocHGlobal(size);
                bool system;
                try {
                    if (!TokenBuffer(token, 1, user, size, out returned)) throw new Exception("TokenUser failed");
                    system = new System.Security.Principal.SecurityIdentifier(Marshal.ReadIntPtr(user)).Value == "S-1-5-18";
                } finally { Marshal.FreeHGlobal(user); }
                if (system) return "elevated=" + (elevation != 0) + " SYSTEM=True";
                if (!duplicate) throw new Exception("Cannot check administrator membership");
                using (var identity = new System.Security.Principal.WindowsIdentity(token)) {
                    bool admin = new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
                    if (!(admin && elevation != 0)) throw new Exception("Process is not privileged");
                    return "elevated=True administrator=True SYSTEM=False";
                }
            } finally { CloseHandle(token); }
        } finally { CloseHandle(process); }
    }
}
'@
foreach ($name in 'radar13.exe', 'radar13-service.exe') {
    $exe = Join-Path $ProductDir $name
    foreach ($compatibility in $false, $true) {
        $result = [RadarLaunchCheck]::Check($exe, $compatibility)
        Write-Output "$name RunAsInvoker=$compatibility : $result"
    }
}
foreach ($process in Get-Process radar13,radar13-service -ErrorAction SilentlyContinue) {
    if ($process.Path -and $process.Path.StartsWith($ProductDir + '\', [StringComparison]::OrdinalIgnoreCase)) {
        Write-Output "$($process.ProcessName) session=$($process.SessionId) : $([RadarLaunchCheck]::Facts($process.Id))"
    }
}
if (Get-ScheduledTask -TaskName 'RADAR-13 UI' -ErrorAction SilentlyContinue) {
    $probe = @'
$ErrorActionPreference='Stop';try{$s=New-Object -ComObject Schedule.Service;$s.Connect();$s.GetFolder('\').GetTask('RADAR-13 UI').Run($null);exit 99}catch{$e=$_.Exception;while($e){if($e.HResult-eq -2147024891){exit 0};$e=$e.InnerException};exit 98}
'@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
    $shell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    Write-Output "RADAR-13 UI: $([RadarLaunchCheck]::CheckTask($shell, "-NoProfile -NonInteractive -EncodedCommand $encoded"))"
}
