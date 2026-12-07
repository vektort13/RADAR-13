# Read-only verification of the installed RADAR-13 self-protection boundary.
# Run elevated in a desktop session with an unelevated Explorer. No accounts,
# passwords, system policies, process memory, service state or rules are changed.
param(
    [string]$ProductDir = 'C:\Program Files\RADAR-13',
    [string]$ServiceName = 'RADAR13',
    [string]$TaskName = 'RADAR-13 UI',
    [string]$ReportPath,
    [string]$TokenReportPath,
    [switch]$Probe,
    [switch]$ProbeElevated,
    [string]$ProbeConfig,
    [string]$ProbeOutput
)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class RadarDefenseCheck {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct STARTUPINFO { public int cb; public string reserved, desktop, title; public int x,y,w,h,cx,cy,fill,flags; public short show, reservedSize; public IntPtr reserved2, stdin, stdout, stderr; }
    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION { public IntPtr process, thread; public int pid, tid; }
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenThread(uint access, bool inherit, int tid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", EntryPoint="GetTokenInformation", SetLastError=true)] static extern bool TokenElevation(IntPtr token, int type, out int info, int size, out int returned);
    [DllImport("advapi32.dll", EntryPoint="GetTokenInformation", SetLastError=true)] static extern bool TokenBuffer(IntPtr token, int type, IntPtr info, int size, out int returned);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attributes, int level, int type, out IntPtr result);
    [StructLayout(LayoutKind.Sequential)] struct LUID { public uint low; public int high; }
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool LookupPrivilegeValueW(string system, string name, out LUID luid);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, IntPtr state, uint size, IntPtr prior, IntPtr returned);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateProcessWithTokenW(IntPtr token, int flags, string app, StringBuilder command, uint creation, IntPtr environment, string directory, ref STARTUPINFO startup, out PROCESS_INFORMATION process);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr handle, uint timeout);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr handle, out uint exit);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr OpenSCManagerW(string machine, string database, uint access);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr OpenServiceW(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr CreateFileW(string name, uint access, uint sharing, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool WaitNamedPipeW(string name, uint timeout);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string className, string title);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);

    public static int MainWindowThread(int pid) {
        IntPtr after = IntPtr.Zero;
        for (int i = 0; i < 1024; ++i) {
            IntPtr window = FindWindowExW(IntPtr.Zero, after, "RADAR13.Main.v1", null);
            if (window == IntPtr.Zero) break;
            uint processId;
            uint thread = GetWindowThreadProcessId(window, out processId);
            if (processId == pid && thread != 0) return (int)thread;
            after = window;
        }
        return 0;
    }

    // Returns zero if opening the requested rights succeeded; otherwise Win32 error.
    // A successful dangerous-rights open is closed immediately without using it.
    public static int ProcessAccess(int pid, uint access) {
        IntPtr handle = OpenProcess(access, false, pid);
        if (handle == IntPtr.Zero) return Marshal.GetLastWin32Error();
        CloseHandle(handle); return 0;
    }
    public static int ThreadAccess(int tid, uint access) {
        IntPtr handle = OpenThread(access, false, tid);
        if (handle == IntPtr.Zero) return Marshal.GetLastWin32Error();
        CloseHandle(handle); return 0;
    }
    public sealed class TokenAccessResult {
        public string stage;
        public int error;
    }
    public static TokenAccessResult TokenAccess(int pid, uint access) {
        IntPtr process = OpenProcess(0x1000, false, pid);
        if (process == IntPtr.Zero) return new TokenAccessResult { stage="process", error=Marshal.GetLastWin32Error() };
        try {
            IntPtr token;
            if (!OpenProcessToken(process, access, out token)) return new TokenAccessResult { stage="token", error=Marshal.GetLastWin32Error() };
            CloseHandle(token);
            return new TokenAccessResult { stage="token", error=0 };
        } finally { CloseHandle(process); }
    }
    public static int ServiceAccess(string name, uint access) {
        IntPtr manager = OpenSCManagerW(null, null, 1);
        if (manager == IntPtr.Zero) throw new Exception("OpenSCManager: " + Marshal.GetLastWin32Error());
        try {
            IntPtr service = OpenServiceW(manager, name, access);
            if (service == IntPtr.Zero) return Marshal.GetLastWin32Error();
            CloseServiceHandle(service); return 0;
        } finally { CloseServiceHandle(manager); }
    }
    public static int PipeAccess(string name) {
        // Product client rights, plus identification-only SQOS; no bytes sent.
        for (int attempt = 0; attempt < 10; ++attempt) {
            IntPtr pipe = CreateFileW(name, 0x0012008B, 0, IntPtr.Zero, 3, 0x00110000, IntPtr.Zero);
            if (pipe != new IntPtr(-1)) { CloseHandle(pipe); return 0; }
            int error = Marshal.GetLastWin32Error();
            if (error != 231) return error;
            WaitNamedPipeW(name, 200);
        }
        return 231;
    }
    public static bool Elevated() {
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), 8, out token)) throw new Exception("OpenProcessToken: " + Marshal.GetLastWin32Error());
        try {
            int elevation, returned;
            if (!TokenElevation(token, 20, out elevation, 4, out returned)) throw new Exception("TokenElevation: " + Marshal.GetLastWin32Error());
            return elevation != 0;
        } finally { CloseHandle(token); }
    }
    public static bool DebugPrivilegePresent() {
        LUID debug;
        if (!LookupPrivilegeValueW(null, "SeDebugPrivilege", out debug)) throw new Exception("LookupPrivilegeValue: " + Marshal.GetLastWin32Error());
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), 8, out token)) throw new Exception("OpenProcessToken: " + Marshal.GetLastWin32Error());
        try {
            int size, returned;
            TokenBuffer(token, 3, IntPtr.Zero, 0, out size);
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try {
                if (!TokenBuffer(token, 3, buffer, size, out returned)) throw new Exception("TokenPrivileges: " + Marshal.GetLastWin32Error());
                int count = Marshal.ReadInt32(buffer);
                for (int i = 0; i < count; ++i) {
                    if ((uint)Marshal.ReadInt32(buffer, 4 + i * 12) == debug.low && Marshal.ReadInt32(buffer, 8 + i * 12) == debug.high) return true;
                }
                return false;
            } finally { Marshal.FreeHGlobal(buffer); }
        } finally { CloseHandle(token); }
    }
    public static uint RunElevatedWithoutDebug(string exe, string arguments) {
        IntPtr source, copy;
        if (!OpenProcessToken(GetCurrentProcess(), 0xB, out source)) throw new Exception("OpenProcessToken: " + Marshal.GetLastWin32Error());
        try {
            if (!DuplicateTokenEx(source, 0x02000000, IntPtr.Zero, 2, 1, out copy)) throw new Exception("DuplicateTokenEx: " + Marshal.GetLastWin32Error());
        } finally { CloseHandle(source); }
        try {
            LUID debug;
            if (!LookupPrivilegeValueW(null, "SeDebugPrivilege", out debug)) throw new Exception("LookupPrivilegeValue: " + Marshal.GetLastWin32Error());
            IntPtr state = Marshal.AllocHGlobal(16);
            try {
                Marshal.WriteInt32(state, 0, 1);
                Marshal.WriteInt32(state, 4, (int)debug.low);
                Marshal.WriteInt32(state, 8, debug.high);
                Marshal.WriteInt32(state, 12, 4); // SE_PRIVILEGE_REMOVED, duplicate token only.
                if (!AdjustTokenPrivileges(copy, false, state, 0, IntPtr.Zero, IntPtr.Zero)) throw new Exception("AdjustTokenPrivileges: " + Marshal.GetLastWin32Error());
            } finally { Marshal.FreeHGlobal(state); }
            return RunTokenProcess(copy, exe, arguments);
        } finally { CloseHandle(copy); }
    }
    public static uint RunUnelevated(string exe, string arguments) {
        IntPtr limited = IntPtr.Zero;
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
        if (limited == IntPtr.Zero) throw new Exception("No interactive unelevated Explorer token in this session");
        try {
            return RunTokenProcess(limited, exe, arguments);
        } finally { CloseHandle(limited); }
    }
    static uint RunTokenProcess(IntPtr token, string exe, string arguments) {
            var entries = new System.Collections.Generic.List<string>();
            foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables()) entries.Add((string)entry.Key + "=" + (string)entry.Value);
            entries.Sort(StringComparer.OrdinalIgnoreCase);
            IntPtr environment = Marshal.StringToHGlobalUni(String.Join("\0", entries.ToArray()) + "\0\0");
            try {
                STARTUPINFO startup = new STARTUPINFO(); startup.cb = Marshal.SizeOf(startup);
                PROCESS_INFORMATION child;
                if (!CreateProcessWithTokenW(token, 0, exe, new StringBuilder("\"" + exe + "\" " + arguments), 0x08000400, environment, Environment.GetFolderPath(Environment.SpecialFolder.System), ref startup, out child)) throw new Exception("CreateProcessWithTokenW: " + Marshal.GetLastWin32Error());
                try {
                    // Only wait. Never terminate a child or a product process.
                    if (WaitForSingleObject(child.process, 45000) != 0) throw new Exception("Unelevated verification did not finish in 45 seconds");
                    uint exit;
                    if (!GetExitCodeProcess(child.process, out exit)) throw new Exception("GetExitCodeProcess: " + Marshal.GetLastWin32Error());
                    return exit;
                } finally { CloseHandle(child.thread); CloseHandle(child.process); }
            } finally { Marshal.FreeHGlobal(environment); }
    }
}
'@

if ($Probe -or $ProbeElevated) {
    try {
        if ([RadarDefenseCheck]::Elevated() -ne [bool]$ProbeElevated) { throw 'Probe has unexpected elevation' }
        if ([RadarDefenseCheck]::DebugPrivilegePresent()) { throw 'Probe still holds SeDebugPrivilege' }
        $config = Get-Content -LiteralPath $ProbeConfig -Raw | ConvertFrom-Json
        $checks = New-Object 'System.Collections.Generic.List[object]'
        function Add-Check([string]$Name, [int]$Actual, [int]$Expected) {
            $checks.Add([pscustomobject]@{name=$Name; error=$Actual; expected=$Expected; ok=($Actual -eq $Expected)})
        }
        $processRights = [ordered]@{
            TERMINATE=0x0001; CREATE_THREAD=0x0002; VM_OPERATION=0x0008;
            VM_READ=0x0010; VM_WRITE=0x0020; DUP_HANDLE=0x0040;
            CREATE_PROCESS=0x0080; SET_QUOTA=0x0100; SET_INFORMATION=0x0200;
            SUSPEND_RESUME=0x0800; DELETE=0x00010000; WRITE_DAC=0x00040000;
            WRITE_OWNER=0x00080000
        }
        foreach ($product in $config.processes) {
            foreach ($right in $processRights.GetEnumerator()) {
                Add-Check "$($product.name) pid=$($product.id) $($right.Key)" ([RadarDefenseCheck]::ProcessAccess($product.id, $right.Value)) 5
            }
        }
        # The elevated WebView host needs QUERY and DUPLICATE for its own token.
        # Never use a successfully opened target token handle or alter it.
        $tokenRights = [ordered]@{
            QUERY=0x0008; ADJUST_DEFAULT=0x0080; ADJUST_PRIVILEGES=0x0020;
            ASSIGN_PRIMARY=0x0001; DUPLICATE=0x0002
        }
        $tokenObservations = New-Object 'System.Collections.Generic.List[object]'
        foreach ($product in $config.processes) {
            foreach ($right in $tokenRights.GetEnumerator()) {
                $access = [RadarDefenseCheck]::TokenAccess($product.id, $right.Value)
                $tokenExpected = 5
                if ($ProbeElevated -and ($right.Key -eq 'QUERY' -or ($right.Key -eq 'DUPLICATE' -and $product.name -eq 'radar13.exe'))) {
                    $tokenExpected = 0
                }
                $observation = [pscustomobject]@{
                    name="$($product.name) pid=$($product.id) token $($right.Key)";
                    process=$product.name; pid=$product.id; right=$right.Key;
                    mask=$right.Value; stage=$access.stage; error=$access.error;
                    expected=$tokenExpected; ok=($access.error -eq $tokenExpected)
                }
                $tokenObservations.Add($observation)
                $checks.Add($observation)
            }
        }
        $threadRights = [ordered]@{
            TERMINATE=0x0001; SUSPEND_RESUME=0x0002; GET_CONTEXT=0x0008;
            SET_CONTEXT=0x0010; SET_INFORMATION=0x0020; SET_THREAD_TOKEN=0x0080;
            IMPERSONATE=0x0100; DIRECT_IMPERSONATION=0x0200;
            WRITE_DAC=0x00040000; WRITE_OWNER=0x00080000
        }
        $threadSummaries = New-Object 'System.Collections.Generic.List[object]'
        foreach ($product in $config.processes) {
            if (-not $product.threads.Count) { throw "No thread snapshot for $($product.name)" }
            $assertAllThreads = -not ($ProbeElevated -and $product.name -eq 'radar13.exe')
            if (-not $assertAllThreads -and -not $product.main_thread) { throw 'UI main window thread was not identified' }
            foreach ($right in $threadRights.GetEnumerator()) {
                $denied = 0
                $gone = 0
                $allowed = 0
                $otherErrors = 0
                $mainError = $null
                $examples = New-Object 'System.Collections.Generic.List[object]'
                foreach ($threadId in $product.threads) {
                    $accessError = [RadarDefenseCheck]::ThreadAccess($threadId, $right.Value)
                    if ($threadId -eq $product.main_thread) { $mainError = $accessError }
                    if ($accessError -eq 5) { $denied++ }
                    elseif ($accessError -eq 87) { $gone++ }
                    else {
                        if ($accessError -eq 0) { $allowed++ } else { $otherErrors++ }
                        if ($examples.Count -lt 8) { $examples.Add([pscustomobject]@{id=$threadId;error=$accessError}) }
                    }
                }
                $summary = [pscustomobject]@{
                    name="$($product.name) pid=$($product.id) thread $($right.Key)";
                    tested=$product.threads.Count; denied=$denied; gone=$gone;
                    allowed=$allowed; other_errors=$otherErrors; examples=$examples.ToArray();
                    required_all_threads=$assertAllThreads;
                    assertion_scope=$(if ($assertAllThreads) { 'all_current_threads' } else { 'main_window_thread_only' });
                    main_window_thread=$product.main_thread; main_window_thread_error=$mainError;
                    ok=$(if ($assertAllThreads) { $allowed -eq 0 -and $otherErrors -eq 0 -and $denied -gt 0 } else { $null })
                }
                $threadSummaries.Add($summary)
                if ($assertAllThreads) { $checks.Add($summary) }
                else {
                    if ($null -eq $mainError) { throw 'UI main window thread is absent from the snapshot' }
                    Add-Check "$($product.name) pid=$($product.id) main window thread $($product.main_thread) $($right.Key)" $mainError 5
                }
            }
        }
        $serviceRights = [ordered]@{
            QUERY_STATUS=0x0004; QUERY_CONFIG=0x0001; STOP=0x0020;
            CHANGE_CONFIG=0x0002; PAUSE_CONTINUE=0x0040; USER_DEFINED_CONTROL=0x0100;
            DELETE=0x00010000; WRITE_DAC=0x00040000; WRITE_OWNER=0x00080000
        }
        foreach ($right in $serviceRights.GetEnumerator()) {
            $expected = if ($ProbeElevated -or $right.Key -eq 'QUERY_STATUS') { 0 } else { 5 }
            Add-Check "service $($right.Key)" ([RadarDefenseCheck]::ServiceAccess($config.serviceName, $right.Value)) $expected
        }
        foreach ($pipe in '\\.\pipe\radar13-v1', '\\.\pipe\radar13-v1-control') {
            $pipeExpected = if ($ProbeElevated) { 0 } else { 5 }
            Add-Check "pipe $pipe" ([RadarDefenseCheck]::PipeAccess($pipe)) $pipeExpected
        }
        $taskError = 0
        try {
            $schedule = New-Object -ComObject Schedule.Service
            $schedule.Connect()
            $null = $schedule.GetFolder('\').GetTask($config.taskName)
        } catch {
            $taskError = 98
            $exception = $_.Exception
            while ($exception) {
                if ($exception.HResult -eq -2147024891) { $taskError=5; break }
                $exception=$exception.InnerException
            }
        }
        $taskExpected = if ($ProbeElevated) { 0 } else { 5 }
        Add-Check 'startup task visibility/access' $taskError $taskExpected
        $allChecks = $checks.ToArray()
        $failures = @($allChecks | Where-Object { -not $_.ok })
        [pscustomobject]@{
            elevated=[bool]$ProbeElevated; se_debug_present=$false; identity=[Security.Principal.WindowsIdentity]::GetCurrent().Name;
            ui_helper_threads_against_elevated_administrators='observed_only';
            checks=$allChecks; threads=$threadSummaries.ToArray(); token_observations=$tokenObservations.ToArray(); failures=$failures; ok=($failures.Count -eq 0)
        } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $ProbeOutput -Encoding UTF8
        if ($failures.Count) { exit 1 }
        exit 0
    } catch {
        [pscustomobject]@{ok=$false; fatal=$_.Exception.Message; location=$_.ScriptStackTrace} | ConvertTo-Json | Set-Content -LiteralPath $ProbeOutput -Encoding UTF8
        exit 2
    }
}

if (-not [RadarDefenseCheck]::Elevated()) { throw 'Run this verification from an elevated PowerShell' }
$ProductDir = (Resolve-Path -LiteralPath $ProductDir).Path.TrimEnd('\')
$service = Get-CimInstance Win32_Service -Filter "Name='$($ServiceName.Replace("'", "''"))'"
if (-not $service -or $service.State -ne 'Running' -or $service.ProcessId -le 0) { throw 'Installed service must be running' }
$processes = @(Get-CimInstance Win32_Process | Where-Object {
    # The service binary also implements short-lived CLI/canary roles. Only SCM's
    # actual service PID has the installed ServiceRuntime protection contract.
    $_.ExecutablePath -and (
        $_.ExecutablePath.Equals((Join-Path $ProductDir 'radar13.exe'), [StringComparison]::OrdinalIgnoreCase) -or
        ($_.ProcessId -eq $service.ProcessId -and $_.ExecutablePath.Equals((Join-Path $ProductDir 'radar13-service.exe'), [StringComparison]::OrdinalIgnoreCase))
    )
} | ForEach-Object {
    $processId = [int]$_.ProcessId
    $threads = @((Get-Process -Id $processId).Threads | ForEach-Object { [int]$_.Id })
    $mainThread = if ($_.Name -eq 'radar13.exe') { [RadarDefenseCheck]::MainWindowThread($processId) } else { 0 }
    if ($_.Name -eq 'radar13.exe' -and $mainThread -le 0) { throw 'Could not identify the installed UI main window thread' }
    if ($mainThread -gt 0 -and $threads -notcontains $mainThread) { $threads += $mainThread }
    [pscustomobject]@{id=$processId;name=$_.Name;threads=$threads;main_thread=$mainThread}
})
if (-not ($processes | Where-Object { $_.id -eq $service.ProcessId })) { throw 'Service process is outside ProductDir' }
if (-not ($processes | Where-Object { $_.name -eq 'radar13.exe' })) { throw 'Installed UI must be running' }
foreach ($product in $processes) {
    $errorCode = [RadarDefenseCheck]::ProcessAccess($product.id, 0x00101000)
    if ($errorCode -ne 0) { throw "Admin query+synchronize failed: $($product.name), error $errorCode" }
}
$task = Get-ScheduledTask -TaskName $TaskName
if ($task.Principal.RunLevel -ne 'Highest') { throw 'Startup task lost its elevation setting' }

# The child uses the existing interactive account. It receives no credentials.
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('Radar13DefenseCheck-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $temporary
$configPath = Join-Path $temporary 'config.json'
$resultPath = Join-Path $temporary 'result.json'
$elevatedResultPath = Join-Path $temporary 'elevated-result.json'
try {
    [pscustomobject]@{serviceName=$ServiceName;taskName=$TaskName;processes=$processes} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $configPath -Encoding UTF8
    $shell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $PSCommandPath + '" -Probe -ProbeConfig "' + $configPath + '" -ProbeOutput "' + $resultPath + '"'
    $childExit = [RadarDefenseCheck]::RunUnelevated($shell, $arguments)
    if (-not (Test-Path -LiteralPath $resultPath)) { throw "Probe returned $childExit without a report" }
    $result = Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json
    $elevatedArguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $PSCommandPath + '" -ProbeElevated -ProbeConfig "' + $configPath + '" -ProbeOutput "' + $elevatedResultPath + '"'
    $elevatedExit = [RadarDefenseCheck]::RunElevatedWithoutDebug($shell, $elevatedArguments)
    if (-not (Test-Path -LiteralPath $elevatedResultPath)) { throw "Elevated probe returned $elevatedExit without a report" }
    $elevatedResult = Get-Content -LiteralPath $elevatedResultPath -Raw | ConvertFrom-Json
    if ($TokenReportPath) {
        [pscustomobject]@{
            ordinary=$result.token_observations;
            elevated_without_debug=$elevatedResult.token_observations;
            ordinary_elevated=$result.elevated;
            administrator_elevated=$elevatedResult.elevated;
            administrator_se_debug_present=$elevatedResult.se_debug_present
        } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $TokenReportPath -Encoding UTF8
    }
    if ($childExit -ne 0 -or -not $result.ok -or $elevatedExit -ne 0 -or -not $elevatedResult.ok) {
        $failedReport = [pscustomobject]@{ok=$false; ordinary=$result; elevated_without_debug=$elevatedResult}
        if ($ReportPath) { $failedReport | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $ReportPath -Encoding UTF8 }
        foreach ($context in [pscustomobject]@{name='ordinary';value=$result}, [pscustomobject]@{name='elevated without SeDebug';value=$elevatedResult}) {
            Write-Output $context.name
            if ($context.value.failures) { $context.value.failures | Format-Table name,error,expected,denied,allowed,other_errors | Out-String | Write-Output }
            elseif (-not $context.value.ok) { $context.value | ConvertTo-Json -Depth 8 | Write-Output }
        }
        throw "Self-protection checks failed (ordinary exit $childExit; elevated without SeDebug exit $elevatedExit)"
    }
    # Confirm the ordinary-user probes did not stop/restart the service or UI.
    $after = Get-CimInstance Win32_Service -Filter "Name='$($ServiceName.Replace("'", "''"))'"
    if ($after.State -ne 'Running' -or $after.ProcessId -ne $service.ProcessId) { throw 'Service changed during read-only checks' }
    foreach ($product in $processes) {
        if ([RadarDefenseCheck]::ProcessAccess($product.id, 0x00101000) -ne 0) { throw 'Product process disappeared during checks' }
    }
    $serviceExe = Join-Path $ProductDir 'radar13-service.exe'
    $statusLines = @(& $serviceExe ctl --installed status)
    if ($LASTEXITCODE -ne 0) { throw 'Installed administrator ctl status failed' }
    $status = @($statusLines | ForEach-Object { $_ | ConvertFrom-Json })
    if (-not ($status | Where-Object { $_.type -eq 'status' })) { throw 'ctl did not return a status frame' }
    $report = [pscustomobject]@{
        ok=$true; ordinary=$result; elevated_without_debug=$elevatedResult; administrator_query_sync=$true;
        installed_ctl_status=$true; service_pid=$service.ProcessId;
        service_state=$after.State; task_state=[string](Get-ScheduledTask -TaskName $TaskName).State;
        product_processes=@($processes | ForEach-Object { [pscustomobject]@{id=$_.id;name=$_.name;thread_count=$_.threads.Count;main_window_thread=$_.main_thread} })
    }
    if ($ReportPath) { $report | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $ReportPath -Encoding UTF8 }
    Write-Output "PASS: $($result.checks.Count) ordinary-token and $($elevatedResult.checks.Count) elevated-without-SeDebug access checks; administrator query/status and startup task retained."
} finally {
    # Remove only the three known files and our empty, literal temporary directory.
    foreach ($file in $configPath, $resultPath, $elevatedResultPath) {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
    }
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary }
}
