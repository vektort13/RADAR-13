# installed-live.ps1 -- the live install cycle of RADAR-13 from a package: pre-snapshot, hand-back of the one system
# setting from the developer data directory, install, the installed window host started non-elevated, a prompt with a
# persistent network restriction, crash recovery, a test uninstall with a snapshot diff, and the final install that is
# left running.
#
# Elevated Windows PowerShell 5.1, one foreground run per call; phases are chosen with -Phase (a string of letters, run
# in the order given), so a later run can repeat parts. Each phase has its own time limit and try/finally; state that
# crosses phases (the window host, the rule, the system changes with their times) is kept in
# target\w6\installed-live-state.json (under target\: it holds process ids).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File lab\scripts\installed-live.ps1 -Phase A
#
# Parameters
#   -Phase LETTERS        phases to run, e.g. 'ABCDEFGH' (default) or 'C'.
#   -Package DIR          the package folder (default target\w6\pkg\RADAR-13-0.1.0); must lie under target\.
#   -SimFrom FILE         r13-sim.exe to copy to target\w6\sim\r13-sim.exe when that copy is missing (default
#                         target\a-w5-fix\debug\r13-sim.exe); must lie under target\.
#   -CheckpointWaitSec N  phase C waits up to N s for a checkpoint event of source RADAR-13 (default 120).
#   -TimeLimitSec N       overall limit of this call (default 570); a phase does not start with less than 45 s left.
#   -ForceSnapshot        phase A takes the pre-snapshot again although snap-pre.json exists.
#
# Phases
#   A  pre-snapshot (target\w6\snap-pre.json): services RADAR*, HKLM Run values, Uninstall entries RADAR*, event
#      sources RADAR*, the program, data and per-user folders, WFP objects per key (Dev / Installed / Lab), RADAR13 ETW
#      sessions, the WFP net-event keywords, counts of firewall rules and scheduled tasks, PendingFileRenameOperations,
#      Application-log events of RADAR-13 sources, the developer data directory's saved original.
#   B  bit 0x20 handed back: the developer service (`run --dev --no-etw --no-wfp`, developer data directory) runs for a
#      moment, `ctl scan-events disable` clears the bit through the product path (provenance from its journal), `ctl
#      shutdown`; the bit reads 0 and the developer saved file is gone. Refused -> nothing is touched by hand.
#   C  `radar13-setup install --scan-events on`; the service's configuration (sc qc / qfailure / qfailureflag /
#      qsidtype / qdescription: QueryServiceConfig(2)), RUNNING, quoted image path; the user and control pipes' owner
#      and DACL against the documented SDDL; the data folders' DACLs; Run value, Apps & Features entry, event source;
#      bit 0x20 on, saved original 0x00000000 in the installed data directory, system_setting_changed in the installed
#      journal; checkpoint events of source RADAR-13 (waited for up to -CheckpointWaitSec: the service writes one every
#      15 min, every 1000 records and at a clean stop) and `verify-journal --installed --event-log`.
#   D  the installed window host `radar13.exe --background --allow-capture` started non-elevated through the shell
#      (a .lnk under target\w6\lnk opened by explorer.exe; fallback runas /trustlevel:0x20000); its integrity level
#      and elevation; tray icon; a second start shows the window; the page connects to the installed service without
#      the developer tag; the five views captured; non-elevated ctl: control pipe refused, user pipe admitted.
#   E  a copy of r13-sim (target\w6\sim) asks for raw keyboard input -> prompt; the popup's network-restriction offer
#      is invoked through UI Automation; the rule has user scope; the Installed key's persistent filter carries the
#      user condition; the simulator's loopback connect is refused; `sc stop` -> still refused (fail-closed), the
#      closing checkpoint event is readable; `sc start` -> no store drift, the window reconnects; revoke -> the filter
#      is gone and the simulator connects.
#   F  the service process is killed: the SCM restarts it, the journal names the unclean stop, the activity reply
#      has the downtime, the window reconnects and shows the gap (captured).
#   G  `radar13-setup uninstall --remove-data` (the installed copy, as Apps & Features runs it): service, host, bit,
#      WFP objects, registry entries, folders; post-snapshot target\w6\snap-post-uninstall.json and a diff against
#      the pre-snapshot.
#   H  install again (from the package), host started non-elevated with `--background` as the Run value would;
#      service RUNNING, every source working (ctl status and view 05), bit on and owned by the installed data
#      directory, no Dev / Lab WFP objects, no developer service; snapshot target\w6\snap-final.json.
#
# Safety: no SendInput / keybd_event / mouse_event; window messages only to RADAR-13's own windows; screenshots only of
# RADAR-13's own windows (PrintWindow); the clipboard is never opened; network restrictions only for the simulator
# copy under target\, traffic only on loopback; no reboot, no other service restarted, no firewall rule, no account,
# no scheduled task. The result goes to lab\results\26200.9974\installed-live.json: verdicts, check names, counts,
# timings and the build number; a privacy guard fails the run on paths, process ids, SIDs, addresses, the user or
# machine name. Screenshots stay in target\w6\shots.
param(
  [string]$Phase = 'ABCDEFGH',
  [string]$Package = '',
  [string]$SimFrom = '',
  [ValidateRange(0, 900)][int]$CheckpointWaitSec = 120,
  [ValidateRange(60, 3600)][int]$TimeLimitSec = 570,
  [switch]$ForceSnapshot
)
$ErrorActionPreference = 'Stop'
$Phase = $Phase.ToUpperInvariant()
if ($Phase -notmatch '^[A-H]+$') { throw '-Phase is a string of phase letters A..H, e.g. ABC' }

$Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$TargetRoot = (Join-Path $Repo 'target') + '\'
function Test-UnderTarget([string]$Path) {
  if (-not $Path -or $Path.Contains('..')) { return $false }
  ([IO.Path]::GetFullPath($Path)).ToLowerInvariant().StartsWith($TargetRoot.ToLowerInvariant())
}
$W6 = Join-Path $Repo 'target\w6'
if (-not $Package) { $Package = Join-Path $W6 'pkg\RADAR-13-0.1.0' } elseif (-not [IO.Path]::IsPathRooted($Package)) { $Package = Join-Path $Repo $Package }
if (-not (Test-UnderTarget $Package)) { throw '-Package must lie under target\' }
if (-not $SimFrom) { $SimFrom = Join-Path $Repo 'target\a-w5-fix\debug\r13-sim.exe' } elseif (-not [IO.Path]::IsPathRooted($SimFrom)) { $SimFrom = Join-Path $Repo $SimFrom }
if (-not (Test-UnderTarget $SimFrom)) { throw '-SimFrom must lie under target\' }

$Work = Join-Path $W6 'work'
$Tmp = Join-Path $W6 'tmp'
$LnkDir = Join-Path $W6 'lnk'
$Shots = Join-Path $W6 'shots'
$SimDir = Join-Path $W6 'sim'
$SimExe = Join-Path $SimDir 'r13-sim.exe'
$StateFile = Join-Path $W6 'installed-live-state.json'
$SnapPre = Join-Path $W6 'snap-pre.json'
$SnapPost = Join-Path $W6 'snap-post-uninstall.json'
$SnapFinal = Join-Path $W6 'snap-final.json'
$ResultFile = Join-Path $Repo 'lab\results\26200.9974\installed-live.json'

$PkgSetup = Join-Path $Package 'radar13-setup.exe'
$PkgSvc = Join-Path $Package 'payload\radar13-service.exe'
$PkgUi = Join-Path $Package 'payload\ui'
$InstDir = Join-Path $env:ProgramFiles 'RADAR-13'
$InstSvc = Join-Path $InstDir 'radar13-service.exe'
$InstHost = Join-Path $InstDir 'radar13.exe'
$InstSetup = Join-Path $InstDir 'radar13-setup.exe'
$DataRoot = Join-Path $env:ProgramData 'RADAR-13'
$InstData = Join-Path $DataRoot 'data'
$InstLogs = Join-Path $DataRoot 'logs'
$InstAnchor = Join-Path $DataRoot 'anchor'
$DevData = Join-Path $env:LOCALAPPDATA 'Radar13Dev\data'
$UserDir = Join-Path $env:LOCALAPPDATA 'RADAR-13'
$StartMenuLink = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\RADAR-13.lnk'
$DevPipe = '\\.\pipe\radar13-dev-v1'
$UserPipe = '\\.\pipe\radar13-v1'
$ControlPipe = '\\.\pipe\radar13-v1-control'
$ServiceName = 'RADAR13'
$RunKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$UninstallKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RADAR-13'
$EventSourceKey = 'SYSTEM\CurrentControlSet\Services\EventLog\Application\RADAR-13'
$ServiceKey = 'SYSTEM\CurrentControlSet\Services\RADAR13'
$ExpectedImage = '"' + $InstSvc + '" run --service'
$ExpectedRun = '"' + $InstHost + '" --background'
$ExpectedMessageFile = '%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll'
$ExpectedDescriptionStart = 'RADAR-13 local security monitor: watches clipboard, keyboard, process, remote-session and network activity of programs on this computer, keeps a local journal and asks the user. Sends nothing anywhere.'
# crates/r13-winsec/src/pipe/mod.rs INSTALLED_SDDL and runtime/pipe.rs INSTALLED_CONTROL_SDDL
$UserPipeSddl = 'O:SYD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)'
$ControlPipeSddl = 'O:SYD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)'
# crates/r13-setup/src/layout.rs
$RootSddl = 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$SubSddl = 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FR;;;BA)'
# crates/r13-wfp/src/guid.rs
$WfpKeys = [ordered]@{
  Dev = @{ Provider = '7ba44c69-31ed-46c6-86c5-084e07f37855'; Sublayer = '418747af-ec28-4563-ba5e-66ac78556e39' }
  Installed = @{ Provider = '8463bdeb-126f-470d-9c03-96c5fb39b8c7'; Sublayer = 'd9722ec4-ee78-4f09-bf2b-9c642cc322ca' }
  Lab = @{ Provider = '7aa61ea2-fa0e-4859-b245-3106c1e3a3af'; Sublayer = 'cfa62f74-9117-40e3-92a2-96566804622b' }
}
$CheckpointMessage = '^RADAR-13 journal checkpoint: record (\d+), hash ([0-9a-f]{64}), recorded at (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}) UTC\.$'
$WM_CLOSE = 0x0010; $WM_DESTROY = 0x0002
$PhaseInfo = [ordered]@{
  A = @{ Title = 'pre-snapshot'; Limit = 180 }
  B = @{ Title = 'bit 0x20 handed back from the developer data directory'; Limit = 180 }
  C = @{ Title = 'install with --scan-events on'; Limit = 540 }
  D = @{ Title = 'installed window host started non-elevated'; Limit = 400 }
  E = @{ Title = 'prompt and persistent network restriction'; Limit = 540 }
  F = @{ Title = 'crash recovery'; Limit = 420 }
  G = @{ Title = 'test uninstall --remove-data'; Limit = 540 }
  H = @{ Title = 'final install, left running'; Limit = 540 }
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'elevated PowerShell required' }
if (-not [Environment]::Is64BitProcess) { throw '64-bit PowerShell required' }
foreach ($f in @($PkgSetup, $PkgSvc)) { if (-not (Test-Path $f)) { throw "missing package file $(Split-Path -Leaf $f)" } }
$MySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
foreach ($d in @($Work, $Tmp, $LnkDir, $Shots, $SimDir)) { New-Item -ItemType Directory -Force $d | Out-Null }

Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, WindowsBase, System.Drawing
if (-not ('R13Desk' -as [type])) {
  $refs = @([System.Windows.Automation.AutomationElement].Assembly.Location, [System.Windows.Automation.ControlType].Assembly.Location, [System.Windows.Rect].Assembly.Location, 'System.Drawing')
  Add-Type -TypeDefinition ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'r13desk-uia.cs'))) -ReferencedAssemblies $refs
}
if (-not ('R13Inst' -as [type])) { Add-Type -TypeDefinition ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'r13inst-native.cs'))) }

# ---------------------------------------------------------------- helpers
$Checks = New-Object System.Collections.ArrayList
$Timings = [ordered]@{}
$Captures = New-Object System.Collections.ArrayList
$Started = New-Object System.Collections.ArrayList
$OverallDeadline = (Get-Date).AddSeconds($TimeLimitSec)
$PhaseDeadline = $OverallDeadline
$CurrentPhase = '-'
$Utf8 = New-Object Text.UTF8Encoding($false)

function Add-Check([string]$Name, [bool]$Pass, [string]$Note, $Detail, [switch]$Info) {
  $entry = [ordered]@{ check = $Name; pass = $Pass; note = (Protect-Text $Note); detail = $Detail }
  if ($Info) { $entry.informational = $true }
  $null = $script:Checks.Add($entry)
  Write-Host ("[{0}] {1} -- {2}" -f $(if ($Info) { 'INFO' } elseif ($Pass) { 'PASS' } else { 'FAIL' }), $Name, $entry.note)
}
function Test-Deadline { if ((Get-Date) -gt $script:PhaseDeadline) { throw "the time limit of phase $script:CurrentPhase was reached" } }
function Get-Seconds($Stopwatch) { [math]::Round($Stopwatch.Elapsed.TotalSeconds, 1) }
function Get-UtcText([datetime]$When = (Get-Date)) { $When.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
function Wait-Until([scriptblock]$Condition, [double]$TimeoutSec, [int]$StepMs = 300) {
  $sw = [Diagnostics.Stopwatch]::StartNew()
  while ($true) {
    $v = & $Condition
    if ($v) { return $v }
    if ($sw.Elapsed.TotalSeconds -ge $TimeoutSec) { return $null }
    Test-Deadline
    Start-Sleep -Milliseconds $StepMs
  }
}
function Protect-Text([string]$Text) {
  if (-not $Text) { return $Text }
  $t = $Text
  foreach ($pair in @(@($Repo, '<repo>'), @($env:LOCALAPPDATA, '%LOCALAPPDATA%'), @($env:USERPROFILE, '%USERPROFILE%'), @($env:ProgramFiles, '%ProgramFiles%'), @($env:ProgramData, '%ProgramData%'), @($env:SystemRoot, '%SystemRoot%'))) {
    if ($pair[0]) { $t = [regex]::Replace($t, [regex]::Escape($pair[0]), $pair[1].Replace('$', '$$'), 'IgnoreCase') }
  }
  $t = [regex]::Replace($t, 'S-1-5-21(-\d+)+', 'S-1-5-21-redacted')
  if ($env:COMPUTERNAME) { $t = [regex]::Replace($t, '(?i)\b' + [regex]::Escape($env:COMPUTERNAME) + '\b', '<machine>') }
  if ($env:USERNAME) { $t = [regex]::Replace($t, '\b' + [regex]::Escape($env:USERNAME) + '\b', '<account>') }
  $t
}
function Test-SamePath([string]$a, [string]$b) { $a -and $b -and ($a.ToLowerInvariant() -eq $b.ToLowerInvariant()) }
function Format-Arg([string]$a) { if ($a -match '[\s"]') { '"' + ($a -replace '"', '\"') + '"' } else { $a } }
function Read-Shared([string]$Path) {
  if (-not (Test-Path $Path)) { return '' }
  $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
  try { $sr = New-Object IO.StreamReader($fs); $sr.ReadToEnd() } finally { $fs.Dispose() }
}
function ConvertFrom-JsonLines([string]$Text) {
  $out = New-Object System.Collections.ArrayList
  foreach ($line in ($Text -split "`r?`n")) { if ($line.Trim()) { try { $null = $out.Add(($line | ConvertFrom-Json)) } catch {} } }
  $out
}
function Get-TextHash([string]$Text) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try { (($sha.ComputeHash($Utf8.GetBytes($Text)) | ForEach-Object { $_.ToString('x2') }) -join '').Substring(0, 16) } finally { $sha.Dispose() }
}
function Save-Json([string]$Path, $Value) { [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 12), $Utf8) }
function Start-Async([string]$Exe, [string[]]$ArgList) {
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $Exe
  $psi.Arguments = ($ArgList | ForEach-Object { Format-Arg $_ }) -join ' '
  $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
  $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
  $p = [System.Diagnostics.Process]::Start($psi)
  $null = $Started.Add($p)
  [pscustomobject]@{ Proc = $p; Out = $p.StandardOutput.ReadToEndAsync(); Err = $p.StandardError.ReadToEndAsync() }
}
function Wait-Async($a, [int]$TimeoutSec = 30) {
  if (-not $a.Proc.WaitForExit($TimeoutSec * 1000)) { try { $a.Proc.Kill() } catch {}; $null = $a.Proc.WaitForExit(5000); return [pscustomobject]@{ Exit = -1; Out = ''; Err = 'timeout' } }
  $a.Proc.WaitForExit()
  [pscustomobject]@{ Exit = $a.Proc.ExitCode; Out = $a.Out.Result; Err = $a.Err.Result }
}
function Invoke-Tool([string]$Exe, [string[]]$ArgList, [int]$TimeoutSec = 30) { Wait-Async (Start-Async $Exe $ArgList) $TimeoutSec }
function Start-Logged([string]$Exe, [string[]]$ArgList, [string]$Label) {
  $out = Join-Path $Work "$Label.out"; $err = Join-Path $Work "$Label.err"
  $p = Start-Process -FilePath $Exe -ArgumentList (($ArgList | ForEach-Object { Format-Arg $_ }) -join ' ') -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -NoNewWindow
  $null = $p.Handle
  $null = $Started.Add($p)
  [pscustomobject]@{ Proc = $p; Out = $out; Err = $err; Label = $Label }
}
function Get-LoggedLines($s) { ConvertFrom-JsonLines (Read-Shared $s.Out) }
# ctl of the installed service (elevated: an administrator sees everything)
function Invoke-Ctl([string[]]$ArgList, [int]$TimeoutSec = 30) {
  $r = Invoke-Tool $InstSvc (@('ctl', '--installed') + $ArgList) $TimeoutSec
  [pscustomobject]@{ Exit = $r.Exit; Lines = @(ConvertFrom-JsonLines $r.Out); Err = $r.Err }
}
function Get-Status {
  $st = Invoke-Ctl @('status') 15
  @($st.Lines | Where-Object { $_.type -eq 'status' }) | Select-Object -First 1
}
function Get-ScanStatus([string]$Exe = $InstSvc, [string[]]$PipeArgs = @('--installed')) {
  $r = Invoke-Tool $Exe (@('ctl') + $PipeArgs + @('scan-events', 'status')) 20
  $line = @(ConvertFrom-JsonLines $r.Out | Where-Object { $_.type -eq 'ctl_scan_events' }) | Select-Object -First 1
  $se = $(if ($line) { $line.scan_events } else { $null })
  [ordered]@{ exit = $r.Exit; ok = $(if ($line) { $line.ok } else { $null }); outcome = $se.outcome; keywords = $se.keywords; port_scan_bit = $se.port_scan_bit; saved_original = $se.saved_original; wfp_inbound_state = $se.wfp_inbound_state; wfp_inbound_reason = $se.wfp_inbound_reason }
}
function Get-Rules { @((Invoke-Ctl @('rules', '--limit', '500') 20).Lines | Where-Object { $_.type -eq 'rules' } | ForEach-Object { @($_.rules) } | Where-Object { $_ }) }
function Get-EtwSessions { @(logman query -ets | ForEach-Object { if ($_ -match '^(RADAR13-\S+)') { $Matches[1] } }) }
function Get-NetshKeywords {
  $line = @(netsh wfp show options optionsfor=keywords | Where-Object { "$_" -match 'keywords\s*=' }) | Select-Object -First 1
  $text = $(if ($line) { "$line".Trim() } else { '' })
  $value = $(if ($text -match '=\s*(\S+)\s*$') { $Matches[1] } else { '' })
  [pscustomobject]@{ Value = $value; PortScanOn = ($value -match '^(0x)?[0-9a-fA-F]+$') -and ((([Convert]::ToUInt32(($value -replace '^0x', ''), 16)) -band 0x20) -ne 0) }
}
function Get-OurProcesses { @(Get-Process | Where-Object { $_.ProcessName -match '^(radar13|radar13-service|radar13-setup|r13-.+)$' }) }
function Get-RadarPipes { @([IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_.ToLowerInvariant().Contains('radar13') } | ForEach-Object { Split-Path -Leaf $_ }) }
function Get-SvcInfo {
  $s = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
  if (-not $s) { return $null }
  [pscustomobject]@{ State = $s.State; ProcessId = [int]$s.ProcessId; StartMode = $s.StartMode; Delayed = [bool]$s.DelayedAutoStart; PathName = $s.PathName; StartName = $s.StartName }
}
function Wait-ServiceState([string]$State, [int]$TimeoutSec) { Wait-Until { $s = Get-SvcInfo; if ($s -and $s.State -eq $State) { $s } } $TimeoutSec 250 }
function Wait-ServiceAnswers([int]$TimeoutSec) { Wait-Until { $s = Get-SvcInfo; if ($s -and $s.State -eq 'Running') { $st = Get-Status; if ($st) { $st } } } $TimeoutSec 1000 }
function Get-DevServiceProcs { @(Get-CimInstance Win32_Process -Filter "Name='radar13-service.exe'" | Where-Object { "$($_.CommandLine)" -match '\s--dev(\s|$)' }) }
function Get-HostProcs {
  @(Get-CimInstance Win32_Process -Filter "Name='radar13.exe'" | ForEach-Object {
      [pscustomobject]@{ Id = [int]$_.ProcessId; Path = $_.ExecutablePath; Created = $_.CreationDate; Session = [int]$_.SessionId; Parent = [int]$_.ParentProcessId; CommandLine = "$($_.CommandLine)" }
    })
}
function Get-InstalledHost {
  $c = @(Get-HostProcs | Where-Object { Test-SamePath $_.Path $InstHost } | Where-Object { @([R13Desk]::Windows([uint32]$_.Id, 'RADAR13.Main.v1', $false)).Count -gt 0 })
  $c | Sort-Object Created | Select-Object -First 1
}
function Get-MainWindow([int]$ProcessId) { $h = @([R13Desk]::Windows([uint32]$ProcessId, 'RADAR13.Main.v1', $false)) | Select-Object -First 1; if ($h) { [IntPtr]$h } else { [IntPtr]::Zero } }
function Get-ProcessTree([int]$RootId) {
  $all = @(Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId)
  $ids = New-Object System.Collections.ArrayList
  $frontier = @($RootId)
  while ($frontier.Count -gt 0) {
    $next = @($all | Where-Object { $frontier -contains [int]$_.ParentProcessId } | ForEach-Object { [int]$_.ProcessId })
    $next = @($next | Where-Object { $ids -notcontains $_ -and $_ -ne $RootId })
    foreach ($n in $next) { $null = $ids.Add($n) }
    $frontier = $next
  }
  @($ids)
}
function Get-AliveIds([int[]]$Ids) { @($Ids | Where-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue }) }
function Get-TokenFacts([int]$ProcessId) {
  $r = [R13Inst]::TokenFacts($ProcessId)
  if (-not $r.StartsWith('ok ')) { return [pscustomobject]@{ Ok = $false; Error = $r } }
  $p = $r.Split(' ')
  $rid = [Convert]::ToInt32($p[1].Substring(2), 16)
  $level = $(switch ($rid) { 0x1000 { 'low' } 0x2000 { 'medium' } 0x2100 { 'medium_plus' } 0x3000 { 'high' } 0x4000 { 'system' } default { 'other' } })
  [pscustomobject]@{ Ok = $true; Integrity = $level; Rid = $p[1]; Elevated = ($p[2] -eq '1'); ElevationType = $(switch ($p[3]) { '1' { 'default' } '2' { 'full' } '3' { 'limited' } default { 'unknown' } }); SameUser = ($p[4] -eq $MySid) }
}
function Get-RegValue([string]$Key, [string]$Name) {
  $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Key)
  if (-not $k) { return $null }
  try {
    if (@($k.GetValueNames()) -notcontains $Name) { return $null }
    [pscustomobject]@{ Kind = "$($k.GetValueKind($Name))"; Value = $k.GetValue($Name, $null, 'DoNotExpandEnvironmentNames') }
  } finally { $k.Close() }
}
function Test-RegKey([string]$Key) { $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Key); if ($k) { $k.Close(); $true } else { $false } }
function Read-SavedSetting([string]$Dir) {
  $f = Join-Path $Dir 'system-settings.json'
  if (-not (Test-Path $f)) { return $null }
  try { (Read-Shared $f) | ConvertFrom-Json } catch { [pscustomobject]@{ original = 'unreadable' } }
}
function Get-JournalLines([string]$DataDir) {
  $lines = New-Object System.Collections.ArrayList
  foreach ($f in @(Get-ChildItem (Join-Path $DataDir 'journal') -Filter 'journal-*.jsonl' -ErrorAction SilentlyContinue | Sort-Object Name)) {
    foreach ($l in ((Read-Shared $f.FullName) -split "`n")) { if ($l.Trim()) { $null = $lines.Add($l.Trim()) } }
  }
  $lines
}
function Get-Records([string]$DataDir, [string[]]$Patterns) {
  $out = New-Object System.Collections.ArrayList
  foreach ($l in (Get-JournalLines $DataDir)) {
    foreach ($p in $Patterns) { if ($l.Contains($p)) { try { $null = $out.Add(($l | ConvertFrom-Json)) } catch {}; break } }
  }
  $out
}
function Get-ServiceLog([switch]$Previous) {
  $f = Join-Path $InstLogs $(if ($Previous) { 'service.log.1' } else { 'service.log' })
  try { ConvertFrom-JsonLines (Read-Shared $f) } catch { @() }
}
function Get-CheckpointEvents([datetime]$Since) {
  $xp = "*[System[Provider[@Name='RADAR-13'] and TimeCreated[@SystemTime>='" + $Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ') + "']]]"
  @(Get-WinEvent -LogName Application -FilterXPath $xp -ErrorAction SilentlyContinue)
}
function Get-AppLogCount([string]$Provider) { @(Get-WinEvent -LogName Application -FilterXPath "*[System[Provider[@Name='$Provider']]]" -ErrorAction SilentlyContinue).Count }
function Invoke-VerifyJournal {
  $r = Invoke-Tool $InstSvc @('verify-journal', '--installed', '--event-log') 120
  $v = $null; try { $v = $r.Out | ConvertFrom-Json } catch {}
  $w = $(if ($v) { $v.witness } else { $null })
  [ordered]@{
    exit = $r.Exit; ok = $(if ($v) { $v.ok } else { $null }); chain_intact = $(if ($v) { $v.chain_intact } else { $null }); anchored = $(if ($v) { $v.anchored } else { $null }); records = $(if ($v) { $v.records } else { $null })
    witness_verdict = $(if ($w) { $w.verdict } else { $null }); witness_confirms = $(if ($w) { $w.confirms } else { $null }); witness_alarms = $(if ($w) { $w.alarms } else { $null })
    journal_checkpoints = $(if ($w) { $w.journal_checkpoints } else { $null }); journal_checkpoints_witnessed = $(if ($w) { $w.journal_checkpoints_witnessed } else { $null })
  }
}

# ---------------------------------------------------------------- state across phases
function Read-State {
  $s = [ordered]@{ changes = (New-Object System.Collections.ArrayList); values = [ordered]@{} }
  if (Test-Path $StateFile) {
    $j = [IO.File]::ReadAllText($StateFile) | ConvertFrom-Json
    foreach ($c in @($j.changes)) { if ($c) { $null = $s.changes.Add([ordered]@{ utc = $c.utc; phase = $c.phase; what = $c.what; undone = $c.undone }) } }
    if ($j.values) { foreach ($p in $j.values.PSObject.Properties) { $s.values[$p.Name] = $p.Value } }
  }
  $s
}
$State = Read-State
function Save-State { Save-Json $StateFile $State }
function Add-Change([string]$What, [string]$Undone = '') {
  $null = $State.changes.Add([ordered]@{ utc = (Get-UtcText); phase = $script:CurrentPhase; what = $What; undone = $Undone })
  Save-State
  Write-Host "  change: $What"
}
function Set-Value([string]$Name, $Value) { $State.values[$Name] = $Value; Save-State }
function Get-Value([string]$Name) { if ($State.values.Contains($Name)) { $State.values[$Name] } else { $null } }

# ---------------------------------------------------------------- WFP state (netsh wfp show state: read only)
function Get-WfpState {
  $f = Join-Path $Tmp ('wfp-' + [guid]::NewGuid().ToString('N') + '.xml')
  $null = netsh wfp show state file=$f
  try {
    $t = [IO.File]::ReadAllText($f) -replace '^\s*<\?xml[^>]*\?>', ''
    $x = New-Object Xml.XmlDocument
    $x.LoadXml("<root>$t</root>")
  } finally { Remove-Item $f -Force -ErrorAction SilentlyContinue }
  $providers = @($x.SelectNodes('/root/wfpstate/providers/item') | ForEach-Object { "$($_.SelectSingleNode('providerKey').InnerText)" })
  $sublayers = @($x.SelectNodes('/root/wfpstate/subLayers/item') | ForEach-Object { "$($_.SelectSingleNode('subLayerKey').InnerText)" })
  $filters = @($x.SelectNodes('/root/wfpstate/layers/item/filters/item'))
  $out = [ordered]@{}
  $installedFilters = New-Object System.Collections.ArrayList
  foreach ($name in $WfpKeys.Keys) {
    $prov = '{' + $WfpKeys[$name].Provider + '}'; $sub = '{' + $WfpKeys[$name].Sublayer + '}'
    $mine = @($filters | Where-Object {
        $pk = $_.SelectSingleNode('providerKey'); $sk = $_.SelectSingleNode('subLayerKey')
        ($pk -and $pk.InnerText -eq $prov) -or ($sk -and $sk.InnerText -eq $sub)
      })
    $persistent = 0
    foreach ($m in $mine) {
      $flags = @($m.SelectNodes('flags/item') | ForEach-Object { $_.InnerText })
      $isPersistent = $flags -contains 'FWPM_FILTER_FLAG_PERSISTENT'
      if ($isPersistent) { $persistent++ }
      if ($name -eq 'Installed') {
        $conds = @($m.SelectNodes('filterCondition/item'))
        $userCond = @($conds | Where-Object { $_.SelectSingleNode('fieldKey').InnerText -eq 'FWPM_CONDITION_ALE_USER_ID' })
        $appCond = @($conds | Where-Object { $_.SelectSingleNode('fieldKey').InnerText -eq 'FWPM_CONDITION_ALE_APP_ID' })
        $null = $installedFilters.Add([ordered]@{
            persistent = $isPersistent
            layer = "$($m.SelectSingleNode('layerKey').InnerText)"
            action = "$($m.SelectSingleNode('action/type').InnerText)"
            user_condition = ($userCond.Count -gt 0)
            user_condition_names_this_account = (@($userCond | Where-Object { $_.InnerText.Contains($MySid) }).Count -gt 0)
            app_condition_is_the_simulator = (@($appCond | Where-Object { $_.InnerText.ToLowerInvariant().Contains('\target\w6\sim\r13-sim.exe') }).Count -gt 0)
          })
      }
    }
    $out[$name] = [ordered]@{
      providers = @($providers | Where-Object { $_ -eq $prov }).Count
      sublayers = @($sublayers | Where-Object { $_ -eq $sub }).Count
      filters = $mine.Count
      persistent_filters = $persistent
    }
  }
  [pscustomobject]@{ Keys = $out; InstalledFilters = @($installedFilters); Total = (($out.Values | ForEach-Object { $_.providers + $_.sublayers + $_.filters }) | Measure-Object -Sum).Sum }
}
function Get-WfpCountsText($w) { (($w.Keys.Keys | ForEach-Object { $k = $w.Keys[$_]; "$_ $($k.providers)/$($k.sublayers)/$($k.filters)" }) -join ', ') + ' (providers/sublayers/filters)' }

# ---------------------------------------------------------------- snapshots
function Get-FolderFacts([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return [ordered]@{ exists = $false; files = 0; folders = 0 } }
  $items = @(Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue)
  [ordered]@{ exists = $true; files = @($items | Where-Object { -not $_.PSIsContainer }).Count; folders = @($items | Where-Object { $_.PSIsContainer }).Count }
}
function Get-KeyValues([Microsoft.Win32.RegistryKey]$Key) {
  $v = [ordered]@{}
  foreach ($n in @($Key.GetValueNames() | Sort-Object)) { $v[$n] = Protect-Text ("$($Key.GetValueKind($n)): " + (@($Key.GetValue($n, '', 'DoNotExpandEnvironmentNames')) -join '|')) }
  $v
}
function Get-Snapshot {
  $snap = [ordered]@{ taken_utc = (Get-UtcText) }
  $snap.services = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -like 'RADAR*' } | Sort-Object Name | ForEach-Object {
      [ordered]@{ name = $_.Name; state = $_.State; start_mode = $_.StartMode; delayed = [bool]$_.DelayedAutoStart; account = $_.StartName; image = (Protect-Text $_.PathName) }
    })
  $snap.hklm_run = [ordered]@{}
  foreach ($pair in @(@('run64', $RunKey), @('run32', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'))) {
    $entry = [ordered]@{ radar = [ordered]@{}; other_values = 0; other_values_hash = '' }
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($pair[1])
    if ($k) {
      try {
        $others = New-Object System.Collections.Generic.List[string]
        foreach ($n in @($k.GetValueNames() | Sort-Object)) {
          $v = "$($k.GetValue($n, '', 'DoNotExpandEnvironmentNames'))"
          if ($n -like 'RADAR*') { $entry.radar[$n] = Protect-Text $v } else { $others.Add("$n=$v") }
        }
        $entry.other_values = $others.Count; $entry.other_values_hash = Get-TextHash ($others -join "`n")
      } finally { $k.Close() }
    }
    $snap.hklm_run[$pair[0]] = $entry
  }
  $snap.uninstall_entries = [ordered]@{}
  foreach ($pair in @(@('uninstall64', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'), @('uninstall32', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'))) {
    $found = [ordered]@{}
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($pair[1])
    if ($k) {
      try { foreach ($n in @($k.GetSubKeyNames() | Where-Object { $_ -like 'RADAR*' } | Sort-Object)) { $s = $k.OpenSubKey($n); try { $found[$n] = Get-KeyValues $s } finally { $s.Close() } } } finally { $k.Close() }
    }
    $snap.uninstall_entries[$pair[0]] = $found
  }
  $snap.event_sources = [ordered]@{}
  $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\EventLog\Application')
  try { foreach ($n in @($k.GetSubKeyNames() | Where-Object { $_ -like 'RADAR*' } | Sort-Object)) { $s = $k.OpenSubKey($n); try { $snap.event_sources[$n] = Get-KeyValues $s } finally { $s.Close() } } } finally { $k.Close() }
  $snap.folders = [ordered]@{
    program = Get-FolderFacts $InstDir
    program_siblings = @(Get-ChildItem -LiteralPath $env:ProgramFiles -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'RADAR-13?*' } | ForEach-Object { $_.Name } | Sort-Object)
    data = Get-FolderFacts $DataRoot
    per_user = Get-FolderFacts $UserDir
    start_menu_link = (Test-Path -LiteralPath $StartMenuLink)
  }
  $w = Get-WfpState
  $snap.wfp = $w.Keys
  $snap.etw_sessions = @(Get-EtwSessions | ForEach-Object { $_ -replace '-\d+$', '-<pid>' } | Sort-Object)
  $snap.wfp_net_event_keywords = (Get-NetshKeywords).Value
  $fw = New-Object -ComObject HNetCfg.FwPolicy2
  $fwRules = @($fw.Rules)
  $snap.firewall_rules = [ordered]@{ total = $fwRules.Count; radar = @($fwRules | Where-Object { "$($_.Name)" -like '*RADAR*' -or "$($_.ApplicationName)" -like '*RADAR-13*' }).Count }
  $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($fw)
  $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue)
  $snap.scheduled_tasks = [ordered]@{ total = $tasks.Count; radar = @($tasks | Where-Object { "$($_.TaskName)" -like '*RADAR*' }).Count }
  $pend = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations)
  $pendRadar = @($pend | Where-Object { "$_" -match '(?i)radar-?13' })
  $snap.pending_renames = [ordered]@{ lines = $pend.Count; radar_lines = $pendRadar.Count; radar = @($pendRadar | ForEach-Object { Protect-Text "$_" }); other_lines_hash = Get-TextHash ((@($pend | Where-Object { "$_" -notmatch '(?i)radar-?13' })) -join "`n") }
  $snap.app_log_events = [ordered]@{ 'RADAR-13' = (Get-AppLogCount 'RADAR-13'); 'RADAR-13-Lab' = (Get-AppLogCount 'RADAR-13-Lab') }
  $snap.processes = [ordered]@{}
  foreach ($p in @(Get-OurProcesses)) { $n = $p.ProcessName; if (-not $snap.processes.Contains($n)) { $snap.processes[$n] = 0 }; $snap.processes[$n]++ }
  $snap.pipes = @(Get-RadarPipes | Sort-Object)
  $ds = Read-SavedSetting $DevData
  $snap.dev_saved_setting = [ordered]@{ exists = ($null -ne $ds); original = $(if ($ds) { $ds.original } else { $null }) }
  $is = Read-SavedSetting $InstData
  $snap.installed_saved_setting = [ordered]@{ exists = ($null -ne $is); original = $(if ($is) { $is.original } else { $null }) }
  $snap
}
function Read-Snapshot([string]$Path) { if (Test-Path $Path) { [IO.File]::ReadAllText($Path) | ConvertFrom-Json } else { $null } }
# Differences of the post-uninstall snapshot from the pre-snapshot, each classified. Allowed: the keyword (0 now),
# Application-log events, delete-at-reboot items; the developer saved file removed by phase B is the expected part of
# the hand-over. Anything else is a difference the uninstall left.
function Compare-Snapshots($Pre, $Post, [int]$RebootItems) {
  $diffs = New-Object System.Collections.ArrayList
  $sections = @('services', 'hklm_run', 'uninstall_entries', 'event_sources', 'folders', 'wfp', 'etw_sessions', 'wfp_net_event_keywords', 'firewall_rules', 'scheduled_tasks', 'pending_renames', 'app_log_events', 'processes', 'pipes', 'dev_saved_setting', 'installed_saved_setting')
  foreach ($s in $sections) {
    $a = $Pre.$s; $b = $Post.$s
    if ($s -eq 'folders') {
      foreach ($sub in @('program', 'program_siblings', 'data', 'per_user', 'start_menu_link')) {
        $ja = ConvertTo-Json -InputObject $a.$sub -Compress -Depth 8; $jb = ConvertTo-Json -InputObject $b.$sub -Compress -Depth 8
        if ($ja -ne $jb) {
          $allowed = $false; $why = 'left by the uninstall'
          if ($sub -eq 'program_siblings' -and $RebootItems -gt 0) { $allowed = $true; $why = 'tombstone folder of files in use, deleted at the next restart (reported by the uninstall)' }
          if ($sub -eq 'program' -and $b.$sub.exists -and $RebootItems -gt 0) { $allowed = $true; $why = 'items in use, deleted at the next restart (reported by the uninstall)' }
          if ($sub -eq 'per_user') { $why = 'the per-user folder of the window host (WebView2 profile, settings) is not removed by the uninstall' }
          $null = $diffs.Add([ordered]@{ section = "folders.$sub"; before = $a.$sub; after = $b.$sub; allowed = $allowed; why = $why })
        }
      }
      continue
    }
    $ja = ConvertTo-Json -InputObject $a -Compress -Depth 8; $jb = ConvertTo-Json -InputObject $b -Compress -Depth 8
    if ($ja -eq $jb) { continue }
    $allowed = $false; $why = 'left by the uninstall'
    switch ($s) {
      'wfp_net_event_keywords' { $allowed = ("$b" -eq 'none') -or (("$b" -match '^(0x)?[0-9a-fA-F]+$') -and (([Convert]::ToUInt32(("$b" -replace '^0x', ''), 16) -band 0x20) -eq 0)); $why = "the keyword bit 0x20 is 0 now (netsh: $b; restored by provenance)" }
      'app_log_events' { $allowed = $true; $why = 'checkpoint events in the Application log (uninstall cannot remove them)' }
      'pending_renames' { $allowed = ($a.other_lines_hash -eq $b.other_lines_hash) -and ($b.radar_lines -ge $a.radar_lines); $why = $(if ($a.other_lines_hash -ne $b.other_lines_hash) { 'entries of other programs changed meanwhile (not RADAR-13)' } else { 'RADAR-13 items deleted at the next restart' }) }
      'dev_saved_setting' { $allowed = $true; $why = 'expected: phase B handed the bit back through the developer service, which deletes its saved original' }
      'firewall_rules' { $allowed = ($a.radar -eq $b.radar); $why = $(if ($a.radar -eq $b.radar) { 'the total changed, no rule of RADAR-13 (another program or Windows)' } else { 'RADAR-13 firewall rules changed' }) }
      'scheduled_tasks' { $allowed = ($a.radar -eq $b.radar); $why = $(if ($a.radar -eq $b.radar) { 'the total changed, no task of RADAR-13 (another program or Windows)' } else { 'RADAR-13 scheduled tasks changed' }) }
    }
    $null = $diffs.Add([ordered]@{ section = $s; before = $a; after = $b; allowed = $allowed; why = $why })
  }
  @($diffs)
}

# ---------------------------------------------------------------- non-elevated starts through the shell
function New-Shortcut([string]$Name, [string]$TargetPath, [string]$Arguments, [string]$WorkDir, [int]$Style = 1) {
  $path = Join-Path $LnkDir "$Name.lnk"
  $sh = New-Object -ComObject WScript.Shell
  try {
    $lnk = $sh.CreateShortcut($path)
    $lnk.TargetPath = $TargetPath; $lnk.Arguments = $Arguments; $lnk.WorkingDirectory = $WorkDir; $lnk.WindowStyle = $Style
    $lnk.Save()
  } finally { $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($sh) }
  $path
}
# explorer.exe hands the .lnk to the running shell, which starts it with the owner's normal (medium, filtered) token.
function Start-ViaShell([string]$Lnk) { Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -ArgumentList ('"' + $Lnk + '"') }
# Runs a batch non-elevated through the shell; each command's stdout, stderr and exit code go to files in the work
# directory, `whoami /groups` records the token's integrity label and whether Administrators is deny-only.
function Invoke-Unelevated([string]$Label, [System.Collections.Specialized.OrderedDictionary]$Commands, [int]$TimeoutSec = 60) {
  $base = Join-Path $Work $Label
  foreach ($f in @(Get-ChildItem $Work -Filter "$Label.*" -File -ErrorAction SilentlyContinue)) { Remove-Item $f.FullName -Force }
  $lines = New-Object System.Collections.Generic.List[string]
  $lines.Add('@echo off')
  $lines.Add("whoami /groups /fo csv > `"$base.groups.csv`" 2>&1")
  foreach ($k in $Commands.Keys) {
    $lines.Add("$($Commands[$k]) > `"$base.$k.out`" 2> `"$base.$k.err`"")
    $lines.Add("echo %ERRORLEVEL% > `"$base.$k.exit`"")
  }
  $lines.Add("echo done > `"$base.done`"")
  [IO.File]::WriteAllLines("$base.cmd", [string[]]$lines, (New-Object Text.ASCIIEncoding))
  $lnk = New-Shortcut $Label (Join-Path $env:SystemRoot 'System32\cmd.exe') ("/d /c `"$base.cmd`"") $Work 7
  Start-ViaShell $lnk
  $done = Wait-Until { if (Test-Path "$base.done") { $true } } $TimeoutSec 300
  $groups = @((Read-Shared "$base.groups.csv") -split "`r?`n" | Where-Object { $_.Trim() } | ConvertFrom-Csv -ErrorAction SilentlyContinue)
  $mandatory = @($groups | Where-Object { "$($_.'Group Name')" -like 'Mandatory Label\*' }) | Select-Object -First 1
  $admins = @($groups | Where-Object { $_.SID -eq 'S-1-5-32-544' }) | Select-Object -First 1
  $results = [ordered]@{}
  foreach ($k in $Commands.Keys) {
    $exitText = (Read-Shared "$base.$k.exit").Trim()
    $results[$k] = [pscustomobject]@{ Exit = $(if ($exitText -match '^-?\d+$') { [int]$exitText } else { $null }); Lines = @(ConvertFrom-JsonLines (Read-Shared "$base.$k.out")); Err = (Read-Shared "$base.$k.err") }
  }
  [pscustomobject]@{
    Done = [bool]$done
    Integrity = $(if ($mandatory) { ("$($mandatory.'Group Name')" -replace '^Mandatory Label\\', '') } else { $null })
    AdminsDenyOnly = $(if ($admins) { "$($admins.Attributes)" -match 'deny only' } else { $null })
    Results = $results
  }
}
# Starts the installed window host non-elevated: the shell first, runas /trustlevel:0x20000 as the fallback.
function Start-HostUnelevated([string]$Name, [string]$Arguments) {
  $before = @(Get-HostProcs | ForEach-Object { $_.Id })
  $t0 = Get-Date
  $lnk = New-Shortcut $Name $InstHost $Arguments $InstDir 1
  Start-ViaShell $lnk
  $proc = Wait-Until { @(Get-HostProcs | Where-Object { $before -notcontains $_.Id -and (Test-SamePath $_.Path $InstHost) }) | Select-Object -First 1 } 20 200
  $method = 'shell (.lnk opened by explorer.exe)'
  if ($proc) {
    $tf = Get-TokenFacts $proc.Id
    if ($tf.Ok -and $tf.Elevated) {
      # never leave an elevated window host: it is closed and the fallback is used
      $m = Get-MainWindow $proc.Id
      if ($m -ne [IntPtr]::Zero) { $null = [R13Desk]::Post($m, $WM_DESTROY, 0, 0) }
      $null = Wait-Until { if (-not (Get-Process -Id $proc.Id -ErrorAction SilentlyContinue)) { $true } } 10 250
      $proc = $null
    }
  }
  if (-not $proc) {
    $method = 'runas /trustlevel:0x20000 (fallback)'
    $before = @(Get-HostProcs | ForEach-Object { $_.Id })
    $cmdLine = '"' + $InstHost + '" ' + $Arguments
    Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\runas.exe') -ArgumentList @('/trustlevel:0x20000', ('"' + ($cmdLine -replace '"', '\"') + '"')) -WindowStyle Hidden
    $proc = Wait-Until { @(Get-HostProcs | Where-Object { $before -notcontains $_.Id -and (Test-SamePath $_.Path $InstHost) }) | Select-Object -First 1 } 20 200
  }
  [pscustomobject]@{ Proc = $proc; Method = $method; Seconds = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1) }
}
# A second start of the host (no --background) shows the first window and exits by itself.
function Show-MainBySecondStart([IntPtr]$Main) {
  $before = @(Get-HostProcs | ForEach-Object { $_.Id })
  $lnk = New-Shortcut 'host-second' $InstHost '' $InstDir 1
  $sw = [Diagnostics.Stopwatch]::StartNew()
  Start-ViaShell $lnk
  $script:secondSeen = $null
  $script:secondProc = $null
  $shown = Wait-Until {
    if (-not $script:secondProc) {
      $n = @(Get-HostProcs | Where-Object { $before -notcontains $_.Id }) | Select-Object -First 1
      if ($n) { $script:secondSeen = $n; try { $script:secondProc = Get-Process -Id $n.Id -ErrorAction Stop; $null = $script:secondProc.Handle } catch {} }
    }
    if ([R13Desk]::IsWindowVisible($Main) -and -not [R13Desk]::IsIconic($Main)) { $true }
  } 20 100
  $exited = $null; $code = $null
  if ($script:secondProc) { $exited = $script:secondProc.WaitForExit(15000); if ($exited) { $code = $script:secondProc.ExitCode } }
  elseif ($script:secondSeen) { $exited = -not (Get-Process -Id $script:secondSeen.Id -ErrorAction SilentlyContinue) }
  [pscustomobject]@{ Shown = [bool]$shown; Seconds = (Get-Seconds $sw); SecondSeen = [bool]$script:secondSeen; SecondExited = $exited; SecondExitCode = $code }
}
function Hide-Main([IntPtr]$Main) {
  $null = [R13Desk]::Post($Main, $WM_CLOSE, 0, 0)
  [bool](Wait-Until { if (-not [R13Desk]::IsWindowVisible($Main)) { $true } } 5 150)
}

# ---------------------------------------------------------------- the interface's own texts (from the package)
function Read-UiDictionary([string]$Locale) {
  $dict = @{}
  foreach ($f in @(Get-ChildItem (Join-Path $PkgUi "js\i18n\$Locale") -Filter '*.js')) {
    $text = [IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8)
    foreach ($m in [regex]::Matches($text, '"([A-Za-z0-9_.]+)"\s*:\s*"((?:[^"\\]|\\.)*)"')) {
      if (-not $dict.ContainsKey($m.Groups[1].Value)) { $dict[$m.Groups[1].Value] = ($m.Groups[2].Value -replace '\\"', '"') }
    }
  }
  $need = @('nav.overview', 'nav.apps', 'nav.history', 'nav.remote', 'nav.health', 'doc.title', 'overview.sources.title', 'health.title',
    'panel.connecting.title', 'panel.no_service.title', 'panel.untrusted.title', 'panel.mismatch.title', 'panel.render_failed.title',
    'strip.stale.tag', 'strip.lost.tag', 'strip.connecting.tag', 'prompt.record', 'prompt.accepted.rule', 'prompt.accepted.rule.scope',
    'scope.machine', 'scope.user', 'offer.restrict_net', 'offer.warn_always', 'spine.ver.dev', 'shell.dev.label', 'health.how.all', 'overview.how.of', 'health.dev.on.note')
  foreach ($k in $need) { if (-not $dict.ContainsKey($k)) { throw "the $Locale dictionary has no $k" } }
  [pscustomobject]@{
    Locale = $Locale
    Nav = [ordered]@{ overview = $dict['nav.overview']; apps = $dict['nav.apps']; history = $dict['nav.history']; remote = $dict['nav.remote']; health = $dict['nav.health'] }
    DocTitle = $dict['doc.title']
    Sources = $dict['overview.sources.title']
    Health = $dict['health.title']
    Panels = @($dict['panel.connecting.title'], $dict['panel.no_service.title'], $dict['panel.untrusted.title'], $dict['panel.mismatch.title'], $dict['panel.render_failed.title'])
    PanelIds = @('connecting', 'no_service', 'untrusted', 'mismatch', 'render_failed')
    Strips = @($dict['strip.stale.tag'], $dict['strip.lost.tag'], $dict['strip.connecting.tag'])
    StripIds = @('stale', 'lost', 'connecting')
    Record = $dict['prompt.record']
    Accepted = '^' + ([regex]::Escape($dict['prompt.accepted.rule']) -replace '\\\{n\}', '(\d+)') + '$'
    AcceptedScope = '^' + (([regex]::Escape($dict['prompt.accepted.rule.scope']) -replace '\\\{n\}', '(\d+)') -replace '\\\{scope\}', '(.+)') + '$'
    ScopeMachine = $dict['scope.machine']
    ScopeUser = $dict['scope.user']
    RestrictNet = $dict['offer.restrict_net']
    WarnAlways = ($dict['offer.warn_always'] -replace '\{cap\}.*$', '')
    HowAll = $dict['health.how.all']
    HowOf = '(\d+)\s+' + ([regex]::Escape($dict['overview.how.of']) -replace '\\\{n\}', '(\d+)')
    DevMark = ($dict['spine.ver.dev'] -replace '^\{v\}', '')
    DevTag = $dict['shell.dev.label']
    DevOnNote = $dict['health.dev.on.note']
  }
}
$Ui = @{ ru = (Read-UiDictionary 'ru'); en = (Read-UiDictionary 'en') }
$T = $Ui.ru

function Get-PageState([IntPtr]$Hwnd) {
  $rows = @([R13Desk]::Elements($Hwnd, 20000) | ForEach-Object { $p = $_ -split '\|', 3; [pscustomobject]@{ Type = $p[0]; Class = $p[1]; Name = $(if ($p.Count -gt 2) { $p[2] } else { '' }) } })
  $names = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
  foreach ($r in $rows) { if ($r.Name) { $null = $names.Add($r.Name) } }
  $navLinks = @($rows | Where-Object { $_.Type -eq 'Hyperlink' -and $_.Class -like 'nav__item*' } | ForEach-Object { $_.Name })
  $locale = $null
  foreach ($l in @('ru', 'en')) { if (@($Ui[$l].Nav.Values | Where-Object { $navLinks -notcontains $_ }).Count -eq 0) { $locale = $l; break } }
  $t = $(if ($locale) { $Ui[$locale] } else { $T })
  $panel = $null; for ($i = 0; $i -lt $t.Panels.Count; $i++) { if ($names.Contains($t.Panels[$i])) { $panel = $t.PanelIds[$i] } }
  $strip = $null
  if (@($rows | Where-Object { $_.Class -match '^strip(\s|$)' }).Count -gt 0) {
    $strip = 'shown'
    for ($i = 0; $i -lt $t.Strips.Count; $i++) { if ($names.Contains($t.Strips[$i])) { $strip = $t.StripIds[$i] } }
  }
  $doc = @($rows | Where-Object { $_.Type -eq 'Document' }) | Select-Object -First 1
  $sourcesBlock = @($rows | Where-Object { $_.Name -and [string]::Equals($_.Name, $t.Sources, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
  [pscustomobject]@{
    Rows = $rows; Names = $names; Count = $rows.Count; Error = (@($rows | Where-Object { $_.Type -eq 'Error' }) | Select-Object -First 1)
    Locale = $locale; NavLinks = $navLinks.Count; Doc = $(if ($doc) { $doc.Name } else { $null }); Panel = $panel; Strip = $strip
    DevMark = (@($rows | Where-Object { $_.Name -and $_.Name.EndsWith($t.DevMark) }).Count -gt 0)
    # the masthead tag (class devtag, named shell.dev.label); the health view's readout of the same name is always
    # there, its "on" note only for a developer service
    DevTag = (@($rows | Where-Object { $_.Class -match '(^|\s)devtag(\s|$)' }).Count -gt 0)
    DevOnNote = (@($rows | Where-Object { $_.Name -and $_.Name.Contains($t.DevOnNote) }).Count -gt 0)
    SourcesBlock = $sourcesBlock
    Connected = ($null -ne $locale) -and ($null -eq $panel) -and ($null -eq $strip) -and ($null -ne $doc)
  }
}
function Get-DocTitle([string]$View) { $T.DocTitle.Replace('{view}', $T.Nav[$View]) }
function Save-Shot([IntPtr]$Hwnd, [string]$Name) {
  $path = Join-Path $Shots "$Name.png"
  $r = [R13Desk]::Capture($Hwnd, $path)
  $entry = [ordered]@{ shot = "$Name.png"; ok = $r.StartsWith('ok '); stats = ($r -replace '^ok ', '') }
  $null = $script:Captures.Add($entry)
  Write-Host "  shot $Name.png: $r"
  $entry
}
function Get-VisiblePopup([int]$ProcessId) { @([R13Desk]::Windows([uint32]$ProcessId, 'RADAR13.Popup.v1', $true)) | Select-Object -First 1 }
function Open-View([IntPtr]$Hwnd, [string]$View, [string]$Shot, [int]$SettleMs = 2500) {
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $want = Get-DocTitle $View
  $invoke = [R13Desk]::Invoke($Hwnd, 'Hyperlink', $T.Nav[$View], $false, 'nav__item')
  $reached = Wait-Until { $s = Get-PageState $Hwnd; if ($s.Doc -eq $want) { $s } } 10 300
  Start-Sleep -Milliseconds $SettleMs
  $state = Get-PageState $Hwnd
  $picture = $(if ($Shot) { Save-Shot $Hwnd $Shot } else { $null })
  [ordered]@{
    view = $View; invoke = $invoke; title_reached = [bool]$reached; connected = $state.Connected; panel = $state.Panel; strip = $state.Strip; developer_tag = ($state.DevTag -or $state.DevMark -or $state.DevOnNote)
    elements = $state.Count; seconds = (Get-Seconds $sw); shot = $(if ($picture) { $picture.shot } else { $null }); capture_ok = $(if ($picture) { $picture.ok } else { $null }); capture = $(if ($picture) { $picture.stats } else { $null })
    state = $state
  }
}
function Remove-State($v) { $c = [ordered]@{}; foreach ($k in $v.Keys) { if ($k -ne 'state') { $c[$k] = $v[$k] } }; $c }
# The lower parts of a view (charts and lanes of the last hour and day): scrolled one window height at a time.
function Save-LowerParts([IntPtr]$Main, [string]$View, [string]$Prefix, [int]$Max = 4) {
  $invariant = [Globalization.CultureInfo]::InvariantCulture
  $top = Open-View $Main $View ("{0}-{1}-0" -f $Prefix, $View) 1500
  $first = [R13Desk]::ScrollTo($Main, 0)
  $entry = [ordered]@{ view = $View; top_captured = $top.capture_ok; connected = $top.connected; scroll = $first; shots = 0; shots_ok = 0 }
  if ($first.StartsWith('ok ')) {
    $v = [double]::Parse(($first -split ' ')[2], $invariant)
    $step = $(if ($v -gt 0 -and $v -lt 100) { 0.9 * 100.0 * $v / (100.0 - $v) } else { 0.0 })
    $pos = 0.0
    while (($step -gt 0) -and ($pos -lt 100) -and ($entry.shots -lt $Max)) {
      $pos = [math]::Min(100.0, $pos + $step)
      $null = [R13Desk]::ScrollTo($Main, $pos)
      Start-Sleep -Milliseconds 800
      $entry.shots++
      $pic = Save-Shot $Main ("{0}-{1}-{2}" -f $Prefix, $View, $entry.shots)
      if ($pic.ok) { $entry.shots_ok++ }
    }
    $null = [R13Desk]::ScrollTo($Main, 0)
  }
  $entry
}
function Get-HealthCounts($State) {
  $how = @($State.Rows | Where-Object { $_.Name -and [regex]::IsMatch($_.Name, $T.HowOf) }) | Select-Object -First 1
  $m = $(if ($how) { [regex]::Match($how.Name, $T.HowOf) } else { $null })
  [ordered]@{
    working = $(if ($m -and $m.Success) { [int]$m.Groups[1].Value } else { $null })
    total = $(if ($m -and $m.Success) { [int]$m.Groups[2].Value } else { $null })
    every_source_works_text = (@($State.Rows | Where-Object { $_.Name -and $_.Name.Contains($T.HowAll) }).Count -gt 0)
  }
}

# ---------------------------------------------------------------- service configuration readers (sc.exe: QueryServiceConfig / QueryServiceConfig2)
function Get-ScText([string[]]$ArgList) { (& sc.exe @ArgList 2>&1 | Out-String) }
function Get-ServiceConfig {
  $qc = Get-ScText @('qc', $ServiceName, '4096')
  $qf = Get-ScText @('qfailure', $ServiceName, '4096')
  $qff = Get-ScText @('qfailureflag', $ServiceName)
  $qs = Get-ScText @('qsidtype', $ServiceName)
  $qd = Get-ScText @('qdescription', $ServiceName, '8192')
  $q = Get-ScText @('query', $ServiceName)
  $image = $(if ($qc -match '(?m)BINARY_PATH_NAME\s*:\s*(.+?)\s*$') { $Matches[1] } else { $null })
  $delays = @([regex]::Matches($qf, 'RESTART -- Delay = (\d+) milliseconds') | ForEach-Object { [int]$_.Groups[1].Value })
  $desc = $(if ($qd -match '(?s)DESCRIPTION:\s*(.+?)\s*$') { $Matches[1] -replace '\s+', ' ' } else { '' })
  [ordered]@{
    start_type = $(if ($qc -match '(?m)START_TYPE\s*:\s*(.+?)\s*$') { $Matches[1] } else { $null })
    account = $(if ($qc -match '(?m)SERVICE_START_NAME\s*:\s*(.+?)\s*$') { $Matches[1] } else { $null })
    type = $(if ($qc -match '(?m)TYPE\s*:\s*(.+?)\s*$') { $Matches[1] } else { $null })
    image_expected = (Test-SamePath $image $ExpectedImage)
    image_quoted = ($image -and $image.StartsWith('"'))
    reset_period_s = $(if ($qf -match 'RESET_PERIOD \(in seconds\)\s*:\s*(\d+)') { [int]$Matches[1] } else { $null })
    restart_delays_ms = $delays
    failure_actions_on_non_crash = $(if ($qff -match 'FAILURE_ACTIONS_ON_NONCRASH_FAILURES:\s*(\S+)') { $Matches[1] } else { $null })
    sid_type = $(if ($qs -match 'SERVICE_SID_TYPE:\s*(\S+)') { $Matches[1] } else { $null })
    description_expected = $desc.StartsWith($ExpectedDescriptionStart)
    state = $(if ($q -match '(?m)STATE\s*:\s*\d+\s+(\S+)') { $Matches[1] } else { $null })
    registry_delayed_autostart = (Get-RegValue $ServiceKey 'DelayedAutostart').Value
    registry_object_name = (Get-RegValue $ServiceKey 'ObjectName').Value
  }
}
# SDDL compared by owner, protected flag and the set of ACEs; generic rights read back as the file-object rights.
function ConvertTo-SdFacts([string]$Sddl) {
  $owner = $(if ($Sddl -match 'O:([A-Z]{2}|S-[0-9-]+)') { $Matches[1] } else { $null })
  $dflags = ''; $aces = @()
  if ($Sddl -match 'D:([A-Z]*)((\([^)]*\))*)') {
    $dflags = $Matches[1]
    $aces = @([regex]::Matches($Matches[2], '\(([^)]*)\)') | ForEach-Object {
        $f = $_.Groups[1].Value.Split(';')
        $rights = $f[2]
        switch -regex ($rights) { '^GA$' { $rights = 'FA' } '^(?i)0x1f01ff$' { $rights = 'FA' } '^(?i)0x120089$' { $rights = 'FR' } '^0x' { $rights = $rights.ToLowerInvariant() } }
        "$($f[0]);$($f[1]);$rights;$($f[3]);$($f[4]);$($f[5])"
      } | Sort-Object)
  }
  [pscustomobject]@{ Owner = $owner; Protected = $dflags.Contains('P'); Aces = ($aces -join ' ') }
}
function Compare-Sddl([string]$Actual, [string]$Expected) {
  $a = ConvertTo-SdFacts $Actual; $e = ConvertTo-SdFacts $Expected
  [ordered]@{ owner_ok = ($a.Owner -eq $e.Owner); protected = $a.Protected; protected_ok = ($a.Protected -eq $e.Protected); aces_ok = ($a.Aces -eq $e.Aces); owner = $a.Owner; aces = $a.Aces; expected_aces = $e.Aces }
}

# ================================================================ A pre-snapshot
function Invoke-PhaseA {
  $svc = Get-SvcInfo
  $procs = @(Get-OurProcesses)
  Add-Check 'a.nothing_installed_or_running' ((-not $svc) -and ($procs.Count -eq 0)) ("service RADAR13 {0}; RADAR-13 processes {1}" -f $(if ($svc) { 'exists' } else { 'absent' }), $procs.Count) $null
  if ((Test-Path $SnapPre) -and -not $ForceSnapshot) {
    $pre = Read-Snapshot $SnapPre
    Add-Check 'a.pre_snapshot_kept' $true "the pre-snapshot of $($pre.taken_utc) is kept (-ForceSnapshot takes it again)" $null -Info
    return
  }
  if ($svc) { throw 'the service RADAR13 exists: the pre-snapshot belongs before the install (-ForceSnapshot takes it anyway)' }
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $snap = Get-Snapshot
  Save-Json $SnapPre $snap
  $script:Timings.snapshot_s = Get-Seconds $sw
  Add-Check 'a.pre_snapshot_written' $true ("taken in {0} s: keywords {1}; WFP {2}; RADAR13 ETW sessions {3}; firewall rules {4}; scheduled tasks {5}; pending-rename lines {6} (RADAR-13 {7}); Application-log events of RADAR-13 {8}" -f $script:Timings.snapshot_s, $snap.wfp_net_event_keywords, ((@($snap.wfp.Keys) | ForEach-Object { "$_ $($snap.wfp[$_].providers)/$($snap.wfp[$_].sublayers)/$($snap.wfp[$_].filters)" }) -join ', '), $snap.etw_sessions.Count, $snap.firewall_rules.total, $snap.scheduled_tasks.total, $snap.pending_renames.lines, $snap.pending_renames.radar_lines, $snap.app_log_events['RADAR-13']) ([ordered]@{
      services = $snap.services.Count; run_values_radar = @($snap.hklm_run.run64.radar.Keys).Count; uninstall_entries = @($snap.uninstall_entries.uninstall64.Keys).Count; event_sources = @($snap.event_sources.Keys).Count
      program_folder = $snap.folders.program.exists; data_folder = $snap.folders.data.exists; per_user_folder = $snap.folders.per_user.exists; wfp = $snap.wfp; etw_sessions = $snap.etw_sessions.Count
      keywords = $snap.wfp_net_event_keywords; firewall_rules = $snap.firewall_rules.total; scheduled_tasks = $snap.scheduled_tasks.total; pending_rename_lines = $snap.pending_renames.lines
      dev_saved_original = $snap.dev_saved_setting.original
    })
  $kw = "$($snap.wfp_net_event_keywords)"
  Add-Check 'a.bit_on_set_by_the_developer_service' (($kw -match '^(0x)?[0-9a-fA-F]+$') -and (([Convert]::ToUInt32(($kw -replace '^0x', ''), 16) -band 0x20) -ne 0) -and $snap.dev_saved_setting.exists) ("keywords {0}; developer data directory's saved original {1}" -f $kw, $snap.dev_saved_setting.original) $null -Info
}

# ================================================================ B hand the bit back
function Invoke-PhaseB {
  $dev = $null
  try {
    if (Get-SvcInfo) { throw 'the service RADAR13 is installed: the hand-back belongs before the install' }
    $kw = Get-NetshKeywords
    $saved = Read-SavedSetting $DevData
    if (-not $kw.PortScanOn) { Add-Check 'b.bit_already_off' $true "keywords $($kw.Value): nothing to hand back" $null -Info; return }
    if (-not $saved) { throw 'the bit is on but the developer data directory has no saved original: not RADAR-13''s to clear, nothing touched' }
    if ((@(Get-DevServiceProcs).Count -gt 0) -or (@(Get-RadarPipes | Where-Object { $_ -like 'radar13-dev-v1*' }).Count -gt 0)) { throw 'a developer service already runs: not now' }
    $etwBefore = @(Get-EtwSessions)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $dev = Start-Logged $PkgSvc @('run', '--dev', '--no-etw', '--no-wfp') 'B-dev-service'
    Add-Change 'developer service started for a moment (package radar13-service.exe run --dev --no-etw --no-wfp, developer data directory)' 'stopped in the same phase (ctl shutdown)'
    $ready = Wait-Until {
      if ($dev.Proc.HasExited) { throw "the developer service exited early with $($dev.Proc.ExitCode)" }
      $r = Invoke-Tool $PkgSvc @('ctl', '--pipe', $DevPipe, 'status') 15
      if ($r.Exit -eq 0) { $true }
    } 60 1000
    $script:Timings.dev_service_ready_s = Get-Seconds $sw
    Add-Check 'b.developer_service_ready' ([bool]$ready) "ready after $($script:Timings.dev_service_ready_s) s (no ETW, no WFP: only the setting path is needed)" $null
    if (-not $ready) { throw 'the developer service did not answer' }
    $before = Get-ScanStatus $PkgSvc @('--pipe', $DevPipe)
    $r = Invoke-Tool $PkgSvc @('ctl', '--pipe', $DevPipe, 'scan-events', 'disable') 30
    $line = @(ConvertFrom-JsonLines $r.Out | Where-Object { $_.type -eq 'ctl_scan_events' }) | Select-Object -First 1
    $se = $(if ($line) { $line.scan_events } else { $null })
    $okDisable = ($r.Exit -eq 0) -and $line -and $line.ok -and ($se.outcome -eq 'disabled')
    if ($okDisable) { Add-Change 'WFP net-event keyword bit 0x20 cleared through the product path (developer service, ctl scan-events disable): 0x00000020 -> 0x00000000; the developer saved original deleted by the service' 'set again by the installed service in C and H' }
    Add-Check 'b.scan_events_disable_by_provenance' $okDisable ("ctl exit {0}; outcome {1}; reason {2}; before {3}, after {4}; journal record {5}" -f $r.Exit, $se.outcome, $(if ($line) { $line.reason } else { 'none' }), $se.before, $se.after, $se.journal_seq) ([ordered]@{ status_before = $before; outcome = $se.outcome; error = $se.error; before = $se.before; after = $se.after; saved_original_before = $before.saved_original })
    $swStop = [Diagnostics.Stopwatch]::StartNew()
    $stop = Invoke-Tool $PkgSvc @('ctl', '--pipe', $DevPipe, 'shutdown') 15
    $exited = $dev.Proc.WaitForExit(30000)
    $script:Timings.dev_service_stop_s = Get-Seconds $swStop
    if ($exited) { Add-Change 'developer service stopped (ctl shutdown)' }
    Add-Check 'b.developer_service_stopped_clean' ($exited -and ($dev.Proc.ExitCode -eq 0)) ("ctl shutdown exit {0}; service exit code {1} after {2} s" -f $stop.Exit, $(if ($exited) { $dev.Proc.ExitCode } else { 'none' }), $script:Timings.dev_service_stop_s) $null
    $kw2 = Get-NetshKeywords
    $saved2 = Read-SavedSetting $DevData
    Add-Check 'b.bit_reads_0_and_saved_original_gone' ((-not $kw2.PortScanOn) -and ($null -eq $saved2)) ("netsh keywords {0}; developer saved original {1}" -f $kw2.Value, $(if ($saved2) { 'still present' } else { 'deleted by the service' })) $null
    $w = Get-WfpState
    $etwNew = @(Get-EtwSessions | Where-Object { $etwBefore -notcontains $_ })
    $left = [ordered]@{ developer_processes = @(Get-DevServiceProcs).Count; developer_pipes = @(Get-RadarPipes | Where-Object { $_ -like 'radar13-dev-v1*' }).Count; new_etw_sessions = $etwNew.Count; dev_wfp_objects = ($w.Keys.Dev.providers + $w.Keys.Dev.sublayers + $w.Keys.Dev.filters) }
    Add-Check 'b.nothing_of_the_developer_service_left' (($left.developer_processes -eq 0) -and ($left.developer_pipes -eq 0) -and ($left.new_etw_sessions -eq 0) -and ($left.dev_wfp_objects -eq 0)) ("developer processes {0}, pipes {1}, new ETW sessions {2}, Dev WFP objects {3}" -f $left.developer_processes, $left.developer_pipes, $left.new_etw_sessions, $left.dev_wfp_objects) $left
  } finally {
    if ($dev -and -not $dev.Proc.HasExited) {
      try { $null = Invoke-Tool $PkgSvc @('ctl', '--pipe', $DevPipe, 'shutdown') 15 } catch {}
      if (-not $dev.Proc.WaitForExit(30000)) { try { $dev.Proc.Kill(); $null = $dev.Proc.WaitForExit(5000) } catch {} }
      Add-Change 'developer service stopped by the cleanup of phase B'
    }
  }
}

# ================================================================ C install
function Invoke-PhaseC {
  $installedAt = Get-Date
  $existing = Get-SvcInfo
  if ($existing) {
    Add-Check 'c.install_ran' $true 'the service RADAR13 exists already: the checks run on it, nothing is installed' $null -Info
    $installedAt = $installedAt.AddMinutes(-60)
  } else {
    $kw = Get-NetshKeywords
    if ($kw.PortScanOn -and (Read-SavedSetting $DevData)) { throw 'bit 0x20 is still set by the developer service (run phase B first): the install would answer already_on' }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-Tool $PkgSetup @('install', '--scan-events', 'on') 480
    $script:Timings.install_s = Get-Seconds $sw
    [IO.File]::WriteAllText((Join-Path $Work 'C-install.out'), ($r.Out + "`n--- stderr`n" + $r.Err), $Utf8)
    $result = $(if ($r.Out -match '(?m)^Result:\s*(.+?)\s*$') { $Matches[1] } else { $null })
    $steps = @([regex]::Matches($r.Out, '(?m)^\s*\d+\.\s')).Count
    if ($r.Exit -eq 0 -or $r.Exit -eq 3) {
      Add-Change 'RADAR-13 0.1.0 installed (package radar13-setup install --scan-events on): service RADAR13 (LocalSystem, delayed auto start, restart on failure) created and started; %ProgramFiles%\RADAR-13; %ProgramData%\RADAR-13 (data, anchor, logs); event source RADAR-13; HKLM Run value RADAR-13; Apps & Features entry RADAR-13' 'removed by the test uninstall in G, installed again in H'
    }
    Add-Check 'c.install_done' ($r.Exit -eq 0) ("exit {0} after {1} s; {2}; {3} step line(s) in the output" -f $r.Exit, $script:Timings.install_s, $result, $steps) ([ordered]@{ exit = $r.Exit; result = $result; stderr_bytes = "$($r.Err)".Length })
    if ($r.Exit -ne 0 -and $r.Exit -ne 3) { throw "the install failed with exit $($r.Exit)" }
  }
  # the service
  $cfg = Get-ServiceConfig
  $cfgOk = ($cfg.start_type -match 'AUTO_START' -and $cfg.start_type -match 'DELAYED') -and ($cfg.account -eq 'LocalSystem') -and $cfg.image_expected -and $cfg.image_quoted -and ($cfg.reset_period_s -eq 86400) -and ((@($cfg.restart_delays_ms) -join ',') -eq '5000,30000,60000') -and ($cfg.failure_actions_on_non_crash -eq 'TRUE') -and ($cfg.sid_type -eq 'UNRESTRICTED') -and $cfg.description_expected -and ($cfg.registry_delayed_autostart -eq 1)
  Add-Check 'c.service_configuration' $cfgOk ("start {0}; account {1}; image as documented and quoted: {2}/{3}; failure: restart {4} ms, reset {5} s, on non-crash failures {6}; SID type {7}; description as documented {8}" -f $cfg.start_type, $cfg.account, $cfg.image_expected, $cfg.image_quoted, (@($cfg.restart_delays_ms) -join '/'), $cfg.reset_period_s, $cfg.failure_actions_on_non_crash, $cfg.sid_type, $cfg.description_expected) $cfg
  $svc = Wait-ServiceState 'Running' 60
  $st = Wait-ServiceAnswers 60
  Add-Check 'c.service_running_and_answers' ([bool]$svc -and [bool]$st) ("state {0}; ctl --installed status answers: {1}" -f $(if ($svc) { $svc.State } else { (Get-SvcInfo).State }), [bool]$st) $null
  if ($svc) { Set-Value 'service_pid' $svc.ProcessId }
  # the pipes
  foreach ($pair in @(@('user', $UserPipe, $UserPipeSddl), @('control', $ControlPipe, $ControlPipeSddl))) {
    $raw = [R13Inst]::PipeSddl($pair[1])
    if ($raw.StartsWith('ok ')) {
      $cmp = Compare-Sddl $raw.Substring(3) $pair[2]
      Add-Check "c.pipe_$($pair[0])_owner_and_dacl" ($cmp.owner_ok -and $cmp.aces_ok) ("owner {0}; ACEs as documented {1}; protected {2}" -f $cmp.owner, $cmp.aces_ok, $cmp.protected) $cmp
    } else { Add-Check "c.pipe_$($pair[0])_owner_and_dacl" $false "the pipe's descriptor could not be read: $raw" $null }
  }
  # the data folders
  $acl = [ordered]@{}
  $aclOk = $true
  foreach ($pair in @(@('root', $DataRoot, $RootSddl), @('data', $InstData, $SubSddl), @('anchor', $InstAnchor, $SubSddl), @('logs', $InstLogs, $SubSddl))) {
    $sd = $(try { (Get-Acl -LiteralPath $pair[1]).Sddl } catch { '' })
    $cmp = Compare-Sddl $sd $pair[2]
    $acl[$pair[0]] = $cmp
    if (-not ($cmp.owner_ok -and $cmp.aces_ok -and $cmp.protected_ok)) { $aclOk = $false }
  }
  Add-Check 'c.data_folder_dacls' $aclOk ((@($acl.Keys) | ForEach-Object { "$_ owner/ACEs/protected $($acl[$_].owner_ok)/$($acl[$_].aces_ok)/$($acl[$_].protected_ok)" }) -join '; ') $acl
  # registry
  $run = Get-RegValue $RunKey 'RADAR-13'
  Add-Check 'c.run_value' ($run -and ($run.Kind -eq 'String') -and (Test-SamePath "$($run.Value)" $ExpectedRun)) ("HKLM Run RADAR-13: {0}, as documented: {1}" -f $(if ($run) { $run.Kind } else { 'absent' }), $(if ($run) { Test-SamePath "$($run.Value)" $ExpectedRun } else { $false })) $null
  $u = [ordered]@{}
  foreach ($n in @('DisplayName', 'DisplayVersion', 'Publisher', 'UninstallString', 'NoModify', 'NoRepair', 'EstimatedSize', 'InstallLocation', 'DisplayIcon')) { $v = Get-RegValue $UninstallKey $n; $u[$n] = $(if ($v) { $v.Value } else { $null }) }
  $uOk = ($u.DisplayName -eq 'RADAR-13') -and ($u.DisplayVersion -eq '0.1.0') -and ($u.Publisher -eq 'RADAR-13 contributors') -and (Test-SamePath "$($u.UninstallString)" ('"' + $InstSetup + '" uninstall')) -and ($u.NoModify -eq 1) -and ($u.NoRepair -eq 1) -and ([int]$u.EstimatedSize -gt 0) -and (Test-SamePath "$($u.InstallLocation)" $InstDir) -and (Test-SamePath "$($u.DisplayIcon)" ($InstHost + ',0'))
  Add-Check 'c.apps_and_features_entry' $uOk ("DisplayName {0}, version {1}, publisher {2}, NoModify {3}, NoRepair {4}, size {5} KiB; uninstall command, location and icon as documented" -f $u.DisplayName, $u.DisplayVersion, $u.Publisher, $u.NoModify, $u.NoRepair, $u.EstimatedSize) $null
  $emf = Get-RegValue $EventSourceKey 'EventMessageFile'
  $types = Get-RegValue $EventSourceKey 'TypesSupported'
  Add-Check 'c.event_source' ($emf -and ($emf.Kind -eq 'ExpandString') -and ($emf.Value -eq $ExpectedMessageFile) -and $types -and ($types.Value -eq 7)) ("EventMessageFile {0} as documented: {1}; TypesSupported {2}" -f $(if ($emf) { $emf.Kind } else { 'absent' }), $(if ($emf) { $emf.Value -eq $ExpectedMessageFile } else { $false }), $(if ($types) { $types.Value } else { 'absent' })) $null
  # bit 0x20: on, saved original in the installed data directory, journal record
  $kw = Get-NetshKeywords
  $saved = Read-SavedSetting $InstData
  $scan = Get-ScanStatus
  $rec = @(Get-Records $InstData @('"type":"system_setting_changed"')) | Select-Object -Last 1
  $recOk = $rec -and ("$($rec.body.setting)" -eq 'wfp.net_event_keywords') -and ("$($rec.body.before)" -eq '0x00000000') -and ("$($rec.body.after)" -eq '0x00000020')
  Add-Check 'c.bit_on_owned_by_the_installed_service' ($kw.PortScanOn -and $saved -and ($saved.original -eq '0x00000000') -and ($scan.saved_original -eq '0x00000000') -and $recOk) ("netsh keywords {0}; installed saved original {1}; ctl scan-events status: bit {2}, saved {3}; journal system_setting_changed {4} -> {5} at record {6} by an elevated client: {7}" -f $kw.Value, $(if ($saved) { $saved.original } else { 'absent' }), $scan.port_scan_bit, $scan.saved_original, $rec.body.before, $rec.body.after, $rec.seq, $rec.body.by.elevated) ([ordered]@{ scan_status = $scan })
  if ($kw.PortScanOn -and $saved) { Add-Change 'WFP net-event keyword bit 0x20 set by the installed service (install --scan-events on): 0x00000000 -> 0x00000020, original saved in %ProgramData%\RADAR-13\data' 'cleared by the test uninstall in G, set again in H' }
  # sources (informational here; phase H requires all working)
  $st2 = Get-Status
  $sources = @(@($st2.heartbeat.sources) | ForEach-Object { [ordered]@{ source = $_.source; state = $_.state; reason = $_.reason } })
  $notWorking = @($sources | Where-Object { $_.state -ne 'working' })
  Add-Check 'c.source_states_after_install' ($sources.Count -gt 0) ("{0} sources, {1} not working yet{2}" -f $sources.Count, $notWorking.Count, $(if ($notWorking.Count) { ': ' + (($notWorking | ForEach-Object { "$($_.source)=$($_.state)/$($_.reason)" }) -join ', ') } else { '' })) ([ordered]@{ sources = $sources }) -Info
  # checkpoint events: every 15 min, every 1000 records and at a clean stop; waited for up to -CheckpointWaitSec
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $ev = Wait-Until { @(Get-CheckpointEvents $installedAt) | Select-Object -First 1 } $CheckpointWaitSec 5000
  $script:Timings.checkpoint_wait_s = Get-Seconds $sw
  $cps = @(Get-Records $InstData @('"type":"checkpoint"'))
  if ($ev) {
    $okMsg = ($ev.Id -eq 1001) -and $ev.Message -and [regex]::IsMatch($ev.Message.Trim(), $CheckpointMessage)
    Add-Check 'c.checkpoint_event_readable' $okMsg ("event {0} after {1} s; message readable in the documented form: {2}; journal checkpoints {3}" -f $ev.Id, $script:Timings.checkpoint_wait_s, $okMsg, $cps.Count) $null
  } else {
    Add-Check 'c.checkpoint_event_within_wait' ($cps.Count -eq 0) ("no event of source RADAR-13 within {0} s; the journal has {1} checkpoint(s) (the service writes one every 15 min from its start, every 1000 records and at a clean stop; the readable message is checked at the clean stop in E)" -f $CheckpointWaitSec, $cps.Count) $null -Info
  }
  $v = Invoke-VerifyJournal
  Add-Check 'c.verify_journal_installed_event_log' (($v.exit -eq 0) -and $v.ok) ("exit {0}; ok {1}; chain intact {2}; anchored {3} (the anchor is exported at a clean stop); {4} records; witness {5} (confirms {6}, alarms {7}); journal checkpoints {8}, witnessed {9}" -f $v.exit, $v.ok, $v.chain_intact, $v.anchored, $v.records, $v.witness_verdict, $v.witness_confirms, $v.witness_alarms, $v.journal_checkpoints, $v.journal_checkpoints_witnessed) $v
  $u2 = Invoke-Tool $InstSvc @('verify-journal', '--data-dir', $InstData, '--event-log') 30
  Add-Check 'c.verify_journal_data_dir_with_event_log_is_a_usage_error' ($u2.Exit -eq 2) ("verify-journal --data-dir <installed data> --event-log: exit {0} (documented: --event-log only with --installed)" -f $u2.Exit) $null -Info
}

# ================================================================ D window host
function Invoke-PhaseD {
  if (-not (Get-SvcInfo)) { throw 'the service RADAR13 is not installed' }
  $old = Get-InstalledHost
  if ($old) {
    $m = Get-MainWindow $old.Id
    $exitMsg = [R13Inst]::RegisteredMessage('RADAR13.Exit.v1')
    $null = [R13Desk]::Post($m, $exitMsg, 0, 0)
    $gone = Wait-Until { if (-not (Get-Process -Id $old.Id -ErrorAction SilentlyContinue)) { $true } } 15 250
    Add-Check 'd.earlier_host_asked_to_exit' ([bool]$gone) 'a window host of an earlier run was asked to exit (RADAR13.Exit.v1)' $null -Info
    if ($gone) { Add-Change 'window host of an earlier run of phase D asked to exit (RADAR13.Exit.v1, as the uninstaller asks)' }
  }
  foreach ($f in @(Get-ChildItem $Shots -Filter 'D-*.png' -File -ErrorAction SilentlyContinue)) { Remove-Item $f.FullName -Force }
  $userDirBefore = Test-Path $UserDir
  $start = Start-HostUnelevated 'host-background' '--background --allow-capture'
  if (-not $start.Proc) { throw 'the window host did not start' }
  $hostId = $start.Proc.Id
  Set-Value 'host_pid' $hostId
  Set-Value 'host_args' '--background --allow-capture'
  Add-Change ("installed window host started non-elevated through {0} with --background --allow-capture" -f $start.Method) 'asked to exit by the test uninstall in G'
  $tf = Get-TokenFacts $hostId
  $parent = $(try { (Get-Process -Id $start.Proc.Parent -ErrorAction Stop).ProcessName } catch { 'ended' })
  Add-Check 'd.host_started_non_elevated' ($tf.Ok -and ($tf.Integrity -eq 'medium') -and -not $tf.Elevated -and $tf.SameUser) ("method: {0}; integrity {1} ({2}); elevated {3}; elevation type {4}; same account as the owner: {5}; parent {6}; session {7}" -f $start.Method, $tf.Integrity, $tf.Rid, $tf.Elevated, $tf.ElevationType, $tf.SameUser, $parent, $(if ($start.Proc.Session -eq [Diagnostics.Process]::GetCurrentProcess().SessionId) { 'the owner''s' } else { 'another' })) ([ordered]@{ method = $start.Method; why = 'the shell runs what it opens with the owner''s normal filtered token; no task or service is created'; integrity = $tf.Integrity; elevated = $tf.Elevated; elevation_type = $tf.ElevationType; parent = $parent; seconds = $start.Seconds })
  $script:Main = [IntPtr]::Zero
  $Main = Wait-Until { $h = Get-MainWindow $hostId; if ($h -ne [IntPtr]::Zero) { $h } } 20 200
  if (-not $Main) { throw 'the host has no main window' }
  $Main = [IntPtr]$Main
  Start-Sleep -Milliseconds 1500
  $tray = Wait-Until { $r = [R13Desk]::TrayRect($Main, 1); if ($r -eq 'found') { $r } } 10 250
  $trayUia = [R13Desk]::TrayUia('RADAR-13')
  Add-Check 'd.background_start_tray_icon_only' (($tray -eq 'found') -and -not [R13Desk]::IsWindowVisible($Main)) ("main window hidden: {0}; notification icon (Shell_NotifyIconGetRect, id 1): {1}; taskbar UI Automation: {2}" -f (-not [R13Desk]::IsWindowVisible($Main)), $(if ($tray) { 'found' } else { 'absent' }), $(if ($trayUia) { 'found' } else { 'not found (informational: new icons go to the overflow)' })) $null
  $second = Show-MainBySecondStart $Main
  Add-Check 'd.second_start_shows_the_window' ($second.Shown -and ($second.SecondExited -ne $false) -and (($null -eq $second.SecondExitCode) -or ($second.SecondExitCode -eq 0)) -and (@(Get-HostProcs | Where-Object { Test-SamePath $_.Path $InstHost }).Count -eq 1)) ("window shown after {0} s; second process seen {1}, exited {2}, exit code {3}; window hosts now {4}" -f $second.Seconds, $second.SecondSeen, $second.SecondExited, $second.SecondExitCode, @(Get-HostProcs | Where-Object { Test-SamePath $_.Path $InstHost }).Count) $null
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $page = Wait-Until { $s = Get-PageState $Main; if ($s.Connected -and $s.SourcesBlock) { $s } } 40 700
  $script:Timings.page_connected_s = Get-Seconds $sw
  if (-not $page) { $page = Get-PageState $Main }
  if ($page.Locale) { $script:T = $Ui[$page.Locale] }
  Add-Check 'd.page_connected_to_the_installed_service' ([bool]$page.Connected -and -not $page.DevTag -and -not $page.DevMark) ("locale {0}; connected {1} after {2} s; panel {3}; strip {4}; developer tag {5}, developer version mark {6}" -f $page.Locale, $page.Connected, $script:Timings.page_connected_s, $(if ($page.Panel) { $page.Panel } else { 'none' }), $(if ($page.Strip) { $page.Strip } else { 'none' }), $page.DevTag, $page.DevMark) $null
  if (-not $page.Connected) { $null = Save-Shot $Main 'D-not-connected'; throw 'the page did not connect' }
  $views = @('overview', 'apps', 'history', 'remote', 'health')
  $nav = New-Object System.Collections.ArrayList
  for ($i = 0; $i -lt $views.Count; $i++) { Test-Deadline; $null = $nav.Add((Open-View $Main $views[$i] ("D-{0:D2}-{1}" -f ($i + 1), $views[$i]))) }
  $healthCounts = Get-HealthCounts (@($nav | Where-Object { $_.view -eq 'health' })[0]).state
  $navOk = @($nav | Where-Object { -not ($_.invoke -eq 'ok' -and $_.title_reached -and $_.connected -and $_.capture_ok -and -not $_.developer_tag) }).Count -eq 0
  Add-Check 'd.five_views_captured' $navOk ("{0} of 5 views reached, connected, without the developer tag and captured; health: {1} of {2} sources working" -f @($nav | Where-Object { $_.invoke -eq 'ok' -and $_.title_reached -and $_.connected -and $_.capture_ok }).Count, $healthCounts.working, $healthCounts.total) ([ordered]@{ views = @($nav | ForEach-Object { Remove-State $_ }); health = $healthCounts })
  $hidden = Hide-Main $Main
  Add-Check 'd.close_hides_to_tray' ($hidden -and -not (Get-Process -Id $hostId -ErrorAction SilentlyContinue).HasExited -and ([R13Desk]::TrayRect($Main, 1) -eq 'found')) 'WM_CLOSE hid the window; the host and its icon stay' $null
  if (-not $userDirBefore -and (Test-Path $UserDir)) { Add-Change 'per-user folder %LOCALAPPDATA%\RADAR-13 (WebView2 profile, host settings) created by the window host' 'not removed by the uninstall (see G)' }
  # non-elevated clients: the control pipe refuses, the user pipe admits
  $probe = Invoke-Unelevated 'D-probe' ([ordered]@{
      user = ('"' + $InstSvc + '" ctl --installed status')
      control = ('"' + $InstSvc + '" ctl --installed scan-events status')
    }) 60
  $u = $probe.Results['user']; $c = $probe.Results['control']
  $uStatus = @($u.Lines | Where-Object { $_.type -eq 'status' }).Count -gt 0
  $cErr = @($c.Lines | Where-Object { $_.type -eq 'ctl_error' }) | Select-Object -First 1
  $cScan = @($c.Lines | Where-Object { $_.type -eq 'ctl_scan_events' }).Count -gt 0
  Add-Check 'd.non_elevated_client_pipes' ($probe.Done -and ($probe.Integrity -like 'Medium*') -and $probe.AdminsDenyOnly -and ($u.Exit -eq 0) -and $uStatus -and ($c.Exit -eq 1) -and -not $cScan) ("probe token: {0}, Administrators deny-only {1}; user pipe: exit {2}, status {3}; control pipe: exit {4}, refused {5}" -f $probe.Integrity, $probe.AdminsDenyOnly, $u.Exit, $uStatus, $c.Exit, (-not $cScan)) ([ordered]@{ control_error = $(if ($cErr) { Protect-Text "$($cErr.error)$($cErr.message)" } else { Protect-Text ("$($c.Err)".Trim()) }) })
}

# ================================================================ E prompt and persistent restriction
function Invoke-PhaseE {
  if (-not (Get-SvcInfo)) { throw 'the service RADAR13 is not installed' }
  $hostP = Get-InstalledHost
  if (-not $hostP) { throw 'no installed window host runs (phase D)' }
  $hostId = $hostP.Id
  $Main = Get-MainWindow $hostId
  if (-not (Test-Path $SimExe) -or ((Get-FileHash $SimExe).Hash -ne (Get-FileHash $SimFrom).Hash)) { Copy-Item -LiteralPath $SimFrom -Destination $SimExe -Force }
  foreach ($f in @(Get-ChildItem $Shots -Filter 'E-*.png' -File -ErrorAction SilentlyContinue)) { Remove-Item $f.FullName -Force }
  $watch = $null; $listener = $null; $ruleId = $null; $revoked = $false
  try {
    if ([R13Desk]::IsWindowVisible($Main)) { $null = Hide-Main $Main }
    $rulesBefore = @(Get-Rules | ForEach-Object { [long]$_.id })
    $wfp0 = Get-WfpState
    $watch = Start-Logged $InstSvc @('ctl', '--installed', 'watch', '--seconds', '240') 'E-watch'
    Start-Sleep -Milliseconds 1500
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $sim = Invoke-Tool $SimExe @('kbd-raw', '--hold-ms', '100', '--time-limit-ms', '10000') 30
    $prompt = Wait-Until { @(Get-LoggedLines $watch | Where-Object { $_.type -eq 'prompt' -and (Test-SamePath $_.prompt.app.path $SimExe) -and $_.prompt.capability -eq 'kbd.raw' } | ForEach-Object { $_.prompt }) | Select-Object -Last 1 } 20 300
    $script:Timings.prompt_s = Get-Seconds $sw
    if (-not $prompt) { throw "no prompt about the simulator's raw keyboard input (simulator exit $($sim.Exit)); the installed service may not see Win32k events from session 0" }
    $seq = [long]$prompt.seq
    $offers = @($prompt.offers)
    $netIndex = -1; for ($i = 0; $i -lt $offers.Count; $i++) { if ($offers[$i].capability -eq 'net' -and $offers[$i].decision -eq 'deny') { $netIndex = $i; break } }
    Add-Check 'e.prompt_with_network_restriction_offer' ($netIndex -ge 0) ("record {0}, {1} prompt about kbd.raw after {2} s; {3} offers, network restriction at {4}; withheld {5}" -f $seq, $prompt.timing, $script:Timings.prompt_s, $offers.Count, $netIndex, @(@($prompt.withheld) | Where-Object { $_ }).Count) ([ordered]@{
        offers = @($offers | ForEach-Object { [ordered]@{ capability = $_.capability; decision = $_.decision; term = $_.term.type } }); withheld = @(@($prompt.withheld) | Where-Object { $_ } | ForEach-Object { [ordered]@{ capability = $_.capability; decision = $_.decision; reason = $_.reason } }); scope = $prompt.scope
      })
    $Popup = Wait-Until { Get-VisiblePopup $hostId } 15 200
    if (-not $Popup) { throw 'no prompt window' }
    $Popup = [IntPtr]$Popup
    $recordText = $T.Record.Replace('{seq}', "$seq")
    $script:reorders = [ordered]@{ peek = 0; more = 0 }
    $front = Wait-Until {
      $s = Get-PageState $Popup
      $card = @($s.Rows | Where-Object { $_.Class -match '^pcard(\s|$)' -and $_.Class -notmatch 'pcard--peek' }) | Select-Object -First 1
      if ($s.Names.Contains($recordText) -or ($card -and $card.Name -and $card.Name.IndexOf('r13-sim', [StringComparison]::OrdinalIgnoreCase) -ge 0)) { return $s }
      if ($card -and ($script:reorders.peek + $script:reorders.more) -lt 12) {
        if ([R13Desk]::Invoke($Popup, 'Button', 'r13-sim', $true, 'pcard__peek') -eq 'ok') { $script:reorders.peek++ }
        elseif ([R13Desk]::Invoke($Popup, 'Button', '', $true, 'pcard__more') -eq 'ok') { $script:reorders.more++ }
      }
      $null
    } 20 600
    Add-Check 'e.popup_front_card_is_the_simulator' ([bool]$front) ("popup shown; the simulator's card in front (record {0}); reordered peek {1}x, +N {2}x" -f $seq, $script:reorders.peek, $script:reorders.more) $null
    if (-not $front) { $null = Save-Shot $Popup 'E-popup-not-found'; throw 'the simulator card is not in front' }
    Start-Sleep -Milliseconds 1200
    $null = Save-Shot $Popup 'E-popup-prompt'
    $warn = @($front.Rows | Where-Object { $_.Type -eq 'Button' -and $_.Name -and $_.Name.StartsWith($T.WarnAlways) }).Count -gt 0
    $swDecide = [Diagnostics.Stopwatch]::StartNew()
    $tries = New-Object 'System.Collections.Generic.List[string]'
    $inv = $null
    for ($try = 1; $try -le 4; $try++) {
      if ($try -gt 1) {
        Start-Sleep -Milliseconds 500
        $ps = Get-PageState $Popup
        $resultShown = @($ps.Rows | Where-Object { $_.Name -and ([regex]::IsMatch($_.Name, $T.AcceptedScope) -or [regex]::IsMatch($_.Name, $T.Accepted)) }).Count -gt 0
        $frontCard = @($ps.Rows | Where-Object { $_.Class -match '^pcard(\s|$)' -and $_.Class -notmatch 'pcard--peek' }) | Select-Object -First 1
        $simFront = $ps.Names.Contains($recordText) -or ($frontCard -and $frontCard.Name -and $frontCard.Name.IndexOf('r13-sim', [StringComparison]::OrdinalIgnoreCase) -ge 0)
        if ($resultShown -or -not $simFront) { break }
      }
      $inv = [R13Desk]::Invoke($Popup, 'Button', $T.RestrictNet, $true, 'btn')
      $tries.Add($inv)
      if ($inv -eq 'ok') { break }
    }
    $script:acceptedScope = $null
    $accepted = Wait-Until {
      $s = Get-PageState $Popup
      foreach ($row in @($s.Rows)) {
        if (-not $row.Name) { continue }
        $m = [regex]::Match($row.Name, $T.AcceptedScope)
        if ($m.Success) { $script:acceptedScope = $m.Groups[2].Value; return [long]$m.Groups[1].Value }
        $m = [regex]::Match($row.Name, $T.Accepted)
        if ($m.Success) { $script:acceptedScope = $null; return [long]$m.Groups[1].Value }
      }
    } 10 250
    $script:Timings.decision_result_s = Get-Seconds $swDecide
    if ($accepted) { $ruleId = $accepted; Set-Value 'rule_id' $ruleId; $null = Save-Shot $Popup 'E-popup-accepted' }
    $scopeShown = $(if ($null -eq $script:acceptedScope) { 'not shown' } elseif ($script:acceptedScope -eq $T.ScopeUser) { 'user' } elseif ($script:acceptedScope -eq $T.ScopeMachine) { 'machine' } else { 'other' })
    Add-Check 'e.restriction_answered_in_the_popup' (($inv -eq 'ok') -and [bool]$accepted -and ($scopeShown -eq 'user')) ("Invoke on the network-restriction offer: {0}; the card says rule {1} was created after {2} s, scope {3}; 'always warn' label instead: {4}" -f ($tries -join ', then '), $accepted, $script:Timings.decision_result_s, $scopeShown, $warn) $null
    if (-not $accepted) { throw 'no decision result in the popup' }
    Add-Change 'network restriction rule (user scope) for the test simulator copy under target\w6\sim: persistent WFP filter of the Installed key' 'revoked in the same phase'
    $rule = @(Get-Rules | Where-Object { [long]$_.id -eq $ruleId }) | Select-Object -First 1
    $ruleScope = $(if ($rule) { if ($rule.PSObject.Properties.Name -contains 'scope' -and $rule.scope) { "$($rule.scope)" } else { 'machine' } } else { $null })
    $newRules = @(Get-Rules | Where-Object { $rulesBefore -notcontains [long]$_.id })
    Add-Check 'e.rule_user_scope_for_the_simulator' ($rule -and (Test-SamePath $rule.subject.app $SimExe) -and ($rule.capability -eq 'net') -and ($rule.decision -eq 'deny') -and ($ruleScope -eq 'user') -and ($rule.created_by.elevated -eq $false) -and ($newRules.Count -eq 1)) ("rule {0}: {1} {2} {3}, scope {4}, created by a non-elevated client: {5}; subject is the simulator: {6}; new rules {7}" -f $ruleId, $rule.capability, $rule.decision, $rule.term.type, $ruleScope, ($rule.created_by.elevated -eq $false), $(if ($rule) { Test-SamePath $rule.subject.app $SimExe } else { $false }), $newRules.Count) $null
    $blockSet = Wait-Until { @(Get-ServiceLog | Where-Object { $_.event -eq 'wfp_block_set' -and [int]$_.blocked_apps -ge 1 }) | Select-Object -Last 1 } 10 500
    $wfp1 = Wait-Until { $w = Get-WfpState; if ($w.Keys.Installed.filters -gt 0) { $w } } 10 1000
    if (-not $wfp1) { $wfp1 = Get-WfpState }
    $simFilters = @($wfp1.InstalledFilters | Where-Object { $_.app_condition_is_the_simulator })
    $filtersOk = ($simFilters.Count -gt 0) -and (@($simFilters | Where-Object { -not ($_.persistent -and $_.user_condition -and $_.user_condition_names_this_account) }).Count -eq 0)
    Add-Check 'e.persistent_filter_with_user_condition' $filtersOk ("Installed key: {0} filter(s) for the simulator, persistent {1}, with the user condition naming this account {2}; actions {3}; wfp_block_set: for accounts {4}, blocked apps {5}, set {6}" -f $simFilters.Count, @($simFilters | Where-Object { $_.persistent }).Count, @($simFilters | Where-Object { $_.user_condition_names_this_account }).Count, ((@($simFilters | ForEach-Object { $_.action }) | Select-Object -Unique) -join '/'), $blockSet.for_accounts, $blockSet.blocked_apps, $blockSet.set) ([ordered]@{ wfp_before = $wfp0.Keys; wfp_after = $wfp1.Keys; filters = $simFilters })
    # the simulator's loopback connect
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
    function Test-SimConnect {
      $r = Invoke-Tool $SimExe @('net-connect', '--port', "$port", '--timeout-ms', '2000') 30
      $rep = $null; try { $rep = $r.Out | ConvertFrom-Json } catch {}
      $step = @($rep.steps | Where-Object { $_.api -eq 'connect' }) | Select-Object -First 1
      Start-Sleep -Milliseconds 300
      $reached = $listener.Pending()
      if ($reached) { $c = $listener.AcceptTcpClient(); $c.Close() }
      [ordered]@{ ok = $(if ($step) { $step.ok } else { $null }); last_error = $(if ($step) { $step.last_error } else { $null }); reached_listener = $reached; sim_exit = $r.Exit }
    }
    $c1 = Test-SimConnect
    Add-Check 'e.simulator_connect_refused' (($c1.ok -eq $false) -and -not $c1.reached_listener) ("loopback connect: ok {0}, error {1}, reached the listener {2}" -f $c1.ok, $c1.last_error, $c1.reached_listener) $c1
    # the service stopped: the persistent filter stays (fail-closed); the clean stop writes the closing checkpoint
    $stopAt = Get-Date
    $swStop = [Diagnostics.Stopwatch]::StartNew()
    $null = & sc.exe stop $ServiceName
    $stopped = Wait-ServiceState 'Stopped' 90
    $script:Timings.sc_stop_s = Get-Seconds $swStop
    if ($stopped) { Add-Change 'service RADAR13 stopped (sc stop) to test fail-closed' 'started again with sc start in the same phase' }
    Add-Check 'e.sc_stop' ([bool]$stopped) "stopped after $($script:Timings.sc_stop_s) s" $null
    $wfpStopped = Get-WfpState
    $c2 = Test-SimConnect
    Add-Check 'e.still_refused_while_the_service_is_stopped' (($c2.ok -eq $false) -and -not $c2.reached_listener -and ($wfpStopped.Keys.Installed.filters -gt 0)) ("service stopped: Installed filters {0}; loopback connect ok {1}, error {2}, reached the listener {3}" -f $wfpStopped.Keys.Installed.filters, $c2.ok, $c2.last_error, $c2.reached_listener) $c2
    $cpEv = Wait-Until { @(Get-CheckpointEvents $stopAt.AddSeconds(-2)) | Select-Object -First 1 } 15 1000
    $cpOk = $cpEv -and ($cpEv.Id -eq 1001) -and $cpEv.Message -and [regex]::IsMatch($cpEv.Message.Trim(), $CheckpointMessage)
    $lastCp = @(Get-Records $InstData @('"type":"checkpoint"')) | Select-Object -Last 1
    $sameSeq = $cpOk -and $lastCp -and ([regex]::Match($cpEv.Message.Trim(), $CheckpointMessage).Groups[1].Value -eq "$($lastCp.seq)")
    Add-Check 'e.closing_checkpoint_event_readable' ([bool]$cpOk) ("event {0} of source RADAR-13 at the clean stop; message in the documented form: {1}; names the journal's last checkpoint record: {2}" -f $(if ($cpEv) { $cpEv.Id } else { 'none' }), [bool]$cpOk, [bool]$sameSeq) $null
    $lastStop = @(Get-Records $InstData @('"type":"service_stop"')) | Select-Object -Last 1
    Add-Check 'e.journal_service_stop_reason' ("$($lastStop.body.reason)" -eq 'service.stop_scm') ("journal ServiceStop reason {0}" -f $lastStop.body.reason) $null -Info
    # started again: the stored filters are what the service expects (no drift), the window reconnects
    $swStart = [Diagnostics.Stopwatch]::StartNew()
    $null = & sc.exe start $ServiceName
    $st = Wait-ServiceAnswers 150
    $script:Timings.sc_start_s = Get-Seconds $swStart
    if ($st) { Add-Change 'service RADAR13 started (sc start)' }
    $svcNow = Get-SvcInfo
    if ($svcNow) { Set-Value 'service_pid' $svcNow.ProcessId }
    $set2 = Wait-Until { @(Get-ServiceLog | Where-Object { $_.event -eq 'wfp_block_set' }) | Select-Object -Last 1 } 20 500
    $drift = @(Get-ServiceLog | Where-Object { $_.event -eq 'wfp_store_drift' })
    Add-Check 'e.sc_start_no_store_drift' ([bool]$st -and [bool]$set2 -and ($drift.Count -eq 0)) ("answers after {0} s; first wfp_block_set: added {1}, removed {2}, repaired {3}, blocked apps {4}; wfp_store_drift events {5}" -f $script:Timings.sc_start_s, @($set2.added).Count, @($set2.removed).Count, @($set2.repaired).Count, $set2.blocked_apps, $drift.Count) ([ordered]@{ drift = @($drift | ForEach-Object { [ordered]@{ missing = $_.missing_filters; extra = $_.extra_filters; baseline = $_.baseline } }) })
    $Main = Get-MainWindow $hostId
    $shown = Show-MainBySecondStart $Main
    $page = Wait-Until { $s = Get-PageState $Main; if ($s.Connected) { $s } } 45 700
    if ($page) { $null = Save-Shot $Main 'E-after-restart-overview' }
    Add-Check 'e.window_reconnected_after_restart' ([bool]$page) ("window shown {0}; connected again: {1}" -f $shown.Shown, [bool]$page) $null
    $null = Hide-Main $Main
    $c3 = Test-SimConnect
    Add-Check 'e.still_refused_after_restart' (($c3.ok -eq $false) -and -not $c3.reached_listener) ("loopback connect ok {0}, error {1}" -f $c3.ok, $c3.last_error) $c3 -Info
    # revoke: the filter goes, the simulator connects
    $rv = Invoke-Ctl @('revoke', '--rule', "$ruleId") 20
    $d = @($rv.Lines | Where-Object { $_.type -eq 'decision_result' }) | Select-Object -Last 1
    $revoked = ($rv.Exit -eq 0) -and $d -and -not $d.error
    if ($revoked) { Add-Change 'network restriction rule for the simulator revoked (ctl revoke): its persistent WFP filter removed' }
    $wfp2 = Wait-Until { $w = Get-WfpState; if ($w.Keys.Installed.filters -eq 0) { $w } } 15 1000
    if (-not $wfp2) { $wfp2 = Get-WfpState }
    $c4 = Test-SimConnect
    Add-Check 'e.revoked_filter_gone_simulator_connects' ($revoked -and ($wfp2.Keys.Installed.filters -eq 0) -and ($c4.ok -eq $true) -and $c4.reached_listener) ("ctl revoke --rule {0}: {1}; Installed filters {2}; loopback connect ok {3}, reached the listener {4}" -f $ruleId, $(if ($revoked) { 'ok' } else { 'failed' }), $wfp2.Keys.Installed.filters, $c4.ok, $c4.reached_listener) ([ordered]@{ wfp_after = $wfp2.Keys })
    $v = Invoke-VerifyJournal
    Add-Check 'e.verify_journal_anchored_and_witnessed' (($v.exit -eq 0) -and $v.ok -and $v.anchored -and ($v.witness_confirms -eq $true) -and ($v.witness_alarms -ne $true)) ("exit {0}; ok {1}; anchored {2} (anchor exported at the clean stop); witness {3} (confirms {4}, alarms {5}); journal checkpoints {6}, witnessed {7}" -f $v.exit, $v.ok, $v.anchored, $v.witness_verdict, $v.witness_confirms, $v.witness_alarms, $v.journal_checkpoints, $v.journal_checkpoints_witnessed) $v
  } finally {
    if ($listener) { try { $listener.Stop() } catch {} }
    if ($watch -and -not $watch.Proc.HasExited) { try { $watch.Proc.Kill() } catch {} }
    if ($ruleId -and -not $revoked) {
      try {
        if (-not (Get-SvcInfo) -or (Get-SvcInfo).State -ne 'Running') { $null = & sc.exe start $ServiceName; $null = Wait-ServiceAnswers 150 }
        $rv = Invoke-Ctl @('revoke', '--rule', "$ruleId") 20
        if ($rv.Exit -eq 0) { Add-Change 'network restriction rule for the simulator revoked by the cleanup of phase E' }
      } catch {}
    }
  }
}

# ================================================================ F crash recovery
function Invoke-PhaseF {
  $svc = Get-SvcInfo
  if (-not $svc -or $svc.State -ne 'Running') { throw 'the service RADAR13 does not run' }
  $hostP = Get-InstalledHost
  if (-not $hostP) { throw 'no installed window host runs (phase D)' }
  foreach ($f in @(Get-ChildItem $Shots -Filter 'F-*.png' -File -ErrorAction SilentlyContinue)) { Remove-Item $f.FullName -Force }
  $oldId = $svc.ProcessId
  $etwOld = @(Get-EtwSessions | Where-Object { $_ -match "-$oldId$" })
  $startsBefore = @(Get-Records $InstData @('"type":"service_start"')).Count
  $null = & taskkill.exe /F /PID $oldId
  $killedAt = Get-Date
  Add-Change 'service process of RADAR13 killed (taskkill /F) to test crash recovery' 'restarted by the service control manager'
  $new = Wait-Until { $s = Get-SvcInfo; if ($s -and $s.State -eq 'Running' -and $s.ProcessId -ne 0 -and $s.ProcessId -ne $oldId) { $s } } 120 250
  if (-not $new) { throw 'the service control manager did not restart the service within 120 s' }
  Set-Value 'service_pid' $new.ProcessId
  $created = (Get-CimInstance Win32_Process -Filter "ProcessId=$($new.ProcessId)").CreationDate
  $script:Timings.restart_after_kill_s = [math]::Round(($created - $killedAt).TotalSeconds, 1)
  $st = Wait-ServiceAnswers 90
  $script:Timings.answers_after_kill_s = [math]::Round(((Get-Date) - $killedAt).TotalSeconds, 1)
  Add-Check 'f.scm_restarted_the_service' ([bool]$st -and ($script:Timings.restart_after_kill_s -ge 4) -and ($script:Timings.restart_after_kill_s -le 20)) ("new service process {0} s after the kill (documented first restart delay 5 s); the pipe answers after {1} s" -f $script:Timings.restart_after_kill_s, $script:Timings.answers_after_kill_s) $null
  $start = Wait-Until { $r = @(Get-Records $InstData @('"type":"service_start"')); if ($r.Count -gt $startsBefore) { $r[$r.Count - 1] } } 20 500
  Add-Check 'f.journal_names_the_unclean_stop' ($start -and ($start.body.previous_run_closed_cleanly -eq $false) -and ("$($start.body.reason)" -eq 'service.unclean_stop')) ("ServiceStart at record {0}: previous run closed cleanly {1}, reason {2}, gap from {3}" -f $start.seq, $start.body.previous_run_closed_cleanly, $start.body.reason, $(if ($start.body.gap_from_utc_ms) { 'set' } else { 'none' })) $null
  $etwLeft = @(Get-EtwSessions | Where-Object { $_ -match "-$oldId$" })
  $etwNew = @(Get-EtwSessions | Where-Object { $_ -match "-$($new.ProcessId)$" })
  Add-Check 'f.etw_sessions_of_the_killed_process_cleaned' (($etwLeft.Count -eq 0) -and ($etwNew.Count -gt 0)) ("sessions of the killed process before {0}, after {1}; of the new process {2}" -f $etwOld.Count, $etwLeft.Count, $etwNew.Count) $null
  $act = @((Invoke-Ctl @('activity', '--minutes', '15') 30).Lines | Where-Object { $_.type -eq 'activity' }) | Select-Object -First 1
  $down = @(@($act.downtime) | Where-Object { $_ -and $_.clean -eq $false })
  $last = $down | Select-Object -Last 1
  $span = $(if ($last) { [math]::Round(($last.to_utc_ms - $last.from_utc_ms) / 1000.0, 1) } else { $null })
  Add-Check 'f.activity_reports_the_unclean_downtime' ($last -and ("$($last.reason)" -eq 'service.unclean_stop')) ("downtime entries {0}, unclean {1}; last unclean: {2} s, reason {3}" -f @(@($act.downtime) | Where-Object { $_ }).Count, $down.Count, $span, $last.reason) ([ordered]@{ downtime = @(@($act.downtime) | Where-Object { $_ } | ForEach-Object { [ordered]@{ seconds = [math]::Round(($_.to_utc_ms - $_.from_utc_ms) / 1000.0, 1); clean = $_.clean; reason = $_.reason } }) })
  $Main = Get-MainWindow $hostP.Id
  $shown = Show-MainBySecondStart $Main
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $page = Wait-Until { $s = Get-PageState $Main; if ($s.Connected -and $s.SourcesBlock) { $s } } 60 700
  $script:Timings.window_reconnected_s = Get-Seconds $sw
  Add-Check 'f.window_reconnected' ([bool]$page) ("window shown {0}; connected {1} ({2} s after it was shown)" -f $shown.Shown, [bool]$page, $script:Timings.window_reconnected_s) $null
  if ($page -and $page.Locale) { $script:T = $Ui[$page.Locale] }
  Start-Sleep -Seconds 3
  $parts = @()
  foreach ($view in @('overview', 'health')) { Test-Deadline; $parts += , (Save-LowerParts $Main $view 'F' 4) }
  Add-Check 'f.coverage_views_captured' (@($parts | Where-Object { -not ($_.top_captured -and $_.connected) }).Count -eq 0) ((@($parts) | ForEach-Object { "$($_.view): top + $($_.shots_ok) of $($_.shots) lower picture(s)" }) -join '; ') ([ordered]@{ views = @($parts); look = 'the gap of the kill must show as an unclean downtime (red hatch) in the charts of the last hour' })
  $null = Hide-Main $Main
}

# ================================================================ G test uninstall
function Invoke-PhaseG {
  if (-not (Test-Path $InstSetup)) { throw 'no installed radar13-setup.exe' }
  $hostP = Get-InstalledHost
  $hostProc = $null; $webview = @()
  if ($hostP) { $hostProc = Get-Process -Id $hostP.Id; $null = $hostProc.Handle; $webview = @(Get-ProcessTree $hostP.Id) }
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $r = Invoke-Tool $InstSetup @('uninstall', '--remove-data') 480
  $script:Timings.uninstall_s = Get-Seconds $sw
  [IO.File]::WriteAllText((Join-Path $Work 'G-uninstall.out'), ($r.Out + "`n--- stderr`n" + $r.Err), $Utf8)
  $result = $(if ($r.Out -match '(?m)^Result:\s*(.+?)\s*$') { $Matches[1] } else { $null })
  $reboot = 0
  $m = [regex]::Match($r.Out, '(?m)^\s*(\d+) item\(s\) in use are deleted at the next restart')
  if ($m.Success) { $reboot = [int]$m.Groups[1].Value }
  $kept = @([regex]::Matches($r.Out, '(?m)^\s*kept:')).Count
  Add-Change ("test uninstall (installed radar13-setup.exe uninstall --remove-data): exit {0}; {1} item(s) deleted at the next restart" -f $r.Exit, $reboot) 'installed again in H'
  Add-Check 'g.uninstall_done' (($r.Exit -eq 0) -or ($r.Exit -eq 3)) ("exit {0} after {1} s; {2}; items deleted at the next restart {3}; kept lines {4}" -f $r.Exit, $script:Timings.uninstall_s, $result, $reboot, $kept) ([ordered]@{ exit = $r.Exit; result = $result; reboot_items = $reboot })
  $svcGone = -not (Get-SvcInfo)
  Add-Check 'g.service_gone' $svcGone ("service RADAR13 {0}" -f $(if ($svcGone) { 'removed' } else { 'still present' })) $null
  $hostExited = $null; $hostCode = $null
  if ($hostProc) { $hostExited = $hostProc.WaitForExit(15000); if ($hostExited) { $hostCode = $hostProc.ExitCode } }
  $wvLeft = @(Wait-Until { $a = @(Get-AliveIds $webview); if ($a.Count -eq 0) { 'none' } } 15 500)
  Add-Check 'g.window_host_asked_to_exit_and_gone' (($null -eq $hostProc) -or ($hostExited -and ($hostCode -eq 0) -and ($wvLeft -contains 'none'))) ("host exited {0} with code {1}; its WebView2 processes alive {2}" -f $hostExited, $hostCode, @(Get-AliveIds $webview).Count) $null
  $kw = Get-NetshKeywords
  Add-Check 'g.bit_restored_to_0_by_provenance' (-not $kw.PortScanOn) ("netsh keywords {0}" -f $kw.Value) $null
  if (-not $kw.PortScanOn) { Add-Change 'WFP net-event keyword bit 0x20 cleared by the installed service at uninstall (provenance): 0x00000020 -> 0x00000000' 'set again in H' }
  $w = Get-WfpState
  Add-Check 'g.installed_wfp_objects_0' (($w.Keys.Installed.providers + $w.Keys.Installed.sublayers + $w.Keys.Installed.filters) -eq 0) (Get-WfpCountsText $w) $w.Keys
  $reg = [ordered]@{ run_value = ($null -ne (Get-RegValue $RunKey 'RADAR-13')); uninstall_entry = (Test-RegKey $UninstallKey); event_source = (Test-RegKey $EventSourceKey); service_key = (Test-RegKey $ServiceKey) }
  Add-Check 'g.registry_entries_gone' (-not ($reg.Values -contains $true)) ("Run value {0}, Apps & Features entry {1}, event source {2}, service key {3} (true = still present)" -f $reg.run_value, $reg.uninstall_entry, $reg.event_source, $reg.service_key) $reg
  $prog = Test-Path $InstDir; $data = Test-Path $DataRoot
  $siblings = @(Get-ChildItem -LiteralPath $env:ProgramFiles -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'RADAR-13?*' }).Count
  Add-Check 'g.folders_gone_or_deleted_at_restart' (((-not $prog) -or ($reboot -gt 0)) -and (-not $data) -and (($siblings -eq 0) -or ($reboot -gt 0))) ("program folder {0}; data folder {1}; tombstone folders {2}; reported for the next restart {3}" -f $(if ($prog) { 'present' } else { 'gone' }), $(if ($data) { 'present' } else { 'gone' }), $siblings, $reboot) $null
  $post = Get-Snapshot
  Save-Json $SnapPost $post
  $pre = Read-Snapshot $SnapPre
  $postRead = Read-Snapshot $SnapPost
  if (-not $pre) { Add-Check 'g.snapshot_diff' $false 'no pre-snapshot (phase A)' $null; return }
  $diffs = @(Compare-Snapshots $pre $postRead $reboot)
  Save-Json (Join-Path $W6 'snap-diff-uninstall.json') $diffs
  $bad = @($diffs | Where-Object { -not $_.allowed })
  Add-Check 'g.snapshot_diff_only_allowed_differences' ($bad.Count -eq 0) ("{0} difference(s), {1} not allowed{2}" -f $diffs.Count, $bad.Count, $(if ($bad.Count) { ': ' + (($bad | ForEach-Object { $_.section }) -join ', ') } else { '' })) ([ordered]@{ differences = @($diffs | ForEach-Object { [ordered]@{ section = $_.section; allowed = $_.allowed; why = $_.why } }) })
}

# ================================================================ H final install
function Invoke-PhaseH {
  if (Get-SvcInfo) { throw 'the service RADAR13 exists: run G first' }
  foreach ($f in @(Get-ChildItem $Shots -Filter 'H-*.png' -File -ErrorAction SilentlyContinue)) { Remove-Item $f.FullName -Force }
  $sw =[Diagnostics.Stopwatch]::StartNew()
  $r = Invoke-Tool $PkgSetup @('install', '--scan-events', 'on') 480
  $script:Timings.install_s = Get-Seconds $sw
  [IO.File]::WriteAllText((Join-Path $Work 'H-install.out'), ($r.Out + "`n--- stderr`n" + $r.Err), $Utf8)
  $result = $(if ($r.Out -match '(?m)^Result:\s*(.+?)\s*$') { $Matches[1] } else { $null })
  if ($r.Exit -eq 0 -or $r.Exit -eq 3) { Add-Change 'RADAR-13 0.1.0 installed again (final, package radar13-setup install --scan-events on): service, folders, event source, Run value, Apps & Features entry' 'left installed and running' }
  Add-Check 'h.install_done' ($r.Exit -eq 0) ("exit {0} after {1} s; {2}" -f $r.Exit, $script:Timings.install_s, $result) $null
  if ($r.Exit -ne 0 -and $r.Exit -ne 3) { throw "the install failed with exit $($r.Exit)" }
  $svc = Wait-ServiceState 'Running' 60
  $st = Wait-ServiceAnswers 60
  if ($svc) { Set-Value 'service_pid' $svc.ProcessId }
  $cfg = Get-ServiceConfig
  Add-Check 'h.service_running' ([bool]$svc -and [bool]$st -and ($cfg.start_type -match 'DELAYED')) ("state {0}; start {1}; pipe answers {2}" -f $(if ($svc) { $svc.State } else { 'not running' }), $cfg.start_type, [bool]$st) $null
  $kw = Get-NetshKeywords
  $saved = Read-SavedSetting $InstData
  $scan = Get-ScanStatus
  $rec = @(Get-Records $InstData @('"type":"system_setting_changed"')) | Select-Object -Last 1
  if ($kw.PortScanOn -and $saved) { Add-Change 'WFP net-event keyword bit 0x20 set by the installed service (final install): 0x00000000 -> 0x00000020, original saved in %ProgramData%\RADAR-13\data' 'left on, owned by the installed service' }
  Add-Check 'h.bit_on_owned_by_the_installed_service' ($kw.PortScanOn -and $saved -and ($saved.original -eq '0x00000000') -and ($scan.saved_original -eq '0x00000000') -and $rec -and ("$($rec.body.after)" -eq '0x00000020') -and -not (Read-SavedSetting $DevData)) ("netsh keywords {0}; installed saved original {1}; journal {2} -> {3}; developer saved original {4}" -f $kw.Value, $(if ($saved) { $saved.original } else { 'absent' }), $rec.body.before, $rec.body.after, $(if (Read-SavedSetting $DevData) { 'present' } else { 'absent' })) $scan
  # the window host as the Run value starts it
  $old = Get-InstalledHost
  if ($old) { throw 'a window host already runs' }
  $start = Start-HostUnelevated 'host-run-value' '--background'
  if (-not $start.Proc) { throw 'the window host did not start' }
  $hostId = $start.Proc.Id
  Set-Value 'host_pid' $hostId
  Set-Value 'host_args' '--background'
  Add-Change ("installed window host started non-elevated through {0} with --background (as the Run value), left in the notification area" -f $start.Method) 'left running'
  $tf = Get-TokenFacts $hostId
  $Main = Wait-Until { $h = Get-MainWindow $hostId; if ($h -ne [IntPtr]::Zero) { $h } } 20 200
  if (-not $Main) { throw 'the host has no main window' }
  $Main = [IntPtr]$Main
  Start-Sleep -Milliseconds 1500
  $tray = Wait-Until { $x = [R13Desk]::TrayRect($Main, 1); if ($x -eq 'found') { $x } } 10 250
  Add-Check 'h.host_non_elevated_in_tray' ($tf.Ok -and ($tf.Integrity -eq 'medium') -and -not $tf.Elevated -and $tf.SameUser -and ($tray -eq 'found') -and -not [R13Desk]::IsWindowVisible($Main)) ("method {0}; integrity {1}, elevated {2}, elevation type {3}; icon {4}; main window hidden {5}" -f $start.Method, $tf.Integrity, $tf.Elevated, $tf.ElevationType, $(if ($tray) { 'found' } else { 'absent' }), (-not [R13Desk]::IsWindowVisible($Main))) $null
  # every source working: ctl status and view 05
  $swSrc = [Diagnostics.Stopwatch]::StartNew()
  $script:lastStatus = $null
  $allWorking = Wait-Until { $s = Get-Status; $script:lastStatus = $s; $src = @($s.heartbeat.sources); if ($src.Count -gt 0 -and @($src | Where-Object { $_.state -ne 'working' }).Count -eq 0) { $s } } 120 2000
  $script:Timings.all_sources_working_s = Get-Seconds $swSrc
  $sources = @(@($script:lastStatus.heartbeat.sources) | ForEach-Object { [ordered]@{ source = $_.source; state = $_.state; reason = $_.reason } })
  $notWorking = @($sources | Where-Object { $_.state -ne 'working' })
  Add-Check 'h.every_source_working_ctl_status' ([bool]$allWorking) ("{0} sources, {1} not working{2} ({3} s)" -f $sources.Count, $notWorking.Count, $(if ($notWorking.Count) { ': ' + (($notWorking | ForEach-Object { "$($_.source)=$($_.state)/$($_.reason)" }) -join ', ') } else { '' }), $script:Timings.all_sources_working_s) ([ordered]@{ sources = $sources })
  $shown = Show-MainBySecondStart $Main
  $page = Wait-Until { $s = Get-PageState $Main; if ($s.Connected) { $s } } 45 700
  if ($page -and $page.Locale) { $script:T = $Ui[$page.Locale] }
  $hv = Open-View $Main 'health' 'H-05-health-capture-excluded' 3000
  $hc = Get-HealthCounts $hv.state
  Add-Check 'h.view_05_every_source_works' ($shown.Shown -and $hv.connected -and $hc.every_source_works_text -and ($hc.working -eq $hc.total) -and ($hc.total -gt 0) -and -not $hv.developer_tag) ("window shown by a second start {0}; view 05 (UI Automation): {1} of {2} working; 'every source works' text {3}; developer tag {4}" -f $shown.Shown, $hc.working, $hc.total, $hc.every_source_works_text, $hv.developer_tag) $hc
  Add-Check 'h.window_excluded_from_capture' $true ("PrintWindow of the product window without --allow-capture: {0} (expected blank: WDA_EXCLUDEFROMCAPTURE)" -f $hv.capture) $null -Info
  $null = Open-View $Main 'overview' $null 500
  $hidden = Hide-Main $Main
  Add-Check 'h.window_back_in_tray' $hidden 'the window was hidden again (WM_CLOSE): the host stays in the notification area' $null
  # nothing else of RADAR-13
  $w = Get-WfpState
  $svcId = (Get-SvcInfo).ProcessId
  $etw = @(Get-EtwSessions)
  $foreignEtw = @($etw | Where-Object { $_ -notmatch "-$svcId$" })
  $others = @(Get-OurProcesses | Where-Object { -not ((($_.ProcessName -eq 'radar13-service') -and ($_.Id -eq $svcId)) -or (($_.ProcessName -eq 'radar13') -and ($_.Id -eq $hostId))) })
  $nothing = ($w.Keys.Dev.providers + $w.Keys.Dev.sublayers + $w.Keys.Dev.filters + $w.Keys.Lab.providers + $w.Keys.Lab.sublayers + $w.Keys.Lab.filters -eq 0) -and (@(Get-DevServiceProcs).Count -eq 0) -and ($foreignEtw.Count -eq 0) -and ($others.Count -eq 0) -and (@(Get-RadarPipes | Where-Object { $_ -like 'radar13-dev*' }).Count -eq 0)
  Add-Check 'h.nothing_else_of_radar13' $nothing ("WFP {0}; developer service processes {1}; ETW sessions {2}, of another process {3}; other RADAR-13 processes {4}" -f (Get-WfpCountsText $w), @(Get-DevServiceProcs).Count, $etw.Count, $foreignEtw.Count, $others.Count) $w.Keys
  $snap = Get-Snapshot
  Save-Json $SnapFinal $snap
  Add-Check 'h.final_snapshot_written' $true ("services {0}; keywords {1}; WFP {2}; RADAR13 ETW sessions {3}" -f $snap.services.Count, $snap.wfp_net_event_keywords, ((@($snap.wfp.Keys) | ForEach-Object { "$_ $($snap.wfp[$_].providers)/$($snap.wfp[$_].sublayers)/$($snap.wfp[$_].filters)" }) -join ', '), $snap.etw_sessions.Count) $null
}

# ---------------------------------------------------------------- run the phases
$buildText = '26200.9974'
try { $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'; $buildText = "$($cv.CurrentBuild).$($cv.UBR)" } catch {}
$ran = [ordered]@{}
foreach ($letter in @($Phase.ToCharArray() | ForEach-Object { "$_" })) {
  $remaining = ($OverallDeadline - (Get-Date)).TotalSeconds
  if ($remaining -lt 45) { Write-Host "phase $letter not started: the time limit of this call is near"; break }
  $CurrentPhase = $letter
  $Checks = New-Object System.Collections.ArrayList
  $Timings = [ordered]@{}
  $Captures = New-Object System.Collections.ArrayList
  $PhaseDeadline = (Get-Date).AddSeconds([math]::Min($PhaseInfo[$letter].Limit, $remaining - 10))
  Write-Host "=== phase $letter -- $($PhaseInfo[$letter].Title)"
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $runUtc = Get-UtcText
  try { & ("Invoke-Phase" + $letter) }
  catch { Add-Check ("{0}.script.completed_without_error" -f $letter.ToLowerInvariant()) $false ("error at line {0}: {1}" -f $_.InvocationInfo.ScriptLineNumber, "$_") $null }
  $Timings.phase_s = Get-Seconds $sw
  $counted = @($Checks | Where-Object { -not $_.Contains('informational') })
  $failed = @($counted | Where-Object { -not $_.pass }).Count
  $ran[$letter] = [ordered]@{
    title = $PhaseInfo[$letter].Title; ran_utc = $runUtc
    verdict = $(if ($counted.Count -gt 0 -and $failed -eq 0) { 'pass' } elseif ($counted.Count -eq 0) { 'informational' } else { 'fail' })
    summary = [ordered]@{ checks = $counted.Count; passed = $counted.Count - $failed; failed = $failed; informational = $Checks.Count - $counted.Count }
    timings_s = $Timings; captures = @($Captures); checks = @($Checks)
  }
  Write-Host ("=== phase {0}: {1} ({2} of {3} checks passed, {4} s)" -f $letter, $ran[$letter].verdict, $ran[$letter].summary.passed, $ran[$letter].summary.checks, $Timings.phase_s)
  if ($failed -gt 0 -and @('A', 'B', 'C') -contains $letter) { Write-Host "phase $letter failed: the later phases of this call are not started"; break }
}

# ---------------------------------------------------------------- result: earlier phases kept, this call's phases replaced
$phases = [ordered]@{}
$old = $null
if (Test-Path $ResultFile) { try { $old = [IO.File]::ReadAllText($ResultFile) | ConvertFrom-Json } catch {} }
foreach ($letter in $PhaseInfo.Keys) {
  if ($ran.Contains($letter)) { $phases[$letter] = $ran[$letter] }
  elseif ($old -and $old.phases -and ($old.phases.PSObject.Properties.Name -contains $letter)) { $phases[$letter] = $old.phases.$letter }
}
function New-Result {
  $all = @($phases.Keys | ForEach-Object { $phases[$_] })
  $failedPhases = @($phases.Keys | Where-Object { $phases[$_].verdict -eq 'fail' })
  $missing = @($PhaseInfo.Keys | Where-Object { -not $phases.Contains($_) })
  [ordered]@{
    experiment = 'installed-live'
    build = $buildText
    package = 'RADAR-13-0.1.0 (release package, target\w6\pkg)'
    model = 'v5b'
    updated_utc = (Get-UtcText)
    verdict = $(if ($failedPhases.Count -gt 0) { 'fail' } elseif ($missing.Count -gt 0) { 'incomplete' } else { 'pass' })
    summary = [ordered]@{
      phases_run = @($phases.Keys); phases_failed = $failedPhases; phases_missing = $missing
      checks = (@($all | ForEach-Object { [int]$_.summary.checks }) | Measure-Object -Sum).Sum
      passed = (@($all | ForEach-Object { [int]$_.summary.passed }) | Measure-Object -Sum).Sum
      failed = (@($all | ForEach-Object { [int]$_.summary.failed }) | Measure-Object -Sum).Sum
    }
    phases = $phases
    system_changes = @($State.changes | ForEach-Object { [ordered]@{ utc = $_.utc; phase = $_.phase; what = (Protect-Text $_.what); undone = $_.undone } })
  }
}
function ConvertTo-ResultJson($Result, [switch]$Redact) {
  $json = $Result | ConvertTo-Json -Depth 24
  if ($Redact) {
    $json = [regex]::Replace($json, '(?i)\b[a-z]:\\\\[^"]*', '<path>')
    $json = [regex]::Replace($json, '(?i)\\\\device\\\\[^"]*', '<path>')
    $json = [regex]::Replace($json, 'S-1-5-21(-\d+)+', 'S-1-5-21-redacted')
    $json = [regex]::Replace($json, '\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', '<address>')
    if ($env:COMPUTERNAME) { $json = [regex]::Replace($json, '(?i)\b' + [regex]::Escape($env:COMPUTERNAME) + '\b', 'redacted') }
    if ($env:USERNAME) { $json = [regex]::Replace($json, '\b' + [regex]::Escape($env:USERNAME) + '\b', 'redacted') }
  }
  $json
}
function Get-PrivacyFindings([string]$Json) {
  [ordered]@{
    absolute_paths = [regex]::Matches($Json, '(?i)\b[a-z]:\\\\').Count
    nt_device_paths = [regex]::Matches($Json, '(?i)\\\\device\\\\').Count
    user_profile_paths = [regex]::Matches($Json, '(?i)\\\\users\\\\').Count
    pid_fields = [regex]::Matches($Json, '"(pid|process_id|service_pid|host_pid)"\s*:').Count
    user_sids = [regex]::Matches($Json, 'S-1-5-21-\d').Count
    ipv4_addresses = [regex]::Matches($Json, '\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b').Count
    user_name = $(if ($env:USERNAME) { [regex]::Matches($Json, '\b' + [regex]::Escape($env:USERNAME) + '\b').Count } else { 0 })
    machine_name = $(if ($env:COMPUTERNAME) { [regex]::Matches($Json, '(?i)\b' + [regex]::Escape($env:COMPUTERNAME) + '\b').Count } else { 0 })
  }
}
$result = New-Result
$privacy = Get-PrivacyFindings (ConvertTo-ResultJson $result)
$result.privacy = [ordered]@{ clean = (@($privacy.Values | Where-Object { $_ -ne 0 }).Count -eq 0); findings = $privacy }
if (-not $result.privacy.clean) { $result.verdict = 'fail' }
[IO.File]::WriteAllText($ResultFile, (ConvertTo-ResultJson $result -Redact), $Utf8)
Write-Host ("result: verdict {0}; phases {1}; {2} of {3} checks passed; privacy clean {4} -> lab\results\26200.9974\installed-live.json" -f $result.verdict, (@($phases.Keys) -join ''), $result.summary.passed, $result.summary.checks, $result.privacy.clean)
