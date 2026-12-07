# e2e-service.ps1 -- end-to-end run of the RADAR-13 developer service (radar13-service run --dev).
#
# One foreground run, elevated Windows PowerShell 5.1. It starts what it needs, checks, and stops everything it
# started. Prerequisite (from Git Bash), with the same target directory as -TargetDir (default a-r13-service):
#   ./tools/dev/cargo.cmd build -p r13-service --target-dir target/a-r13-service
#   ./tools/dev/cargo.cmd build -p r13-sim --target-dir target/a-r13-service
# -TargetDir NAME takes the binaries from target\NAME\debug and keeps the work directory under target\NAME\tmp.
#
# Phases
#   0  `run --service` started by hand (not by the service control manager) is refused: exit 4, a `refused` event
#      (`not_a_service`) and a message; nothing else runs (since model v5).
#   A  fresh data directory + unique pipe; readiness via `ctl status`; (a) sensors and first self-tests;
#      `ctl wfp purge` is refused by the developer console (`dev_mode`) and changes nothing; a client that connects
#      and sends nothing is disconnected by the service: on the main pipe within 10-11 s (no Hello, nothing sent),
#      on the control pipe after 5 s (no request; answered `bad_request`), at once when the server cannot read the
#      client's token (a .NET client without quality-of-service flags), and the pipe still answers afterwards (since
#      model v5); `ctl status` carries `digest_pending` and the service's `counters`, and the `sessions` reply is not
#      cut (`more` absent or false) (since model v5b);
#      (b) r13-sim scenarios -> journal records with exact process keys, the simulator's session on the record
#          (since model v3), resolved identity, prompts (open prompts are re-sent after Welcome; with the filtering
#          platform working they withhold nothing);
#          acts that are not keyboard or clipboard questions are journaled and never asked about (since model v5b):
#          a no-op WH_MOUSE_LL hook of r13-sim (level info), the Raw Input removal that ends `kbd-raw` (level info),
#          and `clip-isolated` reading the data it wrote itself (`not_asked` = `prompt.own_data`);
#      (c) `ctl decide` "restrict network" -> deny rule + WFP filter -> blocked loopback connect journalled with a
#          Before prompt and attributed to the simulator's process (the drop names only the program file; the core
#          waits up to 2 s for exactly one instance of it) -> `ctl decide` "allow for 10 minutes" -> filter removed
#          -> connect succeeds; `ctl rules --limit 1` reads the rules one page at a time (`more`, ascending ids);
#      (f) flood of failed clipboard reads on private window stations, service CPU / memory sampled;
#      watchdog: the service's own clipboard ETW session is stopped with logman, the watchdog restarts it;
#      clean stop with `ctl shutdown` (ServiceStop `service.stop_requested`); (d) journal verifies; no ETW session,
#      no WFP object.
#   B  restart on the same data directory, then `taskkill /F`: WFP objects gone with the process, ETW sessions left.
#   C  restart with the hidden --test-panic-after-s: the orphaned sessions are stopped at start, the unclean stop is
#      journalled as a gap, the new ServiceStart carries reason `service.unclean_stop` and the start reports the
#      coverage rebuilt from the two earlier runs (since model v5b); the deliberate coordinator panic journals
#      ServiceStop `service.stop_fatal` and stops every session; journal verifies.
#   D  restart, clean stop: the journal ended with ServiceStop (fatal), so the run after the contained panic starts
#      without a gap (and without a reason; coverage rebuilt from three earlier runs); `ctl activity` names where the
#      journal starts (record 1) and the three times the service did not run, each with how it began: after A clean
#      (`service.stop_requested`), after B not clean (`service.unclean_stop`), after C not clean
#      (`service.stop_fatal`), bounded by the journal's own ServiceStop / gap / ServiceStart times (since model v5b);
#      journal verifies and matches the anchor. `verify-journal --data-dir ... --event-log` is a usage
#      error (exit 2, nothing read): the product source's checkpoint events witness the installed journal only, so
#      they are never compared with a developer journal.
#   E  fresh data directory with --no-wfp: prompts list "restrict network" as withheld with the platform's reason
#      instead of offering it; clean stop.
#   S  `ctl scan-events` (bit 0x20 of the filtering engine's net-event keywords, the one system-wide setting the
#      service may change; since model v4). The keywords are read with netsh at the start of the script and before
#      the phase; the phase takes one of two branches, and the cleanup requires netsh to print at the end exactly the
#      line it printed at the start.
#      Bit set before the phase (`on` branch, changes nothing: RADAR-13 never clears a bit it did not set): on a
#      fresh data directory, status (bit set, wfp_inbound working) -> enable answers already_on and writes nothing
#      -> disable is refused (no_saved_original) -> with a valid saved original planted, disable is refused
#      (not_set_by_radar13) -> status; no setting change journaled, netsh unchanged after every step. If the bit is
#      found clear at the end anyway, the cleanup sets it again through `scan-events enable` on a fresh directory.
#      Keywords `none` before the phase (toggle branch):
#      (a) fresh data directory: status (bit clear, wfp_inbound partial wfp.scan_events_off) -> enable (journal
#          0x00000000 -> 0x00000020, saved original written) -> status (bit set, wfp_inbound working) -> disable
#          (bit clear, saved file deleted, journalled) -> status (partial again);
#      (b) enable again, then a second fresh data directory without a saved original: disable is refused
#          (no_saved_original) and the bit stays set; a valid saved original planted there is refused too
#          (not_set_by_radar13: that directory's journal does not show RADAR-13 setting the bit); then disable through
#          the first data directory, which holds the saved original and the journal of the enable, so the keywords
#          read `none` again. Every change is read back with netsh too.
#      If the script fails while the bit is set, the finally block disables it through the first data directory.
#      Any other keyword value before the phase stops the script (the checks assume one of the two).
#   (e) the interactive clipboard sequence number is compared before and after everything.
#
# Safety: the interactive clipboard is only ever asked for CF_LOCALE (r13-sim clip-read-locale); every other
# clipboard operation runs on a private window station. Hooks are no-ops held 100 ms. Key-state polling results
# are discarded by r13-sim. F24 is injected (once, by the existing lab helper, within its budget file) only with
# -InjectF24. WFP filters come only from the service's dynamic session and only for r13-sim.exe. The temporary data
# directory lives under target\<TargetDir>\tmp and is removed at the end.
#
# The result goes to lab\results\26200.9974\e2e-service.json: build number only, SIDs redacted, no data about other
# programs (only counts), paths relative to the repository root, no process ids (process keys become `process-N`,
# ETW session names end in `{pid}`). A privacy guard counts what still looks like an absolute path, a process id or a
# SID in the finished JSON; anything found fails the run. The top-level `verdict` is `pass` only when every check
# passed (r13-lab's merge reads it).
param([switch]$InjectF24, [switch]$KeepWork, [string]$TargetDir = 'a-r13-service')
$ErrorActionPreference = 'Stop'
if ($TargetDir -notmatch '^[A-Za-z0-9._-]{1,64}$' -or $TargetDir.Contains('..')) { throw "-TargetDir must be a plain folder name under target" }

$Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Bin = Join-Path $Repo "target\$TargetDir\debug"
$SvcExe = Join-Path $Bin 'radar13-service.exe'
$SimExe = Join-Path $Bin 'r13-sim.exe'
$Raw = Join-Path $Repo 'lab\results\26200.9974\raw'
$Helper = Join-Path $Raw 'bin\r13lab-helper-x64.exe'
$Budget = Join-Path $Raw 'f24-budget.txt'
$ResultFile = Join-Path $Repo 'lab\results\26200.9974\e2e-service.json'
$Tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
$Work = Join-Path $Repo "target\$TargetDir\tmp\e2e-$Tag"
$Data = Join-Path $Work 'data'
$DataScan = Join-Path $Work 'data-scan'          # phase S: holds the saved original after `enable`
$DataScanFresh = Join-Path $Work 'data-scan-fresh'   # phase S (b): never holds a saved original
$Pipe = "\\.\pipe\radar13-e2e-$Tag"
$ScanTouched = $false   # set once phase S may have changed the keywords

foreach ($f in @($SvcExe, $SimExe)) { if (-not (Test-Path $f)) { throw "missing $f (build it first, see the header)" } }
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'elevated PowerShell required' }
New-Item -ItemType Directory -Force $Work | Out-Null

if (-not ('R13E2eClip' -as [type])) {
  Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class R13E2eClip {
    [DllImport("user32.dll")] public static extern uint GetClipboardSequenceNumber();
}
'@
}

# ---------------------------------------------------------------- helpers
$Checks = New-Object System.Collections.ArrayList
$Started = New-Object System.Collections.ArrayList   # every process this script started, for the final cleanup
$KeyAliases = @{}                                     # process key -> process-N (no process ids in the result)
$RepoTail = $Repo.TrimEnd('\').ToLowerInvariant().Substring(2)   # without the drive: matches NT device paths too
function Get-KeyAlias([string]$Key) {
  if (-not $Key) { return $Key }
  if (-not $KeyAliases.ContainsKey($Key)) { $KeyAliases[$Key] = "process-$($KeyAliases.Count + 1)" }
  $KeyAliases[$Key]
}
function ConvertTo-RepoPath([string]$Path) {
  if (-not $Path) { return $Path }
  $i = $Path.ToLowerInvariant().IndexOf($RepoTail + '\')
  if ($i -ge 0) { return $Path.Substring($i + $RepoTail.Length + 1) }
  'outside-the-repository'
}
function Hide-Pid([string]$Name) { if ($Name) { $Name -replace '-\d+$', '-{pid}' } else { $Name } }
$ScanLog = New-Object System.Collections.ArrayList   # every ctl scan-events request of phase S, in order
function Add-Check([string]$Name, [bool]$Pass, $Detail) {
  $null = $Checks.Add([ordered]@{ check = $Name; pass = $Pass; detail = $Detail })
  Write-Host ("[{0}] {1}" -f $(if ($Pass) { 'PASS' } else { 'FAIL' }), $Name)
}
function Format-Arg([string]$a) { if ($a -match '[\s"]') { '"' + ($a -replace '"', '\"') + '"' } else { $a } }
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
  if (-not $a.Proc.WaitForExit($TimeoutSec * 1000)) { try { $a.Proc.Kill() } catch {}; $null = $a.Proc.WaitForExit(5000); return [pscustomobject]@{ Exit = -1; Out = ''; Err = 'timeout'; Pid = $a.Proc.Id } }
  $a.Proc.WaitForExit()
  [pscustomobject]@{ Exit = $a.Proc.ExitCode; Out = $a.Out.Result; Err = $a.Err.Result; Pid = $a.Proc.Id }
}
function Invoke-Tool([string]$Exe, [string[]]$ArgList, [int]$TimeoutSec = 30) { Wait-Async (Start-Async $Exe $ArgList) $TimeoutSec }
function ConvertFrom-JsonLines([string]$Text) {
  $out = New-Object System.Collections.ArrayList
  foreach ($line in ($Text -split "`r?`n")) { if ($line.Trim()) { try { $null = $out.Add(($line | ConvertFrom-Json)) } catch {} } }
  $out
}
function Invoke-Ctl([string[]]$ArgList, [int]$TimeoutSec = 30) {
  $r = Invoke-Tool $SvcExe (@('ctl', '--pipe', $Pipe) + $ArgList) $TimeoutSec
  [pscustomobject]@{ Exit = $r.Exit; Lines = @(ConvertFrom-JsonLines $r.Out); Err = $r.Err }
}
function Invoke-Sim([string[]]$ArgList, [int]$TimeoutSec = 30) {
  $r = Invoke-Tool $SimExe $ArgList $TimeoutSec
  ConvertTo-SimResult $r
}
function ConvertTo-SimResult($r) {
  $report = $null; try { $report = $r.Out | ConvertFrom-Json } catch {}
  $keys = @()
  if ($report) {
    $keys += "$($report.pid):$($report.process_created_filetime)"
    foreach ($c in @($report.children)) { if ($c) { $keys += "$($c.pid):$($c.process_created_filetime)" } }
  }
  [pscustomobject]@{ Exit = $r.Exit; Report = $report; Keys = $keys; Pid = $r.Pid }
}
function Read-Shared([string]$Path) {
  if (-not (Test-Path $Path)) { return '' }
  $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
  try { $sr = New-Object IO.StreamReader($fs); $sr.ReadToEnd() } finally { $fs.Dispose() }
}
function Start-Svc([string[]]$Extra = @(), [string]$Label) {
  $out = Join-Path $Work "svc-$Label.out"; $err = Join-Path $Work "svc-$Label.err"
  $argList = @('run', '--dev', '--data-dir', $Data, '--pipe', $Pipe) + $Extra
  $p = Start-Process -FilePath $SvcExe -ArgumentList $argList -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -NoNewWindow
  $null = $p.Handle   # keeps the exit code readable
  $null = $Started.Add($p)
  [pscustomobject]@{ Proc = $p; Out = $out; Err = $err; Label = $Label }
}
function Get-SvcEvents($s) { ConvertFrom-JsonLines (Read-Shared $s.Out) }
function Wait-Ready($s, [int]$TimeoutSec = 40) {
  $deadline = (Get-Date).AddSeconds($TimeoutSec)
  while ((Get-Date) -lt $deadline) {
    if ($s.Proc.HasExited) { throw "service ($($s.Label)) exited early with $($s.Proc.ExitCode): $(Read-Shared $s.Err)" }
    $ev = @(Get-SvcEvents $s | Where-Object { $_.event -eq 'started' }) | Select-Object -First 1
    if ($ev) { $st = Invoke-Ctl @('status') 15; if ($st.Exit -eq 0) { return $ev } }
    Start-Sleep -Milliseconds 300
  }
  throw "service ($($s.Label)) not ready within $TimeoutSec s"
}
function Stop-Svc($s, [int]$TimeoutSec = 30) {
  $r = Invoke-Ctl @('shutdown') 15
  $exited = $s.Proc.WaitForExit($TimeoutSec * 1000)
  [pscustomobject]@{ CtlExit = $r.Exit; Reply = @($r.Lines | Where-Object { $_.type -eq 'ctl_shutdown' }) | Select-Object -First 1; Exited = $exited; Exit = $(if ($exited) { $s.Proc.ExitCode } else { $null }) }
}
function Get-EtwSessions { @(logman query -ets | ForEach-Object { if ($_ -match '^(RADAR13-\S+)') { $Matches[1] } }) }
function Get-WfpCount {
  $f = Join-Path $Work ('wfp-' + [guid]::NewGuid().ToString('N') + '.xml')
  netsh wfp show state file=$f | Out-Null
  try { ([regex]::Matches([IO.File]::ReadAllText($f), 'RADAR-13')).Count } finally { Remove-Item $f -Force -ErrorAction SilentlyContinue }
}
function Get-JournalLines {
  $dir = Join-Path $Data 'journal'
  $lines = New-Object System.Collections.ArrayList
  foreach ($f in @(Get-ChildItem $dir -Filter 'journal-*.jsonl' | Sort-Object Name)) {
    foreach ($l in ((Read-Shared $f.FullName) -split "`n")) { if ($l.Trim()) { $null = $lines.Add($l.Trim()) } }
  }
  $lines
}
function Get-Records([string[]]$Patterns) {
  # Parses only the lines that contain one of the patterns (parsing every line is slow in PowerShell 5.1).
  $out = New-Object System.Collections.ArrayList
  foreach ($l in (Get-JournalLines)) {
    foreach ($p in $Patterns) { if ($l.Contains($p)) { try { $null = $out.Add(($l | ConvertFrom-Json)) } catch {}; break } }
  }
  $out
}
function Get-Subject($kind) {
  switch ($kind.type) {
    'clipboard_read' { return $kind.caller }
    'clipboard_write' { return $kind.writer }
    default { if ($kind.PSObject.Properties['process']) { return $kind.process } }
  }
  $null
}
function Get-KeyText($k) { if ($k) { "$($k.pid):$($k.created)" } else { $null } }
function Get-SimRecords([string[]]$Keys) {
  $patterns = @($Keys | ForEach-Object { '"pid":' + ($_ -split ':')[0] + ',' })
  @(Get-Records $patterns | Where-Object {
      $_.body.type -eq 'observation' -and $Keys -contains (Get-KeyText (Get-Subject $_.body.observation.kind))
    })
}
function Get-Heartbeat {
  $st = Invoke-Ctl @('status') 15
  @($st.Lines | Where-Object { $_.type -eq 'status' }) | Select-Object -First 1 | ForEach-Object { $_.heartbeat }
}
function Get-OpenPrompts {
  $w = Invoke-Ctl @('watch', '--seconds', '2') 20
  @($w.Lines | Where-Object { $_.type -eq 'prompt' } | ForEach-Object { $_.prompt })
}
function Test-SamePath([string]$a, [string]$b) { $a -and $b -and ($a.ToLowerInvariant() -eq $b.ToLowerInvariant()) }
function Get-Identity($rec) {
  $app = $rec.body.app
  if (-not $app) { return [ordered]@{ resolved = $false } }
  [ordered]@{
    resolved   = [bool]($app.sha256)
    path_is_sim = (Test-SamePath $app.path $SimExe)
    path       = (ConvertTo-RepoPath $app.path)
    sha256     = $app.sha256
    signature  = $app.signature
    path_class = $app.path_class
  }
}
function Get-ProcessSample([int]$ProcessId) {
  $p = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
  if (-not $p) { return $null }
  [pscustomobject]@{ T = [Diagnostics.Stopwatch]::GetTimestamp(); Cpu = $p.TotalProcessorTime.TotalMilliseconds; Ws = $p.WorkingSet64; Priv = $p.PrivateMemorySize64; Threads = $p.Threads.Count; Handles = $p.HandleCount }
}
function Get-CpuPercent($a, $b) {
  $wall = ($b.T - $a.T) * 1000.0 / [Diagnostics.Stopwatch]::Frequency
  if ($wall -le 0) { return $null }
  [math]::Round(100.0 * ($b.Cpu - $a.Cpu) / $wall, 1)
}
function Get-LastServiceStart {
  @(Get-Records @('"type":"service_start"')) | Select-Object -Last 1
}
function Invoke-Verify {
  $r = Invoke-Tool $SvcExe @('verify-journal', '--data-dir', $Data) 60
  $v = $null; try { $v = $r.Out | ConvertFrom-Json } catch {}
  [pscustomobject]@{ Exit = $r.Exit; Report = $v }
}
function Get-VerifySummary($v) {
  if (-not $v.Report) { return [ordered]@{ exit = $v.Exit; error = 'no report' } }
  [ordered]@{ exit = $v.Exit; ok = $v.Report.ok; chain_intact = $v.Report.chain_intact; anchored = $v.Report.anchored; anchor = $v.Report.anchor; records = $v.Report.records; breaks_total = $v.Report.breaks_total; anomalies_total = $v.Report.anomalies_total; torn_tail = $v.Report.torn_tail; forward = $v.Report.forward; runs = $v.Report.runs }
}
function Get-LastServiceStop {
  @(Get-Records @('"type":"service_stop"')) | Select-Object -Last 1
}
function Get-StoppingEvent($s) { @(Get-SvcEvents $s | Where-Object { $_.event -eq 'stopping' }) | Select-Object -Last 1 }
function Get-RuleSummary($rule) {
  if (-not $rule) { return $null }
  [ordered]@{
    id = $rule.id; capability = $rule.capability; decision = $rule.decision; term = $rule.term
    subject_app = (ConvertTo-RepoPath $rule.subject.app)
    created_by = [ordered]@{ session = $rule.created_by.session; elevated = $rule.created_by.elevated }
  }
}
function Get-NetshKeywords {
  # Read-only: the engine option as netsh prints it ("keywords = none" when no bit is set).
  $line = @(netsh wfp show options optionsfor=keywords | Where-Object { "$_" -match 'keywords\s*=' }) | Select-Object -First 1
  $text = $(if ($line) { "$line".Trim() } else { '' })
  $none = ($text -match '=\s*none\s*$')
  $value = $null
  if ($none) { $value = [uint32]0 } elseif ($text -match '=\s*(?:0x)?([0-9A-Fa-f]{1,8})\s*$') { $value = [Convert]::ToUInt32($Matches[1], 16) }
  [pscustomobject]@{ Line = $text; None = $none; Value = $value; Bit = (($null -ne $value) -and (($value -band 0x20) -ne 0)) }
}
function Get-KeywordsText($Kw) { if ($null -eq $Kw.Value) { $null } else { '0x{0:x8}' -f $Kw.Value } }
function Measure-SilentClient([string]$PipePath, [int]$LimitSec, [switch]$Unidentifiable) {
  # Connects to the pipe, sends nothing and reads until the server closes the connection or LimitSec passes.
  # The client allows identification (as `ctl` does); with -Unidentifiable it opens the pipe the way .NET does by
  # default (no quality-of-service flags), and the server cannot read its token before it has sent something.
  $leaf = $PipePath.Substring('\\.\pipe\'.Length)
  if ($Unidentifiable) {
    $client = New-Object System.IO.Pipes.NamedPipeClientStream('.', $leaf, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::Asynchronous)
  } else {
    $client = New-Object System.IO.Pipes.NamedPipeClientStream('.', $leaf, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::Asynchronous, [System.Security.Principal.TokenImpersonationLevel]::Identification)
  }
  $sw = $null; $bytes = 0; $closed = $false; $err = $null
  $got = New-Object System.IO.MemoryStream
  try {
    $client.Connect(5000)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $buf = New-Object byte[] 4096
    while ($true) {
      $left = [int](($LimitSec - $sw.Elapsed.TotalSeconds) * 1000)
      if ($left -lt 1) { break }
      $task = $client.ReadAsync($buf, 0, $buf.Length)
      if (-not $task.Wait($left)) { break }
      if ($task.Result -eq 0) { $closed = $true; break }
      $bytes += $task.Result
      if ($got.Length -lt 65536) { $got.Write($buf, 0, $task.Result) }
    }
  } catch {
    if ($sw) { $closed = $true }
    $err = $_.Exception.GetBaseException().GetType().Name
  } finally { $client.Dispose() }
  # A received answer is one frame: a 4-byte length, then JSON; only its `reason` is kept.
  $reason = $null
  $all = $got.ToArray()
  if ($all.Length -gt 4) { try { $reason = ([Text.Encoding]::UTF8.GetString($all, 4, $all.Length - 4) | ConvertFrom-Json).reason } catch {} }
  [ordered]@{ closed_by_the_server = $closed; seconds = $(if ($sw) { [math]::Round($sw.Elapsed.TotalSeconds, 1) } else { $null }); bytes_received = $bytes; answer_reason = $reason; error = $err }
}
function Read-SavedSetting([string]$Path) {
  if (-not (Test-Path $Path)) { return $null }
  $s = $null; try { $s = (Read-Shared $Path) | ConvertFrom-Json } catch {}
  if (-not $s) { return [ordered]@{ readable = $false } }
  [ordered]@{ readable = $true; schema = $s.schema; setting = $s.setting; original = $s.original }
}
function Invoke-ScanEvents([string]$Action) {
  $at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
  $r = Invoke-Ctl @('scan-events', $Action) 20
  $line = @($r.Lines | Where-Object { $_.type -eq 'ctl_scan_events' }) | Select-Object -First 1
  $se = $(if ($line) { $line.scan_events } else { $null })
  $entry = [ordered]@{
    at_utc = $at; data_dir = (Split-Path -Leaf $Data); action = $Action; exit = $r.Exit
    ok = $(if ($line) { $line.ok } else { $null }); reason = $(if ($line) { $line.reason } else { $null })
    outcome = $se.outcome; error = $se.error; keywords = $se.keywords; port_scan_bit = $se.port_scan_bit
    saved_original = $se.saved_original; before = $se.before; after = $se.after; journal_seq = $se.journal_seq
    wfp_inbound_state = $se.wfp_inbound_state; wfp_inbound_reason = $se.wfp_inbound_reason
  }
  $null = $ScanLog.Add($entry)
  Write-Host ("  scan-events {0}: exit={1} outcome={2} error={3} keywords={4} change={5}->{6}" -f $Action, $r.Exit, $se.outcome, $se.error, $se.keywords, $se.before, $se.after)
  $entry
}
function Get-SettingChanges {
  @(Get-Records @('"type":"system_setting_changed"') | ForEach-Object {
      [ordered]@{ seq = $_.seq; setting = $_.body.setting; before = $_.body.before; after = $_.body.after; by_session = $_.body.by.session; by_elevated = $_.body.by.elevated }
    })
}
function Test-WithheldRestriction($p) {
  # The prompt does not offer "restrict network" and lists it as withheld with a reason code.
  $offered = @(@($p.offers) | Where-Object { $_.capability -eq 'net' -and $_.decision -eq 'deny' }).Count -gt 0
  $held = @(@($p.withheld) | Where-Object { $_.capability -eq 'net' -and $_.decision -eq 'deny' -and $_.reason })
  (-not $offered) -and ($held.Count -eq 1)
}

$measure = [ordered]@{}
$svc = $null
$listener = $null
$KwAtStart = Get-NetshKeywords   # the cleanup requires exactly this line at the end
$ScanOnBranch = $false           # set when phase S took the `on` branch (bit set before the phase)
try {
  # ============================================================ phase A
  $clipBefore = [R13E2eClip]::GetClipboardSequenceNumber()
  $etwBefore = @(Get-EtwSessions)
  $wfpBefore = Get-WfpCount
  Add-Check 'setup.no_radar13_etw_sessions_or_wfp_objects_before' (($etwBefore.Count -eq 0) -and ($wfpBefore -eq 0)) ([ordered]@{ etw_sessions = $etwBefore.Count; wfp_matches = $wfpBefore; netsh_keywords_at_start = $KwAtStart.Line })

  # ------------------------------------------------------------ phase 0: run --service by hand
  $rs = Invoke-Tool $SvcExe @('run', '--service') 30
  $rsRefused = @(ConvertFrom-JsonLines $rs.Out | Where-Object { $_.event -eq 'refused' }) | Select-Object -First 1
  $etw0 = @(Get-EtwSessions); $wfp0 = Get-WfpCount
  Add-Check 'service.run_service_started_by_hand_is_refused' (($rs.Exit -eq 4) -and ($rsRefused.reason -eq 'not_a_service') -and ($rs.Err -match 'service control manager') -and ($rs.Err -match 'run --dev') -and ($etw0.Count -eq 0) -and ($wfp0 -eq 0)) ([ordered]@{
      exit_code = $rs.Exit; refused_reason = $rsRefused.reason; message_names_the_service_control_manager = ($rs.Err -match 'service control manager'); message_points_to_run_dev = ($rs.Err -match 'run --dev'); etw_sessions_after = $etw0.Count; wfp_matches_after = $wfp0
    })

  $svc = Start-Svc @('--selftest-interval-s', '10') 'A'
  $t0 = Get-Date
  $startedA = Wait-Ready $svc
  $measure.ready_seconds = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1)
  $svcPid = $svc.Proc.Id
  $sensorStates = [ordered]@{}
  foreach ($s in $startedA.sensors) { $sensorStates[$s.source] = [ordered]@{ state = $s.state; session = (Hide-Pid $s.session); reason = $s.reason } }
  $want = @('win32k_clipboard', 'win32k_keyboard', 'kernel_process', 'wfp')
  $allWorking = @($want | Where-Object { $sensorStates[$_].state -ne 'working' }).Count -eq 0
  Add-Check 'a.startup_report_all_three_etw_sensors_and_wfp_working' $allWorking ([ordered]@{ sensors = $sensorStates; capabilities = $startedA.capabilities; journal = $startedA.journal; dev_mode = $startedA.dev_mode })
  $etwRunning = @(Get-EtwSessions)
  $expected = @('clipboard', 'keyboard', 'process' | ForEach-Object { "RADAR13-$_-$svcPid" })
  Add-Check 'a.etw_sessions_named_RADAR13_sensor_pid' (@($expected | Where-Object { $etwRunning -notcontains $_ }).Count -eq 0) ([ordered]@{ expected = @($expected | ForEach-Object { Hide-Pid $_ }); running = @($etwRunning | ForEach-Object { Hide-Pid $_ }) })
  $welcome = Invoke-Ctl @('status') 15
  $w = @($welcome.Lines | Where-Object { $_.type -eq 'welcome' }) | Select-Object -First 1
  $conn = @($welcome.Lines | Where-Object { $_.type -eq 'ctl_connected' }) | Select-Object -First 1
  Add-Check 'a.welcome_dev_mode_and_server_verified' (($w.dev_mode -eq $true) -and ($conn.server_owner_sid -eq 'S-1-5-32-544')) ([ordered]@{ dev_mode = $w.dev_mode; protocol = $w.protocol; server_owner_sid = $conn.server_owner_sid })

  # first self-tests
  $deadline = (Get-Date).AddSeconds(60); $hb = $null
  while ((Get-Date) -lt $deadline) {
    $hb = Get-Heartbeat
    $clipSrc = @($hb.sources | Where-Object { $_.source -eq 'win32k_clipboard' })[0]
    $kbdSrc = @($hb.sources | Where-Object { $_.source -eq 'win32k_keyboard' })[0]
    if ($clipSrc.last_selftest_utc_ms -and $kbdSrc.last_selftest_utc_ms) { break }
    Start-Sleep -Seconds 1
  }
  $selfTests = @(Get-Records @('"type":"self_test"') | ForEach-Object { [ordered]@{ seq = $_.seq; source = $_.body.observation.kind.source; passed = $_.body.observation.kind.passed } })
  $firstClip = @($selfTests | Where-Object { $_.source -eq 'win32k_clipboard' })[0]
  $firstKbd = @($selfTests | Where-Object { $_.source -eq 'win32k_keyboard' })[0]
  $sources = [ordered]@{}; foreach ($s in $hb.sources) { $sources[$s.source] = [ordered]@{ state = $s.state; reason = $s.reason; lost_events = $s.lost_events; selftest = [bool]$s.last_selftest_utc_ms } }
  Add-Check 'a.first_self_tests_passed' (($firstClip.passed -eq $true) -and ($firstKbd.passed -eq $true)) ([ordered]@{ first_clipboard = $firstClip; first_keyboard = $firstKbd; heartbeat_sources = $sources })

  # other ctl requests answer (contents are not stored: they describe other programs and sessions)
  $ctlKinds = [ordered]@{}
  foreach ($c in @(@('events', '--limit', '20'), @('activity', '--minutes', '5'), @('apps'), @('rules'), @('sessions'))) {
    $r = Invoke-Ctl $c 20
    $types = @($r.Lines | ForEach-Object { $_.type } | Where-Object { $_ -notin @('ctl_connected', 'welcome', 'prompt', 'heartbeat', 'event', 'prompt_closed') })
    $ctlKinds[$c[0]] = [ordered]@{ exit = $r.Exit; replies = $types }
    # Counts only (the contents describe other programs and sessions).
    $reply = @($r.Lines | Where-Object { $_.type -eq $c[0] }) | Select-Object -Last 1
    if ($c[0] -eq 'apps' -and $reply) { $ctlKinds['apps'].listed = @($reply.apps).Count; $ctlKinds['apps'].total = $reply.total }
    if ($c[0] -eq 'activity' -and $reply) { $ctlKinds['activity'].buckets = @($reply.buckets).Count }
    if ($c[0] -eq 'rules' -and $reply) { $ctlKinds['rules'].more = $reply.more }
  }
  $appsOk = ($null -ne $ctlKinds['apps'].total) -and ([int]$ctlKinds['apps'].total -ge [int]$ctlKinds['apps'].listed)
  Add-Check 'a.ctl_requests_answered' ((@($ctlKinds.Values | Where-Object { $_.exit -ne 0 }).Count -eq 0) -and $appsOk) $ctlKinds

  # Status says what waits in the digest and what the service could not do; the sessions reply says when it was cut.
  $stLine = @((Invoke-Ctl @('status') 15).Lines | Where-Object { $_.type -eq 'status' }) | Select-Object -First 1
  $sessLine = @((Invoke-Ctl @('sessions') 15).Lines | Where-Object { $_.type -eq 'sessions' }) | Select-Object -Last 1
  $counterNames = @('lost_records', 'dossier_skipped', 'prompts_refused', 'digest_evicted', 'processes_refused')
  $counters = [ordered]@{}
  if ($stLine -and $stLine.counters) { foreach ($n in $counterNames) { $counters[$n] = $stLine.counters.$n } }
  $countersOk = ($counters.Count -eq $counterNames.Count) -and (@($counters.Values | Where-Object { $_ -isnot [int] -and $_ -isnot [long] }).Count -eq 0)
  $digestOk = $stLine -and ($stLine.PSObject.Properties.Name -contains 'digest_pending') -and ($stLine.digest_pending -is [int] -or $stLine.digest_pending -is [long])
  $sessionsMore = $(if ($sessLine -and ($sessLine.PSObject.Properties.Name -contains 'more')) { $sessLine.more } else { $null })
  Add-Check 'a.status_carries_digest_and_counters_sessions_not_cut' ($digestOk -and $countersOk -and $sessLine -and ($sessionsMore -ne $true)) ([ordered]@{
      digest_pending = $(if ($stLine) { $stLine.digest_pending } else { $null }); counters = $counters
      sessions_listed = $(if ($sessLine) { @($sessLine.sessions).Count } else { $null }); sessions_more = $sessionsMore
    })

  # `ctl wfp purge` is answered only by the installed service; the developer console refuses it and changes nothing.
  $wfpBeforePurge = Get-WfpCount
  $pg = Invoke-Ctl @('wfp', 'purge') 20
  $pgLine = @($pg.Lines | Where-Object { $_.type -eq 'ctl_wfp_purge' }) | Select-Object -First 1
  $wfpAfterPurge = Get-WfpCount
  $wfpSensorAfterPurge = @((Get-Heartbeat).sources | Where-Object { $_.source -eq 'wfp' }) | Select-Object -First 1
  Add-Check 'a.wfp_purge_is_refused_by_the_developer_console' (($pg.Exit -eq 1) -and $pgLine -and ($pgLine.ok -eq $false) -and ($pgLine.reason -eq 'dev_mode') -and ($null -eq $pgLine.wfp_purge) -and ($wfpAfterPurge -eq $wfpBeforePurge) -and ($wfpSensorAfterPurge.state -eq 'working')) ([ordered]@{
      ctl_exit = $pg.Exit; ok = $(if ($pgLine) { $pgLine.ok } else { $null }); reason = $(if ($pgLine) { $pgLine.reason } else { $null }); wfp_matches_before = $wfpBeforePurge; wfp_matches_after = $wfpAfterPurge; wfp_sensor_after = $wfpSensorAfterPurge.state
    })

  # A client that connects and sends nothing is disconnected: main pipe at the Hello deadline (10 s, enforced at the
  # next 1 s tick; nothing is sent to it), control pipe at its 5 s request deadline (answered `bad_request`, then
  # closed). A client the server cannot identify (its token is unreadable before it sends) is dropped at once. The
  # pipe answers afterwards.
  $silentMain = Measure-SilentClient $Pipe 16
  $silentControl = Measure-SilentClient "$Pipe-control" 10
  $silentAnon = Measure-SilentClient $Pipe 5 -Unidentifiable
  $afterSilent = Invoke-Ctl @('status') 15
  $mainOk = $silentMain.closed_by_the_server -and ($silentMain.bytes_received -eq 0) -and ($silentMain.seconds -ge 9.5) -and ($silentMain.seconds -le 12.5)
  $controlOk = $silentControl.closed_by_the_server -and ($silentControl.answer_reason -eq 'bad_request') -and ($silentControl.seconds -ge 4.5) -and ($silentControl.seconds -le 7.5)
  $anonOk = $silentAnon.closed_by_the_server -and ($silentAnon.bytes_received -eq 0) -and ($silentAnon.seconds -le 2)
  Add-Check 'a.silent_clients_are_disconnected_at_their_deadline' ($mainOk -and $controlOk -and $anonOk -and ($afterSilent.Exit -eq 0)) ([ordered]@{
      main_pipe = $silentMain; control_pipe = $silentControl; unidentifiable_client_main_pipe = $silentAnon; status_afterwards_exit = $afterSilent.Exit
      expected = [ordered]@{ main_pipe_seconds = '9.5-12.5'; main_pipe_bytes = 0; control_pipe_seconds = '4.5-7.5'; control_pipe_answer = 'bad_request'; unidentifiable_seconds = '0-2'; unidentifiable_bytes = 0 }
    })

  # ------------------------------------------------------------ (b) scenarios
  $scenarios = @(
    @{ name = 'kbd-hook'; args = @('kbd-hook', '--type', 'll', '--hold-ms', '100'); capability = 'kbd.hook'; kinds = @('windows_hook') },
    @{ name = 'kbd-raw'; args = @('kbd-raw', '--hold-ms', '100'); capability = 'kbd.raw'; kinds = @('raw_input_registration') },
    @{ name = 'clip-read-locale'; args = @('clip-read-locale'); capability = 'clip.read'; kinds = @('clipboard_read') },
    @{ name = 'clip-isolated'; args = @('clip-isolated', '--ops', 'write-text,read-text,read-missing'); capability = 'clip.read'; kinds = @('clipboard_read', 'clipboard_write') },
    @{ name = 'clip-relay'; args = @('clip-relay'); capability = 'clip.read'; kinds = @('clipboard_read', 'clipboard_write') }
  )
  $runs = [ordered]@{}
  foreach ($s in $scenarios) {
    $r = Invoke-Sim ($s.args + @('--time-limit-ms', '10000')) 30
    $runs[$s.name] = $r
    Write-Host "  r13-sim $($s.name): exit=$($r.Exit) keys=$($r.Keys -join ',')"
    Start-Sleep -Milliseconds 300
  }
  # A hook that cannot see keystrokes (no-op WH_MOUSE_LL, held 100 ms): journaled as information, never asked about.
  $mouseRun = Invoke-Sim @('kbd-hook', '--type', 'mouse-ll', '--hold-ms', '100', '--time-limit-ms', '10000') 30
  Start-Sleep -Milliseconds 300
  # kbd-poll: event 1003 is emitted only at the next keyboard event
  $pollRun = $null; $helperExit = $null
  if ($InjectF24) {
    if (-not (Test-Path $Helper)) { throw "missing $Helper" }
    $goName = "Local\r13e2e-$Tag"
    $go = New-Object System.Threading.EventWaitHandle($false, [System.Threading.EventResetMode]::ManualReset, $goName)
    $done = New-Object System.Threading.EventWaitHandle($false, [System.Threading.EventResetMode]::ManualReset, "$goName-done")
    try {
      $h = Start-Async $Helper @('direct', '--scenario', 'gaks', '--case', 'hold-go', '--go', $goName, '--budget', $Budget, '--log', (Join-Path $Work 'helper.log'))
      if (-not $go.WaitOne(10000)) { throw 'helper did not signal go' }
      $simAsync = Start-Async $SimExe @('kbd-poll', '--api', 'async', '--vk', 'f24', '--calls', '10000', '--interval-us', '100', '--time-limit-ms', '10000')
      Start-Sleep -Milliseconds 300
      $null = $done.Set()
      $helperExit = (Wait-Async $h 15).Exit
      $pollRun = ConvertTo-SimResult (Wait-Async $simAsync 20)
    } finally { $go.Dispose(); $done.Dispose() }
  } else {
    $pollRun = Invoke-Sim @('kbd-poll', '--api', 'async', '--vk', 'f24', '--calls', '10000', '--interval-us', '100', '--time-limit-ms', '10000') 30
  }
  $runs['kbd-poll'] = $pollRun
  $scenarios += @{ name = 'kbd-poll'; capability = 'kbd.poll'; kinds = @('key_state_polling') }
  Start-Sleep -Seconds 3
  $prompts = @(Get-OpenPrompts)
  $simPrompts = @($prompts | Where-Object { Test-SamePath $_.app.path $SimExe })
  $ownSession = [int](Get-Process -Id $PID).SessionId
  $bDetail = [ordered]@{}
  $bPass = $true
  foreach ($s in $scenarios) {
    $r = $runs[$s.name]
    $recs = Get-SimRecords $r.Keys
    $obs = @($recs | Where-Object { $s.kinds -contains $_.body.observation.kind.type })
    $exact = @($obs | Where-Object { "$((Get-Subject $_.body.observation.kind).created)" -ne '0' })
    $ids = @($obs | ForEach-Object { Get-Identity $_ })
    $resolved = @($ids | Where-Object { $_.resolved -and $_.path_is_sim })
    $seqs = @($obs | ForEach-Object { $_.seq })
    $promptedHere = @($simPrompts | Where-Object { $seqs -contains $_.seq } | ForEach-Object { [ordered]@{ seq = $_.seq; capability = $_.capability; timing = $_.timing } })
    $covering = @($simPrompts | Where-Object { $_.capability -eq $s.capability } | ForEach-Object { $_.seq })
    $inSession = @($obs | Where-Object { ($null -ne $_.body.session) -and ([int]$_.body.session -eq $ownSession) })
    $observed = $obs.Count -gt 0
    $note = $null
    if ($s.name -eq 'kbd-poll' -and -not $observed) { $note = $(if ($InjectF24) { 'no 1003 record despite the F24 key event' } else { 'no keyboard event followed the polling (run with -InjectF24 to supply one)' }) }
    $ok = $observed -and ($exact.Count -eq $obs.Count) -and ($inSession.Count -eq $obs.Count) -and ($resolved.Count -eq $obs.Count) -and (($promptedHere.Count -gt 0) -or ($covering.Count -gt 0))
    if ($s.name -eq 'kbd-poll' -and -not $InjectF24 -and -not $observed) { $ok = $true; $note += ' (not counted as a failure without -InjectF24)' }
    if (-not $ok) { $bPass = $false }
    $bDetail[$s.name] = [ordered]@{
      sim_exit = $r.Exit; process_keys = @($r.Keys | ForEach-Object { Get-KeyAlias $_ })
      records = @($obs | ForEach-Object { [ordered]@{ seq = $_.seq; kind = $_.body.observation.kind.type; subject = (Get-KeyAlias (Get-KeyText (Get-Subject $_.body.observation.kind))); session = $_.body.session; source = $_.body.observation.source; verdict = $_.body.verdict.decision; risk = $_.body.risk.level } })
      all_exact_keys_of_the_simulator = ($observed -and ($exact.Count -eq $obs.Count))
      all_records_carry_the_simulators_session = ($observed -and ($inSession.Count -eq $obs.Count))
      identity = @($ids | Select-Object -First 1)
      identity_resolved_for_all = ($observed -and ($resolved.Count -eq $obs.Count))
      prompts_for_these_records = $promptedHere
      open_prompts_same_capability = $covering
      note = $note
      pass = $ok
    }
    if ($s.name -eq 'kbd-poll') { $bDetail[$s.name].f24_injected = [bool]$InjectF24; $bDetail[$s.name].helper_exit = $helperExit }
  }
  Add-Check 'b.simulator_records_exact_keys_session_identity_prompts' $bPass ([ordered]@{ own_session = $ownSession; scenarios = $bDetail; simulator_prompts_open = @($simPrompts | ForEach-Object { [ordered]@{ seq = $_.seq; capability = $_.capability; timing = $_.timing; offers = $_.offers; withheld = $_.withheld } }); other_programs_prompts_open = ($prompts.Count - $simPrompts.Count) })
  # With the filtering platform working, an After prompt offers "restrict network" and withholds nothing.
  $afterSim = @($simPrompts | Where-Object { $_.timing -eq 'after' })
  $withheldA = @($afterSim | Where-Object { @($_.withheld).Count -gt 0 })
  $offeringRestrict = @($afterSim | Where-Object { @(@($_.offers) | Where-Object { $_.capability -eq 'net' -and $_.decision -eq 'deny' }).Count -gt 0 })
  Add-Check 'b.open_prompts_resent_after_welcome_and_nothing_withheld_with_wfp_working' (($afterSim.Count -gt 0) -and ($withheldA.Count -eq 0) -and ($offeringRestrict.Count -eq $afterSim.Count)) ([ordered]@{
      after_prompts_of_the_simulator_seen_after_welcome = $afterSim.Count; with_withheld_offers = $withheldA.Count; offering_restrict_network = $offeringRestrict.Count
    })
  # Journaled, never asked about: a hook that cannot see keystrokes, a Raw Input removal, a read of one's own data.
  $promptSeqs = @($prompts | ForEach-Object { [long]$_.seq })
  $notAskedRow = {
    param($rec)
    $v = $rec.body.verdict
    [ordered]@{
      seq = $rec.seq; kind = $rec.body.observation.kind.type; level = $rec.body.risk.level
      verdict = $(if ($v) { $v.decision } else { $null }); not_asked = $(if ($v) { $v.not_asked } else { $null })
      prompted = ($promptSeqs -contains [long]$rec.seq)
    }
  }
  $mouseRecs = @(Get-SimRecords $mouseRun.Keys | Where-Object { $_.body.observation.kind.type -eq 'windows_hook' })
  $mouseRows = @($mouseRecs | ForEach-Object { & $notAskedRow $_ })
  $mouseOk = ($mouseRun.Exit -eq 0) -and ($mouseRows.Count -ge 1) -and (@($mouseRows | Where-Object { $_.level -ne 'info' -or $_.prompted -or ($_.verdict -eq 'ask' -and -not $_.not_asked) }).Count -eq 0)
  $rawRecs = @(Get-SimRecords $runs['kbd-raw'].Keys | Where-Object { $_.body.observation.kind.type -eq 'raw_input_registration' })
  $rawRemoval = @($rawRecs | Where-Object { ([long]$_.body.observation.kind.flags -band 1) -ne 0 } | ForEach-Object { & $notAskedRow $_ })
  $rawAdd = @($rawRecs | Where-Object { ([long]$_.body.observation.kind.flags -band 1) -eq 0 } | ForEach-Object { & $notAskedRow $_ })
  $rawOk = ($rawRemoval.Count -ge 1) -and (@($rawRemoval | Where-Object { $_.level -ne 'info' -or $_.prompted -or ($_.verdict -eq 'ask' -and -not $_.not_asked) }).Count -eq 0)
  $isoReads = @(Get-SimRecords $runs['clip-isolated'].Keys | Where-Object { $_.body.observation.kind.type -eq 'clipboard_read' })
  $ownReads = @($isoReads | Where-Object { $_.body.observation.kind.owner -and ((Get-KeyText $_.body.observation.kind.owner) -eq (Get-KeyText $_.body.observation.kind.caller)) } | ForEach-Object { & $notAskedRow $_ })
  $ownOk = ($ownReads.Count -ge 1) -and (@($ownReads | Where-Object { $_.not_asked -ne 'prompt.own_data' -or $_.prompted }).Count -eq 0)
  Add-Check 'b.non_keyboard_acts_and_own_data_are_journaled_without_a_prompt' ($mouseOk -and $rawOk -and $ownOk) ([ordered]@{
      mouse_ll_hook = [ordered]@{ sim_exit = $mouseRun.Exit; process_keys = @($mouseRun.Keys | ForEach-Object { Get-KeyAlias $_ }); records = $mouseRows; pass = $mouseOk }
      raw_input = [ordered]@{ registrations = $rawAdd; removals = $rawRemoval; pass = $rawOk }
      clipboard_read_of_own_data = [ordered]@{ reads_in_clip_isolated = $isoReads.Count; own_data_reads = $ownReads; pass = $ownOk }
    })

  # ------------------------------------------------------------ (c) decide: restrict network, block, allow 10 minutes
  $clipPrompt = @($simPrompts | Where-Object { $_.capability -eq 'clip.read' }) | Select-Object -First 1
  $restrictIndex = -1
  if ($clipPrompt) { for ($i = 0; $i -lt @($clipPrompt.offers).Count; $i++) { $o = @($clipPrompt.offers)[$i]; if ($o.capability -eq 'net' -and $o.decision -eq 'deny') { $restrictIndex = $i } } }
  if ($restrictIndex -lt 0) { throw 'no clipboard prompt of r13-sim offers "restrict network"' }
  $before = @(Get-SvcEvents $svc | Where-Object { $_.event -eq 'wfp_block_set' }).Count
  $d1 = Invoke-Ctl @('decide', '--seq', "$($clipPrompt.seq)", '--offer', "$restrictIndex") 20
  $d1r = @($d1.Lines | Where-Object { $_.type -eq 'decision_result' }) | Select-Object -Last 1
  $deadline = (Get-Date).AddSeconds(10); $blockEv = $null
  while ((Get-Date) -lt $deadline) {
    $blockEv = @(Get-SvcEvents $svc | Where-Object { $_.event -eq 'wfp_block_set' }) | Select-Object -Skip $before | Where-Object { $_.filters_added -gt 0 } | Select-Object -First 1
    if ($blockEv) { break }; Start-Sleep -Milliseconds 300
  }
  $wfpBlocked = Get-WfpCount
  $rules = Invoke-Ctl @('rules') 20
  $rr = @($rules.Lines | Where-Object { $_.type -eq 'rules' }) | Select-Object -First 1
  $denyRules = @($rr.rules | Where-Object { $_.capability -eq 'net' -and $_.decision -eq 'deny' -and (Test-SamePath $_.subject.app $SimExe) })
  Add-Check 'c.decide_restrict_network_adds_deny_rule_and_wfp_filter' (($d1.Exit -eq 0) -and (-not $d1r.error) -and $blockEv -and ($denyRules.Count -ge 1) -and ($wfpBlocked -gt 0)) ([ordered]@{ prompt_seq = $clipPrompt.seq; offer = $restrictIndex; ctl_exit = $d1.Exit; result = $d1r; rule = (Get-RuleSummary (@($denyRules) | Select-Object -First 1)); wfp_block_set = $blockEv; wfp_state_matches = $wfpBlocked })

  $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
  $listener.Start()
  $port = $listener.LocalEndpoint.Port
  $n1 = Invoke-Sim @('net-connect', '--port', "$port", '--timeout-ms', '2000') 30
  $step1 = @($n1.Report.steps | Where-Object { $_.api -eq 'connect' }) | Select-Object -First 1
  Start-Sleep -Milliseconds 300
  $accepted1 = $listener.Pending()
  Start-Sleep -Seconds 3
  $netRecs = @(Get-SimRecords $n1.Keys | Where-Object { $_.body.observation.kind.type -eq 'network_attempt' })
  $attributed = $netRecs.Count -gt 0
  if (-not $attributed) {
    # Diagnosis only: the platform names the program file, and a record without a process is found by its port.
    $netRecs = @(Get-Records @('"type":"network_attempt"') | Where-Object { $_.body.observation.kind.remote_port -eq $port })
  }
  $prompts2 = @(Get-OpenPrompts)
  $beforePrompt = @($prompts2 | Where-Object { $_.timing -eq 'before' -and (Test-SamePath $_.app.path $SimExe) }) | Select-Object -First 1
  $nr = $netRecs | Select-Object -First 1
  $nrSubject = $(if ($nr) { Get-KeyText $nr.body.observation.kind.process } else { $null })
  Add-Check 'c.blocked_attempt_attributed_to_the_simulator_process' ($attributed -and $nr -and ($n1.Keys -contains $nrSubject) -and ($null -ne $nr.body.session) -and ([int]$nr.body.session -eq $ownSession)) ([ordered]@{
      subject = (Get-KeyAlias $nrSubject); subject_is_the_simulator = ($n1.Keys -contains $nrSubject); session = $(if ($nr) { $nr.body.session } else { $null }); own_session = $ownSession
    })
  Add-Check 'c.blocked_connect_refused_journalled_with_before_prompt' (($step1.ok -eq $false) -and (-not $accepted1) -and ($nr.body.observation.kind.blocked -eq $true) -and $beforePrompt -and ($beforePrompt.seq -eq $nr.seq)) ([ordered]@{
      connect = [ordered]@{ ok = $step1.ok; last_error = $step1.last_error }; reached_listener = $accepted1
      record = $(if ($nr) { [ordered]@{ seq = $nr.seq; kind = $nr.body.observation.kind.type; blocked = $nr.body.observation.kind.blocked; existing_connection = $nr.body.observation.kind.existing_connection; subject = (Get-KeyAlias (Get-KeyText $nr.body.observation.kind.process)); subject_is_the_simulator = ($n1.Keys -contains (Get-KeyText $nr.body.observation.kind.process)); remote_address = $nr.body.observation.kind.remote_address; identity = (Get-Identity $nr) } } else { $null })
      before_prompt = $(if ($beforePrompt) { [ordered]@{ seq = $beforePrompt.seq; offers = $beforePrompt.offers; on_timeout = $beforePrompt.on_timeout } } else { $null })
    })

  $allowIndex = -1
  if ($beforePrompt) { for ($i = 0; $i -lt @($beforePrompt.offers).Count; $i++) { $o = @($beforePrompt.offers)[$i]; if ($o.decision -eq 'allow' -and $o.term.type -eq 'until') { $allowIndex = $i } } }
  $before2 = @(Get-SvcEvents $svc | Where-Object { $_.event -eq 'wfp_block_set' }).Count
  $d2 = $null; $d2r = $null; $unblockEv = $null
  if ($allowIndex -ge 0) {
    $d2 = Invoke-Ctl @('decide', '--seq', "$($beforePrompt.seq)", '--offer', "$allowIndex") 20
    $d2r = @($d2.Lines | Where-Object { $_.type -eq 'decision_result' }) | Select-Object -Last 1
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
      $unblockEv = @(Get-SvcEvents $svc | Where-Object { $_.event -eq 'wfp_block_set' }) | Select-Object -Skip $before2 | Where-Object { $_.filters_removed -gt 0 } | Select-Object -First 1
      if ($unblockEv) { break }; Start-Sleep -Milliseconds 300
    }
  }
  $wfpAfterAllow = Get-WfpCount
  $n2 = Invoke-Sim @('net-connect', '--port', "$port", '--timeout-ms', '2000') 30
  $step2 = @($n2.Report.steps | Where-Object { $_.api -eq 'connect' }) | Select-Object -First 1
  Start-Sleep -Milliseconds 300
  $accepted2 = $listener.Pending()
  if ($accepted2) { $c = $listener.AcceptTcpClient(); $c.Close() }
  Add-Check 'c.allow_for_10_minutes_removes_block_and_connect_succeeds' (($allowIndex -ge 0) -and ($d2.Exit -eq 0) -and (-not $d2r.error) -and $unblockEv -and ($step2.ok -eq $true) -and $accepted2) ([ordered]@{
      offer = $allowIndex; ctl_exit = $(if ($d2) { $d2.Exit } else { $null }); result = $d2r; wfp_block_set = $unblockEv; wfp_state_matches_after = $wfpAfterAllow
      connect = [ordered]@{ ok = $step2.ok; last_error = $step2.last_error }; reached_listener = $accepted2
    })
  $listener.Stop(); $listener = $null

  # ------------------------------------------------------------ GetRules paging (the restriction + its exception)
  $one = Invoke-Ctl @('rules') 20
  $onePages = @($one.Lines | Where-Object { $_.type -eq 'rules' })
  $allIds = @($onePages | ForEach-Object { @($_.rules) | ForEach-Object { [long]$_.id } })
  $paged = Invoke-Ctl @('rules', '--limit', '1') 30
  $pages = @($paged.Lines | Where-Object { $_.type -eq 'rules' })
  $pageInfo = @($pages | ForEach-Object { [ordered]@{ ids = @(@($_.rules) | ForEach-Object { [long]$_.id }); more = $_.more } })
  $pagedIds = @($pageInfo | ForEach-Object { $_.ids } | ForEach-Object { $_ })
  $ascending = $true; for ($i = 1; $i -lt $pagedIds.Count; $i++) { if ($pagedIds[$i] -le $pagedIds[$i - 1]) { $ascending = $false } }
  $moreOk = ($pageInfo.Count -ge 1) -and (-not $pageInfo[-1].more) -and (@($pageInfo | Select-Object -SkipLast 1 | Where-Object { -not $_.more }).Count -eq 0)
  $sizesOk = @($pageInfo | Where-Object { @($_.ids).Count -ne 1 }).Count -eq 0
  Add-Check 'c.rules_are_paged_by_id_with_more' (($one.Exit -eq 0) -and ($paged.Exit -eq 0) -and ($onePages.Count -eq 1) -and ($allIds.Count -ge 2) -and ($pages.Count -eq $allIds.Count) -and $sizesOk -and $moreOk -and $ascending -and (($pagedIds -join ',') -eq ($allIds -join ','))) ([ordered]@{
      rules = $allIds.Count; one_page_more = $(if ($onePages) { $onePages[0].more } else { $null }); pages_with_limit_1 = $pageInfo; ids_ascending = $ascending
    })

  # ------------------------------------------------------------ (f) flood of failed clipboard reads
  $ops = (@(1..32 | ForEach-Object { 'read-missing' }) -join ',')
  $idle0 = Get-ProcessSample $svcPid; Start-Sleep -Seconds 3; $idle1 = Get-ProcessSample $svcPid
  $samples = New-Object System.Collections.ArrayList
  $flood = New-Object System.Collections.ArrayList
  $floodEnd = (Get-Date).AddSeconds(6)
  $probe = $null; $statusMs = New-Object System.Collections.ArrayList
  $s0 = Get-ProcessSample $svcPid; $null = $samples.Add($s0)
  $active = New-Object System.Collections.ArrayList
  $nextSample = Get-Date; $probeAt = (Get-Date).AddSeconds(2)
  while ((Get-Date) -lt $floodEnd) {
    foreach ($a in @($active)) { if ($a.Proc.HasExited) { $null = $flood.Add((Wait-Async $a 1)); $active.Remove($a) } }
    while ($active.Count -lt 4) { $null = $active.Add((Start-Async $SimExe @('clip-isolated', '--ops', $ops, '--time-limit-ms', '10000'))) }
    if ((Get-Date) -ge $nextSample) { $x = Get-ProcessSample $svcPid; if ($x) { $null = $samples.Add($x) }; $nextSample = (Get-Date).AddMilliseconds(250) }
    if (-not $probe -and (Get-Date) -ge $probeAt) {
      $probe = Invoke-Sim @('kbd-raw', '--hold-ms', '50', '--time-limit-ms', '10000') 30
      $sw = [Diagnostics.Stopwatch]::StartNew(); $null = Get-Heartbeat; $null = $statusMs.Add($sw.ElapsedMilliseconds)
    }
    Start-Sleep -Milliseconds 20
  }
  foreach ($a in @($active)) { $null = $flood.Add((Wait-Async $a 20)) }
  $s1 = Get-ProcessSample $svcPid; $null = $samples.Add($s1)
  Start-Sleep -Seconds 3
  $s2 = Get-ProcessSample $svcPid
  $floodRuns = @($flood | ForEach-Object { ConvertTo-SimResult $_ })
  $floodChildKeys = @($floodRuns | ForEach-Object { @($_.Report.children) | ForEach-Object { "$($_.pid):$($_.process_created_filetime)" } })
  $readCalls = $floodRuns.Count * 32
  $floodRecs = @(Get-SimRecords $floodChildKeys | Where-Object { $_.body.observation.kind.type -eq 'clipboard_read' })
  $foldedCalls = 0; foreach ($r in $floodRecs) { $foldedCalls += [int]$r.body.observation.kind.calls }
  $probeRecs = @(Get-SimRecords $probe.Keys | Where-Object { $_.body.observation.kind.type -eq 'raw_input_registration' })
  $peakWs = ($samples | Measure-Object -Property Ws -Maximum).Maximum
  $peakPriv = ($samples | Measure-Object -Property Priv -Maximum).Maximum
  $hbAfter = Get-Heartbeat
  $clipLost = @($hbAfter.sources | Where-Object { $_.source -eq 'win32k_clipboard' })[0]
  $measure.flood = [ordered]@{
    duration_s = 6; parallel_simulators = 4; simulator_runs = $floodRuns.Count; failed_reads_requested = $readCalls
    clipboard_read_records = $floodRecs.Count; calls_folded_into_them = $foldedCalls
    idle_cpu_percent_of_one_core = (Get-CpuPercent $idle0 $idle1)
    flood_cpu_percent_of_one_core = (Get-CpuPercent $s0 $s1)
    after_flood_cpu_percent_of_one_core = (Get-CpuPercent $s1 $s2)
    logical_processors = [Environment]::ProcessorCount
    working_set_mb = [ordered]@{ idle = [math]::Round($idle1.Ws / 1MB, 1); peak = [math]::Round($peakWs / 1MB, 1); after = [math]::Round($s2.Ws / 1MB, 1) }
    private_mb = [ordered]@{ idle = [math]::Round($idle1.Priv / 1MB, 1); peak = [math]::Round($peakPriv / 1MB, 1); after = [math]::Round($s2.Priv / 1MB, 1) }
    threads = $s2.Threads; handles = $s2.Handles
    status_round_trip_ms_during_flood = @($statusMs)
    clipboard_source_after = [ordered]@{ state = $clipLost.state; lost_events = $clipLost.lost_events; reason = $clipLost.reason }
  }
  Add-Check 'f.flood_other_events_still_processed' (($probeRecs.Count -ge 1) -and ($floodRuns.Count -gt 0) -and ($statusMs.Count -ge 1) -and -not $svc.Proc.HasExited) ([ordered]@{ probe_kbd_raw_records = $probeRecs.Count; probe_identity = @($probeRecs | ForEach-Object { Get-Identity $_ } | Select-Object -First 1); measurements = $measure.flood })

  # ------------------------------------------------------------ watchdog: a sensor whose session is stopped from outside
  $victim = "RADAR13-clipboard-$svcPid"
  $sensorEventsBefore = @(Get-SvcEvents $svc | Where-Object { $_.event -eq 'sensors' }).Count
  $stopAt = Get-Date
  cmd /c "logman stop $victim -ets >nul 2>&1" | Out-Null
  $goneSeen = -not (@(Get-EtwSessions) -contains $victim)
  $deadline = (Get-Date).AddSeconds(20); $back = $false; $failedSeen = $null; $workingAgain = $null
  while ((Get-Date) -lt $deadline) {
    $evs = @(Get-SvcEvents $svc | Where-Object { $_.event -eq 'sensors' }) | Select-Object -Skip $sensorEventsBefore
    foreach ($e in $evs) {
      $c = @($e.sensors | Where-Object { $_.source -eq 'win32k_clipboard' })[0]
      # The board is printed once per second, so a short failed state may only show as a failure count.
      if (($c.state -eq 'failed' -or [int]$c.failures -ge 1) -and -not $failedSeen) { $failedSeen = [ordered]@{ state = $c.state; reason = $c.reason; failures = $c.failures } }
      if ($c.state -eq 'working' -and [int]$c.failures -ge 1) { $workingAgain = [ordered]@{ state = $c.state; failures = $c.failures; session = (Hide-Pid $c.session) } }
    }
    if ($workingAgain -and (@(Get-EtwSessions) -contains $victim)) { $back = $true; break }
    Start-Sleep -Milliseconds 300
  }
  $restartSeconds = [math]::Round(((Get-Date) - $stopAt).TotalSeconds, 1)
  Start-Sleep -Seconds 2
  $hbW = Get-Heartbeat
  $clipW = @($hbW.sources | Where-Object { $_.source -eq 'win32k_clipboard' })[0]
  $transitions = @(Get-Records @('"source":"win32k_clipboard","from"') | Where-Object { $_.body.observation.kind.type -eq 'source_state_changed' -and $_.body.observation.kind.source -eq 'win32k_clipboard' } | ForEach-Object { [ordered]@{ seq = $_.seq; from = $_.body.observation.kind.from; to = $_.body.observation.kind.to; reason = $_.body.observation.kind.reason } })
  $gaps = @(Get-Records @('"type":"coverage_gap"') | Where-Object { $_.body.observation.kind.source -eq 'win32k_clipboard' } | ForEach-Object { [ordered]@{ seq = $_.seq; reason = $_.body.observation.kind.reason; lost_events = $_.body.observation.kind.lost_events; ms = ($_.body.observation.kind.to_utc_ms - $_.body.observation.kind.from_utc_ms) } })
  Add-Check 'a.watchdog_restarts_a_sensor_whose_session_was_stopped' ($goneSeen -and $back -and ($clipW.state -eq 'working')) ([ordered]@{
      session_gone_after_external_stop = $goneSeen; failure_reported = $failedSeen; working_again = $workingAgain; seconds_until_back = $restartSeconds
      heartbeat_after = [ordered]@{ state = $clipW.state; reason = $clipW.reason }; journal_state_changes = $transitions; journal_coverage_gaps = $gaps
    })

  # ------------------------------------------------------------ clean stop + (d)
  $stopA = Stop-Svc $svc
  $stoppedA = @(Get-SvcEvents $svc | Where-Object { $_.event -eq 'stopped' }) | Select-Object -Last 1
  $stoppingA = Get-StoppingEvent $svc
  $etwA = @(Get-EtwSessions); $wfpA = Get-WfpCount
  $verA = Invoke-Verify
  $svcStopA = Get-LastServiceStop
  Add-Check 'd.clean_stop_journal_verifies_no_etw_no_wfp' (($stopA.Exit -eq 0) -and $stoppedA.clean -and ($verA.Exit -eq 0) -and $verA.Report.anchored -and ($etwA.Count -eq 0) -and ($wfpA -eq 0)) ([ordered]@{
      exit_code = $stopA.Exit; control_reply = $stopA.Reply; stopped = [ordered]@{ reason = $stoppedA.reason; clean = $stoppedA.clean; anchor_seq = $stoppedA.anchor.seq; etw_sessions_left = @($stoppedA.etw_sessions_left | ForEach-Object { Hide-Pid $_ }); core = $stoppedA.core; runtime = $stoppedA.runtime; inbound = $stoppedA.inbound }
      wfp_closed = (@(Get-SvcEvents $svc | Where-Object { $_.event -eq 'wfp_closed' }) | Select-Object -Last 1 | ForEach-Object { [ordered]@{ other_filters = $_.other_filters; classifier = $_.classifier; keywords = $_.keywords } })
      verify = (Get-VerifySummary $verA); etw_sessions_after = $etwA.Count; wfp_matches_after = $wfpA
    })
  Add-Check 'd.ctl_shutdown_journals_service_stop_requested' (($svcStopA.body.reason -eq 'service.stop_requested') -and ($stoppingA.cause -eq 'control_pipe') -and ($stoppingA.reason -eq 'service.stop_requested') -and ($stoppedA.reason -eq 'service.stop_requested')) ([ordered]@{
      service_stop = [ordered]@{ seq = $svcStopA.seq; reason = $svcStopA.body.reason }; stopping = [ordered]@{ cause = $stoppingA.cause; reason = $stoppingA.reason }; stopped_reason = $stoppedA.reason
    })

  # ============================================================ phase B: taskkill /F
  $svc = Start-Svc @() 'B'
  $null = Wait-Ready $svc
  $pidB = $svc.Proc.Id
  Start-Sleep -Seconds 2
  $null = cmd /c "taskkill /F /PID $pidB 2>&1"
  $null = $svc.Proc.WaitForExit(10000)
  Start-Sleep -Milliseconds 500
  $etwB = @(Get-EtwSessions); $wfpB = Get-WfpCount
  $orphansB = @($etwB | Where-Object { $_ -like "RADAR13-*-$pidB" })
  Add-Check 'd.after_taskkill_wfp_objects_gone_etw_sessions_orphaned' (($wfpB -eq 0) -and $svc.Proc.HasExited) ([ordered]@{ exit_code = $svc.Proc.ExitCode; wfp_matches_after = $wfpB; etw_sessions_left_by_the_killed_process = @($orphansB | ForEach-Object { Hide-Pid $_ }) })

  # ============================================================ phase C: next start cleans up; deliberate panic
  $svc = Start-Svc @('--test-panic-after-s', '12') 'C'
  $startedC = Wait-Ready $svc
  $pidC = $svc.Proc.Id
  $startC = Get-LastServiceStart
  $verC = Invoke-Verify
  Add-Check 'd.next_start_stops_orphans_and_journals_the_gap' ((@($orphansB | Where-Object { @($startedC.etw_orphans_stopped) -notcontains $_ }).Count -eq 0) -and ($startC.body.previous_run_closed_cleanly -eq $false) -and ($null -ne $startC.body.gap_from_utc_ms) -and ($verC.Exit -eq 0)) ([ordered]@{
      etw_orphans_stopped = @($startedC.etw_orphans_stopped | ForEach-Object { Hide-Pid $_ }); service_start =[ordered]@{ seq = $startC.seq; previous_run_closed_cleanly = $startC.body.previous_run_closed_cleanly; gap_from_utc_ms = $startC.body.gap_from_utc_ms }
      journal_at_open = $startedC.journal; verify = (Get-VerifySummary $verC)
    })
  # The start after the killed run says why there is a gap, and rebuilds coverage from the two earlier runs (A, B).
  $rebuiltC = $startedC.coverage_rebuilt
  Add-Check 'd.unclean_start_carries_its_reason_and_rebuilds_coverage' (($startC.body.reason -eq 'service.unclean_stop') -and $rebuiltC -and ([int]$rebuiltC.runs -eq 2)) ([ordered]@{
      service_start_reason = $startC.body.reason; coverage_rebuilt = $(if ($rebuiltC) { [ordered]@{ runs = $rebuiltC.runs; records = $rebuiltC.records; known_since_set = ($null -ne $rebuiltC.known_since_utc_ms) } } else { $null })
    })
  $exitedC = $svc.Proc.WaitForExit(40000)
  Start-Sleep -Milliseconds 500
  $etwC = @(Get-EtwSessions); $wfpC = Get-WfpCount
  $verC2 = Invoke-Verify
  $stderrC = (Read-Shared $svc.Err)
  $stoppedC = @(Get-SvcEvents $svc | Where-Object { $_.event -eq 'stopped' }) | Select-Object -Last 1
  $svcStopC = Get-LastServiceStop
  Add-Check 'd.coordinator_panic_stops_every_etw_session_and_wfp_session' ($exitedC -and ($svc.Proc.ExitCode -eq 3) -and (@($etwC | Where-Object { $_ -like "RADAR13-*-$pidC" }).Count -eq 0) -and ($wfpC -eq 0) -and ($verC2.Exit -eq 0)) ([ordered]@{
      exit_code = $(if ($exitedC) { $svc.Proc.ExitCode } else { $null }); panic_reported = ($stderrC -match 'coordinator panicked'); etw_sessions_after = $etwC.Count; wfp_matches_after = $wfpC; verify = (Get-VerifySummary $verC2)
    })
  Add-Check 'd.contained_panic_journals_service_stop_fatal' (($svcStopC.body.reason -eq 'service.stop_fatal') -and ($svcStopC.seq -gt $startC.seq) -and ($stoppedC.reason -eq 'service.stop_fatal') -and ($stoppedC.clean -eq $false) -and ($stoppedC.core_stopped -eq $true) -and $verC2.Report.anchored) ([ordered]@{
      service_stop = [ordered]@{ seq = $svcStopC.seq; reason = $svcStopC.body.reason }; stopped = [ordered]@{ reason = $stoppedC.reason; clean = $stoppedC.clean; core_stopped = $stoppedC.core_stopped; anchor_seq = $stoppedC.anchor.seq }; anchored = $verC2.Report.anchored
    })

  # ============================================================ phase D: clean run after the panic
  $svc = Start-Svc @() 'D'
  $startedD = Wait-Ready $svc
  $startD = Get-LastServiceStart
  # Where the journal starts and when the service did not run, as the window gets them (Activity).
  $act = Invoke-Ctl @('activity', '--minutes', '30') 20
  $actLine = @($act.Lines | Where-Object { $_.type -eq 'activity' }) | Select-Object -Last 1
  $firstRec = @(Get-Records @('"seq":1,')) | Where-Object { [long]$_.seq -eq 1 } | Select-Object -First 1
  $startsAll = @(Get-Records @('"type":"service_start"'))
  $stopsAll = @(Get-Records @('"type":"service_stop"'))
  $down = @($(if ($actLine) { @($actLine.downtime) | Where-Object { $_ } } else { @() }))
  $wantDown = @(
    [ordered]@{ clean = $true; reason = 'service.stop_requested'; from = $(if ($stopsAll.Count -ge 1) { [long]$stopsAll[0].at.utc_ms } else { $null }); to = $(if ($startsAll.Count -ge 2) { [long]$startsAll[1].at.utc_ms } else { $null }) },
    [ordered]@{ clean = $false; reason = 'service.unclean_stop'; from = $(if ($startsAll.Count -ge 3) { $startsAll[2].body.gap_from_utc_ms } else { $null }); to = $(if ($startsAll.Count -ge 3) { [long]$startsAll[2].at.utc_ms } else { $null }) },
    [ordered]@{ clean = $false; reason = 'service.stop_fatal'; from = $(if ($stopsAll.Count -ge 2) { [long]$stopsAll[1].at.utc_ms } else { $null }); to = $(if ($startsAll.Count -ge 4) { [long]$startsAll[3].at.utc_ms } else { $null }) }
  )
  $downRows = New-Object System.Collections.ArrayList
  $downOk = ($down.Count -eq $wantDown.Count) -and ($startsAll.Count -eq 4) -and ($stopsAll.Count -eq 2)
  for ($i = 0; $i -lt $down.Count; $i++) {
    $d = $down[$i]; $w = $(if ($i -lt $wantDown.Count) { $wantDown[$i] } else { $null })
    $match = $w -and ($d.clean -eq $w.clean) -and ($d.reason -eq $w.reason) -and ($null -ne $w.from) -and ([long]$d.from_utc_ms -eq [long]$w.from) -and ([long]$d.to_utc_ms -eq [long]$w.to)
    if (-not $match) { $downOk = $false }
    $null = $downRows.Add([ordered]@{ clean = $d.clean; reason = $d.reason; seconds = [math]::Round(([long]$d.to_utc_ms - [long]$d.from_utc_ms) / 1000.0, 1); bounds_match_the_journal = [bool]$match })
  }
  $js = $(if ($actLine) { $actLine.journal_start } else { $null })
  $jsOk = $js -and $firstRec -and ([long]$js.seq -eq 1) -and ([long]$js.utc_ms -eq [long]$firstRec.at.utc_ms)
  $rebuiltD = $startedD.coverage_rebuilt
  Add-Check 'd.activity_names_the_journal_start_and_each_downtime' (($act.Exit -eq 0) -and $jsOk -and $downOk -and ($null -eq $startD.body.reason) -and $rebuiltD -and ([int]$rebuiltD.runs -eq 3)) ([ordered]@{
      ctl_exit = $act.Exit; journal_start_is_record_1_at_its_time = [bool]$jsOk; downtime = @($downRows); expected = @($wantDown | ForEach-Object { [ordered]@{ clean = $_.clean; reason = $_.reason } })
      service_start_reason = $startD.body.reason; coverage_rebuilt_runs = $(if ($rebuiltD) { $rebuiltD.runs } else { $null }); journal_service_starts = $startsAll.Count; journal_service_stops = $stopsAll.Count
    })
  $stopD = Stop-Svc $svc
  $etwD = @(Get-EtwSessions); $wfpD = Get-WfpCount
  $verD = Invoke-Verify
  # The contained panic closed the journal with ServiceStop (fatal), so this start reports no gap.
  Add-Check 'd.after_contained_panic_no_gap_then_clean_stop_verifies' (($startD.body.previous_run_closed_cleanly -eq $true) -and ($null -eq $startD.body.gap_from_utc_ms) -and ($stopD.Exit -eq 0) -and ($verD.Exit -eq 0) -and $verD.Report.anchored -and ($etwD.Count -eq 0) -and ($wfpD -eq 0)) ([ordered]@{
      service_start = [ordered]@{ seq = $startD.seq; previous_run_closed_cleanly = $startD.body.previous_run_closed_cleanly; gap_from_utc_ms = $startD.body.gap_from_utc_ms }
      exit_code = $stopD.Exit; verify = (Get-VerifySummary $verD); etw_sessions_after = $etwD.Count; wfp_matches_after = $wfpD
    })
  # The Event Log witness belongs to the installed journal: asking for it with a developer journal is refused as a
  # usage error before anything is read, and says why.
  $vw = Invoke-Tool $SvcExe @('verify-journal', '--data-dir', $Data, '--event-log') 120
  $vwQuiet = [string]::IsNullOrWhiteSpace([string]$vw.Out)
  $vwNamed = ([string]$vw.Err).Contains('--event-log needs --installed')
  $witOk = ($vw.Exit -eq 2) -and $vwQuiet -and $vwNamed
  Add-Check 'd.event_log_witness_is_refused_for_a_developer_journal' $witOk ([ordered]@{
      exit_code = $vw.Exit; stdout_empty = $vwQuiet; names_the_rule = $vwNamed
    })

  # ============================================================ phase E: --no-wfp on a fresh data directory
  $Data = Join-Path $Work 'data-nowfp'
  $svc = Start-Svc @('--no-wfp') 'E'
  $startedE = Wait-Ready $svc
  $wfpStateE = @($startedE.sensors | Where-Object { $_.source -eq 'wfp' }) | Select-Object -First 1
  $runsE = [ordered]@{}
  foreach ($s in @(@('kbd-hook', '--type', 'll', '--hold-ms', '100'), @('clip-read-locale'))) {
    $runsE[$s[0]] = Invoke-Sim ($s + @('--time-limit-ms', '10000')) 30
    Start-Sleep -Milliseconds 300
  }
  Start-Sleep -Seconds 3
  $promptsE = @(Get-OpenPrompts | Where-Object { (Test-SamePath $_.app.path $SimExe) -and $_.timing -eq 'after' })
  $withheldE = @($promptsE | Where-Object { Test-WithheldRestriction $_ })
  $wfpEtwE = Get-WfpCount
  $stopE = Stop-Svc $svc
  $svcStopE = Get-LastServiceStop
  Add-Check 'nowfp.restrict_network_is_withheld_with_its_reason' (($promptsE.Count -gt 0) -and ($withheldE.Count -eq $promptsE.Count) -and ($wfpEtwE -eq 0) -and ($stopE.Exit -eq 0) -and ($svcStopE.body.reason -eq 'service.stop_requested')) ([ordered]@{
      wfp_sensor = [ordered]@{ state = $wfpStateE.state; reason = $wfpStateE.reason }
      simulator_after_prompts = @($promptsE | ForEach-Object { [ordered]@{ seq = $_.seq; capability = $_.capability; offers = $_.offers; withheld = $_.withheld } })
      wfp_state_matches = $wfpEtwE; exit_code = $stopE.Exit; service_stop_reason = $svcStopE.body.reason
    })
  $svc = $null

  # ============================================================ phase S: ctl scan-events
  $kwBefore = Get-NetshKeywords
  if (-not $kwBefore.None -and -not $kwBefore.Bit) { throw "the net-event keywords must read 'none' or have bit 0x20 set before phase S, found '$($kwBefore.Line)'" }
  if ($kwBefore.Bit) {
    # ---------------------------------------------------------- `on` branch: the bit is set; nothing may change
    $ScanOnBranch = $true
    $want = Get-KeywordsText $kwBefore
    $Data = $DataScanFresh
    $savedOn = Join-Path $DataScanFresh 'system-settings.json'
    $svc = Start-Svc @() 'S-on'
    $null = Wait-Ready $svc
    $o0 = Invoke-ScanEvents 'status'
    $o1 = Invoke-ScanEvents 'enable'
    $kwO1 = Get-NetshKeywords
    $savedO1 = Test-Path $savedOn
    $o2 = Invoke-ScanEvents 'disable'
    $kwO2 = Get-NetshKeywords
    [IO.File]::WriteAllText($savedOn, '{"schema":1,"setting":"wfp.net_event_keywords","original":"0x00000000","saved_utc_ms":1}', (New-Object Text.UTF8Encoding($false)))
    $o3 = Invoke-ScanEvents 'disable'
    $kwO3 = Get-NetshKeywords
    $plantedOn = Test-Path $savedOn
    $o4 = Invoke-ScanEvents 'status'
    $changesOn = @(Get-SettingChanges)
    $stopOn = Stop-Svc $svc
    $svc = $null
    $verOn = Invoke-Verify
    $sameLine = { param($k) $k.Line -eq $kwBefore.Line }
    $okO0 = ($o0.exit -eq 0) -and ($o0.outcome -eq 'status') -and ($o0.keywords -eq $want) -and ($o0.port_scan_bit -eq $true) -and ($null -eq $o0.saved_original) -and ($o0.wfp_inbound_state -eq 'working') -and ($o0.wfp_inbound_reason -eq 'ok')
    $okO1 = ($o1.exit -eq 0) -and ($o1.outcome -eq 'already_on') -and ($null -eq $o1.journal_seq) -and ($null -eq $o1.before) -and ($o1.port_scan_bit -eq $true) -and (-not $savedO1) -and (& $sameLine $kwO1)
    $okO2 = ($o2.exit -eq 1) -and ($o2.ok -eq $false) -and ($o2.error -eq 'no_saved_original') -and ($o2.port_scan_bit -eq $true) -and (& $sameLine $kwO2)
    $okO3 = ($o3.exit -eq 1) -and ($o3.ok -eq $false) -and ($o3.error -eq 'not_set_by_radar13') -and ($o3.saved_original -eq '0x00000000') -and ($o3.port_scan_bit -eq $true) -and $plantedOn -and (& $sameLine $kwO3)
    $okO4 = ($o4.exit -eq 0) -and ($o4.outcome -eq 'status') -and ($o4.keywords -eq $want) -and ($o4.wfp_inbound_state -eq 'working')
    Add-Check 'scan.on.status_enable_and_both_refused_disables_change_nothing' ($okO0 -and $okO1 -and $okO2 -and $okO3 -and $okO4) ([ordered]@{
        requests = @($o0, $o1, $o2, $o3, $o4); saved_file_after_enable = $savedO1; planted_file_left = $plantedOn
        netsh = [ordered]@{ at_start = $KwAtStart.Line; before = $kwBefore.Line; after_enable = $kwO1.Line; after_refused_disable = $kwO2.Line; after_refused_planted_disable = $kwO3.Line }
        steps_ok = [ordered]@{ status = $okO0; enable_already_on = $okO1; disable_no_saved_original = $okO2; disable_not_set_by_radar13 = $okO3; status_again = $okO4 }
      })
    Add-Check 'scan.on.nothing_journaled_and_the_journal_verifies' (($changesOn.Count -eq 0) -and ($stopOn.Exit -eq 0) -and ($verOn.Exit -eq 0) -and $verOn.Report.anchored -and ($kwBefore.Line -eq $KwAtStart.Line)) ([ordered]@{
        journal_changes = $changesOn.Count; exit_code = $stopOn.Exit; verify = (Get-VerifySummary $verOn); keywords_unchanged_since_the_start = ($kwBefore.Line -eq $KwAtStart.Line)
      })
  } else {
  # ---------------------------------------------------------- toggle branch: keywords `none`
  $ownSessionS = [int](Get-Process -Id $PID).SessionId
  # (a) fresh data directory, bit clear
  $Data = $DataScan
  $savedFile = Join-Path $DataScan 'system-settings.json'
  $svc = Start-Svc @() 'S1'
  $null = Wait-Ready $svc
  $ScanTouched = $true
  $a0 = Invoke-ScanEvents 'status'
  $a1 = Invoke-ScanEvents 'enable'
  $savedA1 = Read-SavedSetting $savedFile
  $kwA1 = Get-NetshKeywords
  $a2 = Invoke-ScanEvents 'status'
  $a3 = Invoke-ScanEvents 'disable'
  $savedA3 = Test-Path $savedFile
  $kwA3 = Get-NetshKeywords
  $a4 = Invoke-ScanEvents 'status'
  $changesA = @(Get-SettingChanges)
  $okA0 = ($a0.exit -eq 0) -and ($a0.outcome -eq 'status') -and ($a0.keywords -eq '0x00000000') -and ($a0.port_scan_bit -eq $false) -and ($null -eq $a0.saved_original) -and ($a0.wfp_inbound_state -eq 'partial') -and ($a0.wfp_inbound_reason -eq 'wfp.scan_events_off')
  $okA1 = ($a1.exit -eq 0) -and ($a1.outcome -eq 'enabled') -and ($a1.before -eq '0x00000000') -and ($a1.after -eq '0x00000020') -and ($null -ne $a1.journal_seq) -and ($a1.saved_original -eq '0x00000000') -and $savedA1 -and $savedA1.readable -and ($savedA1.original -eq '0x00000000') -and ($savedA1.setting -eq 'wfp.net_event_keywords') -and (-not $kwA1.None)
  $okA2 = ($a2.exit -eq 0) -and ($a2.outcome -eq 'status') -and ($a2.keywords -eq '0x00000020') -and ($a2.port_scan_bit -eq $true) -and ($a2.wfp_inbound_state -eq 'working') -and ($a2.wfp_inbound_reason -eq 'ok')
  $okA3 = ($a3.exit -eq 0) -and ($a3.outcome -eq 'disabled') -and ($a3.before -eq '0x00000020') -and ($a3.after -eq '0x00000000') -and ($null -ne $a3.journal_seq) -and ($null -eq $a3.saved_original) -and (-not $savedA3) -and $kwA3.None
  $okA4 = ($a4.exit -eq 0) -and ($a4.outcome -eq 'status') -and ($a4.port_scan_bit -eq $false) -and ($a4.wfp_inbound_state -eq 'partial') -and ($a4.wfp_inbound_reason -eq 'wfp.scan_events_off')
  Add-Check 'scan.a.status_enable_status_disable_status_on_a_fresh_data_directory' ($okA0 -and $okA1 -and $okA2 -and $okA3 -and $okA4) ([ordered]@{
      requests = @($a0, $a1, $a2, $a3, $a4); saved_file_after_enable = $savedA1; saved_file_left_after_disable = $savedA3
      netsh = [ordered]@{ before = $kwBefore.Line; after_enable = $kwA1.Line; after_disable = $kwA3.Line }
      steps_ok = [ordered]@{ status_off = $okA0; enable = $okA1; status_on = $okA2; disable = $okA3; status_off_again = $okA4 }
    })
  $byUser = @($changesA | Where-Object { ([int]$_.by_session -eq $ownSessionS) -and ($_.by_elevated -eq $true) -and ($_.setting -eq 'wfp.net_event_keywords') })
  $seqsOk = ($changesA.Count -eq 2) -and ($changesA[0].seq -eq $a1.journal_seq) -and ($changesA[1].seq -eq $a3.journal_seq)
  $valuesOk = ($changesA.Count -eq 2) -and ($changesA[0].before -eq '0x00000000') -and ($changesA[0].after -eq '0x00000020') -and ($changesA[1].before -eq '0x00000020') -and ($changesA[1].after -eq '0x00000000')
  Add-Check 'scan.a.both_changes_journaled_with_the_requesting_user' ($seqsOk -and $valuesOk -and ($byUser.Count -eq 2)) ([ordered]@{ own_session = $ownSessionS; journal = $changesA })

  # (b) bit set, a data directory without a saved original: disable is refused and changes nothing
  $b0 = Invoke-ScanEvents 'enable'
  $stopS1 = Stop-Svc $svc
  $Data = $DataScanFresh
  $svc = Start-Svc @() 'S2'
  $null = Wait-Ready $svc
  $b1 = Invoke-ScanEvents 'disable'
  $kwB1 = Get-NetshKeywords
  $b2 = Invoke-ScanEvents 'status'
  $freshSaved = Test-Path (Join-Path $DataScanFresh 'system-settings.json')
  # (b') a valid saved original planted by someone else: this data directory's journal does not show that RADAR-13
  # set the bit, so disable is refused with not_set_by_radar13; the bit and the planted file stay.
  $planted = Join-Path $DataScanFresh 'system-settings.json'
  [IO.File]::WriteAllText($planted, '{"schema":1,"setting":"wfp.net_event_keywords","original":"0x00000000","saved_utc_ms":1}', (New-Object Text.UTF8Encoding($false)))
  $b4 = Invoke-ScanEvents 'disable'
  $kwB4 = Get-NetshKeywords
  $plantedLeft = Test-Path $planted
  $changesFresh = @(Get-SettingChanges)
  $stopS2 = Stop-Svc $svc
  $okB = ($b0.outcome -eq 'enabled') -and ($stopS1.Exit -eq 0) -and ($b1.exit -eq 1) -and ($b1.ok -eq $false) -and ($b1.error -eq 'no_saved_original') -and ($b1.port_scan_bit -eq $true) -and (-not $kwB1.None) -and ($b2.port_scan_bit -eq $true) -and ($b2.wfp_inbound_state -eq 'working') -and (-not $freshSaved) -and ($changesFresh.Count -eq 0) -and ($stopS2.Exit -eq 0)
  Add-Check 'scan.b.disable_without_a_saved_original_is_refused_and_the_bit_stays' $okB ([ordered]@{
      requests = @($b0, $b1, $b2); netsh_after_refusal = $kwB1.Line; saved_file_created = $freshSaved; journal_changes = $changesFresh.Count
    })
  $okPlanted = ($b4.exit -eq 1) -and ($b4.ok -eq $false) -and ($b4.error -eq 'not_set_by_radar13') -and ($b4.port_scan_bit -eq $true) -and ($b4.saved_original -eq '0x00000000') -and (-not $kwB4.None) -and $plantedLeft -and ($changesFresh.Count -eq 0)
  Add-Check 'scan.b.disable_with_a_planted_saved_original_is_refused_and_the_bit_stays' $okPlanted ([ordered]@{
      request = $b4; netsh_after_refusal = $kwB4.Line; planted_file_left = $plantedLeft; journal_changes = $changesFresh.Count
    })

  # back to the value found: disable through the data directory that holds the saved original
  $Data = $DataScan
  $svc = Start-Svc @() 'S3'
  $null = Wait-Ready $svc
  $b3 = Invoke-ScanEvents 'disable'
  $kwB3 = Get-NetshKeywords
  $savedB3 = Test-Path $savedFile
  $stopS3 = Stop-Svc $svc
  $svc = $null
  $verS = Invoke-Verify
  $changesScan = @(Get-SettingChanges)
  $okRestore = ($b3.outcome -eq 'disabled') -and ($b3.before -eq '0x00000020') -and ($b3.after -eq '0x00000000') -and $kwB3.None -and (-not $savedB3) -and ($stopS3.Exit -eq 0) -and ($verS.Exit -eq 0) -and $verS.Report.anchored -and ($changesScan.Count -eq 4)
  Add-Check 'scan.b.disabled_through_the_saved_original_and_the_journal_verifies' $okRestore ([ordered]@{
      request = $b3; netsh_after = $kwB3.Line; saved_file_left = $savedB3; journal_changes = $changesScan; verify = (Get-VerifySummary $verS)
    })
  if ($kwB3.None) { $ScanTouched = $false }
  }   # end of the toggle branch

  # ------------------------------------------------------------ (e)
  $clipAfter = [R13E2eClip]::GetClipboardSequenceNumber()
  Add-Check 'e.interactive_clipboard_sequence_number_unchanged' ($clipBefore -eq $clipAfter) ([ordered]@{ before = $clipBefore; after = $clipAfter })
} catch {
  Add-Check 'script.completed_without_error' $false ([ordered]@{ error = "$_"; at = "$($_.InvocationInfo.ScriptLineNumber)" })
  if ($svc) { Write-Host '--- service stderr'; Write-Host (Read-Shared $svc.Err) }
} finally {
  if ($listener) { try { $listener.Stop() } catch {} }
  foreach ($p in $Started) { try { if (-not $p.HasExited) { $p.Kill(); $null = $p.WaitForExit(5000) } } catch {} }
  # Phase S failed while the bit may be set: disable it through the data directory with the saved original.
  $restore = $null
  if ($ScanTouched) {
    $kwNow = Get-NetshKeywords
    $restore = [ordered]@{ netsh_before = $kwNow.Line; request = $null; netsh_after = $null }
    if (-not $kwNow.None -and (Test-Path (Join-Path $DataScan 'system-settings.json'))) {
      try {
        $Data = $DataScan
        $svc = Start-Svc @() 'S-restore'
        $null = Wait-Ready $svc
        $restore.request = Invoke-ScanEvents 'disable'
        $null = Stop-Svc $svc
      } catch { $restore.error = "$_" }
      foreach ($p in $Started) { try { if (-not $p.HasExited) { $p.Kill(); $null = $p.WaitForExit(5000) } } catch {} }
    }
    $restore.netsh_after = (Get-NetshKeywords).Line
  }
  # The bit was set at the start but is clear now (the `on` branch must not have changed it): set it again through
  # the product path on a fresh data directory (`enable` saves the clear value there and sets the bit).
  if ($KwAtStart.Bit -and -not (Get-NetshKeywords).Bit) {
    $kwNow = Get-NetshKeywords
    $restore = [ordered]@{ netsh_before = $kwNow.Line; request = $null; netsh_after = $null }
    try {
      $Data = Join-Path $Work 'data-scan-restore-on'
      $svc = Start-Svc @() 'S-restore-on'
      $null = Wait-Ready $svc
      $restore.request = Invoke-ScanEvents 'enable'
      $null = Stop-Svc $svc
    } catch { $restore.error = "$_" }
    foreach ($p in $Started) { try { if (-not $p.HasExited) { $p.Kill(); $null = $p.WaitForExit(5000) } } catch {} }
    $restore.netsh_after = (Get-NetshKeywords).Line
  }
  $kwEnd = Get-NetshKeywords
  $leftEtw = @(Get-EtwSessions)
  foreach ($n in $leftEtw) { cmd /c "logman stop $n -ets >nul 2>&1" | Out-Null }
  $leftWfp = Get-WfpCount
  $leftProcs = @($Started | Where-Object { -not $_.HasExited }).Count
  $pipeLeaf = "radar13-e2e-$Tag"
  $leftPipes = @([IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_.ToLowerInvariant().Contains($pipeLeaf) }).Count
  if (-not $KeepWork) { Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue }
  $leftWork = Test-Path $Work
  Add-Check 'cleanup.nothing_left_running' (($leftEtw.Count -eq 0) -and ($leftWfp -eq 0) -and ($leftProcs -eq 0) -and ($leftPipes -eq 0) -and ($KeepWork -or -not $leftWork) -and ($kwEnd.Line -eq $KwAtStart.Line)) ([ordered]@{ etw_sessions_stopped_by_the_script = $leftEtw.Count; wfp_matches = $leftWfp; processes_left = $leftProcs; pipes_left = $leftPipes; work_directory_left = $leftWork; netsh_keywords_at_the_start = $KwAtStart.Line; netsh_keywords_at_the_end = $kwEnd.Line; scan_branch = $(if ($ScanOnBranch) { 'on' } else { 'toggle' }); restored_by_the_cleanup = $restore })
}

function New-Result {
  $passed = @($Checks | Where-Object { $_.pass }).Count
  $failed = $Checks.Count - $passed
  [ordered]@{
    experiment = 'e2e-service'
    build = '26200.9974'
    run_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    service = "radar13-service run --dev (debug build, target\$TargetDir)"
    model = 'v5b'
    verdict = $(if (($Checks.Count -gt 0) -and ($failed -eq 0)) { 'pass' } else { 'fail' })
    inject_f24 = [bool]$InjectF24
    summary = [ordered]@{ checks = $Checks.Count; passed = $passed; failed = $failed }
    measurements = $measure
    scan_events_requests = $ScanLog
    checks = $Checks
  }
}
function ConvertTo-ResultJson($Result) {
  $json = $Result | ConvertTo-Json -Depth 24
  # Defence in depth; the values above are already built without these.
  $json = [regex]::Replace($json, 'S-1-5-21(-\d+)+', 'S-1-5-21-redacted')
  if ($env:COMPUTERNAME) { $json = $json.Replace($env:COMPUTERNAME, 'redacted') }
  $json
}
function Get-PrivacyFindings([string]$Json) {
  [ordered]@{
    absolute_paths = [regex]::Matches($Json, '(?i)\b[a-z]:\\\\').Count
    nt_device_paths = [regex]::Matches($Json, '(?i)\\\\device\\\\').Count
    process_keys = [regex]::Matches($Json, '\b\d+:\d{15,}\b').Count
    etw_session_pids = [regex]::Matches($Json, 'RADAR13-[a-z]+-\d').Count
    pid_fields = [regex]::Matches($Json, '"(pid|process_id)"\s*:').Count
    user_sids = [regex]::Matches($Json, 'S-1-5-21-\d').Count
  }
}
$privacy = Get-PrivacyFindings (ConvertTo-ResultJson (New-Result))
$clean = @($privacy.Values | Where-Object { $_ -ne 0 }).Count -eq 0
Add-Check 'privacy.result_has_no_absolute_paths_process_ids_or_sids' $clean $privacy
$result = New-Result
$json = ConvertTo-ResultJson $result
[IO.File]::WriteAllText($ResultFile, $json, (New-Object Text.UTF8Encoding($false)))
Write-Host "result: $($result.summary.passed) / $($result.summary.checks) checks passed, verdict $($result.verdict) -> $ResultFile"
