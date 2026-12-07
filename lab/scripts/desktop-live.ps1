# desktop-live.ps1 -- live run of RADAR-13 in product-like mode on the interactive desktop: the developer service
# (radar13-service run --dev) and the window host (radar13 --dev --allow-capture), driven through UI Automation and
# window messages to RADAR-13's own windows, captured with PrintWindow.
#
# One foreground run, elevated Windows PowerShell 5.1, safe to re-run. It starts what it needs, checks, and stops
# everything it started, also on failure (try/finally) or when the overall time limit (-TimeLimitSec) is reached.
# Prerequisite (from Git Bash), with the same target directory as -TargetDir (default a-desktop):
#   ./tools/dev/cargo.cmd build -p r13-service -p r13-ui -p r13-sim --target-dir target/a-desktop
#
# Parameters
#   -TargetDir NAME   binaries from target\NAME\debug; the work directory is target\NAME\tmp\desktop-<tag>.
#   -DataDir DIR      the service's data directory. Default: the developer data directory
#                     %LOCALAPPDATA%\Radar13Dev\data when its policy.json is safe (below), otherwise a fresh directory
#                     in the work directory. A given DIR must be that developer directory or lie under target\.
#   -OutDir DIR       where the screenshots go; must lie under target\ (default target\NAME\shots). Real data: the
#                     pictures show program names, paths and addresses of this computer and never leave target\.
#   -TimeLimitSec N   overall limit of the checks (default 330); the cleanup runs after it.
#   -KeepWork         keep the work directory (service output, ctl watch output, WFP state dumps).
#
# Refuses to start (exit code 4, nothing written) when a radar13 / radar13-service / r13-* process or the
# developer pipe already exists: live runs never overlap.
#
# Steps
#   1  baselines: WFP net-event keywords (netsh, read only), RADAR13 ETW sessions, RADAR-13 WFP objects, hash of
#      system-settings.json, the policy's rules, whether the product's per-user folder %LOCALAPPDATA%\RADAR-13 exists.
#      The data directory's policy.json is safe when no rule denies anything to a program other than RADAR-13's own
#      test executables (target\**\r13-*.exe).
#   2  service on the developer pipe; `ctl status` answers; rules an earlier, interrupted run left for RADAR-13's own
#      test executables are revoked (`ctl revoke`), so the simulator is asked about again; `ctl scan-events status`
#      (read only: no setter is ever called); the sources' states after their first self-tests.
#   3  window: `radar13 --dev --allow-capture`; the main window appears; its client area is 1280 x 800 logical
#      pixels at its own DPI (at least 1024 x 640; less only on a smaller work area); the notification icon is known
#      to the shell (Shell_NotifyIconGetRect with the host's window and icon id 1; a UI Automation search of the
#      taskbar is recorded too, informational: Windows 11 keeps new icons in the overflow); the page connects (UI
#      Automation on the WebView2 tree: five nav links, the overview's document title, the overview's sources block
#      (its heading compared without regard to case: CSS shows it in capitals), none of the connecting / no-service /
#      untrusted / mismatch / render-failed panels, no status strip); the masthead carries the developer-mode tag
#      (class devtag, shown at every window size). The texts are read from the interface's own dictionaries
#      (ui\js\i18n\<locale>\*.js), so this file stays ASCII.
#   4  the five views through Invoke on the nav links, each captured; the same with the CLIENT area at 1024 x 640
#      logical pixels; a client of 800 x 480 is asked for and refused (the window keeps its minimum); back to the
#      original rectangle. Then the lower parts of overview, remote and health, where the charts and lanes of the
#      last hour and day show the time the service did not run (since model v5b): the page is scrolled through the
#      ScrollPattern of its UI Automation provider, one window height at a time (at most 6 pictures a view), each
#      captured (`page-<view>-<n>.png`), and scrolled back to the top.
#   5  close (WM_CLOSE) hides the main window to the notification area; a second start of the host exits by itself
#      and shows the first window; no second main window exists.
#   6  prompt: main window hidden, `r13-sim kbd-raw` (a raw-input registration of 100 ms on a message-only window,
#      no sink: it learns nothing) under the policy's mode -> After prompt (`ctl watch` gives its seq); the prompt
#      window appears (client 440 x 640 logical pixels, lower on a small work area); it is captured; its front card
#      must be the simulator's (else its peek button is invoked);
#      the "until restart" offer is invoked through UI Automation (retried up to 4 times while the simulator's card is
#      still in front without a result: the card can be re-rendered between finding and invoking the button); the
#      card says the rule was created and whom it applies to (the page got
#      decision_result); the service closed the prompt (`prompt_closed` answered in ctl watch); the rule is for the
#      simulator only; the journal has rule_added; the window hides. Then `ctl revoke` removes the rule; the rules
#      are as before; the journal has rule_revoked. When a step fails, the cleanup revokes every rule this run
#      created for the simulator while the service still runs.
#   7  exit through the tray menu: the host's notification callback is posted (WM_CONTEXTMENU), the menu is read
#      with MN_GETHMENU + GetMenuState, VK_UP is posted to RADAR-13's own menu window until the last item (Exit) is
#      highlighted, then VK_RETURN. Fallbacks, reported as such: WM_DESTROY posted to the main window, then kill.
#      The icon is gone, the WebView2 processes of the host end.
#   8  `ctl scan-events status` again, `ctl shutdown`; journal verifies; this run's records (from its ServiceStart on)
#      are counted by risk level and kind, read only (since model v5b): driving the window with UI Automation makes
#      UIAutomationCore install hooks that cannot see keystrokes; none of them may be above level info, each
#      (process, hook type, module, result) gives at most one first record and one summary of its repeats in a run
#      this short, and nothing about RADAR-13's own images (service, window host) is asked about; cleanup: no
#      process, pipe, ETW session or WFP object of ours; keywords unchanged (still 0x00000020); system-settings.json
#      unchanged; policy rules as before; the product's per-user folder removed when this run created it.
#
# Safety: no SendInput / keybd_event / mouse_event; window messages only to RADAR-13's own windows; screenshots only of
# RADAR-13's own windows (PrintWindow); the interactive clipboard is never opened (only its sequence number is read,
# informational); WFP filters only through the service, and the only decision taken concerns the simulator; no
# network traffic. The result goes to lab\results\26200.9974\desktop-live.json: verdicts, check names, counts,
# timings and the build number only; a privacy guard fails the run on paths, process ids, SIDs, addresses, the user
# or machine name.
param(
  [string]$TargetDir = 'a-desktop',
  [string]$DataDir = '',
  [string]$OutDir = '',
  [ValidateRange(60, 600)][int]$TimeLimitSec = 330,
  [switch]$KeepWork
)
$ErrorActionPreference = 'Stop'
if ($TargetDir -notmatch '^[A-Za-z0-9._-]{1,64}$' -or $TargetDir.Contains('..')) { throw '-TargetDir must be a plain folder name under target' }

$Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$TargetRoot = (Join-Path $Repo 'target') + '\'
$Bin = Join-Path $Repo "target\$TargetDir\debug"
$SvcExe = Join-Path $Bin 'radar13-service.exe'
$HostExe = Join-Path $Bin 'radar13.exe'
$SimExe = Join-Path $Bin 'r13-sim.exe'
$ResultFile = Join-Path $Repo 'lab\results\26200.9974\desktop-live.json'
$Tag = [guid]::NewGuid().ToString('N').Substring(0, 8)
$Work = Join-Path $Repo "target\$TargetDir\tmp\desktop-$Tag"
$Pipe = '\\.\pipe\radar13-dev-v1'
$DevData = Join-Path $env:LOCALAPPDATA 'Radar13Dev\data'
$ProductDir = Join-Path $env:LOCALAPPDATA 'RADAR-13'
$WM_CLOSE = 0x0010; $WM_DESTROY = 0x0002; $WM_KEYDOWN = 0x0100; $WM_APP_TRAY = 0x8002; $WM_CONTEXTMENU = 0x007B
$VK_UP = 0x26; $VK_RETURN = 0x0D; $VK_ESCAPE = 0x1B

function Test-UnderTarget([string]$Path) {
  if (-not $Path -or $Path.Contains('..')) { return $false }
  $full = [IO.Path]::GetFullPath($Path)
  $full.ToLowerInvariant().StartsWith($TargetRoot.ToLowerInvariant())
}
if (-not $OutDir) { $OutDir = Join-Path $Repo "target\$TargetDir\shots" }
elseif (-not [IO.Path]::IsPathRooted($OutDir)) { $OutDir = Join-Path $Repo $OutDir }
if (-not (Test-UnderTarget $OutDir)) { throw '-OutDir must lie under target\' }
$OutDir = [IO.Path]::GetFullPath($OutDir)
if ($DataDir) {
  if (-not [IO.Path]::IsPathRooted($DataDir)) { $DataDir = Join-Path $Repo $DataDir }
  $DataDir = [IO.Path]::GetFullPath($DataDir)
  if (($DataDir.TrimEnd('\') -ne $DevData.TrimEnd('\')) -and -not (Test-UnderTarget $DataDir)) { throw '-DataDir must be the developer data directory or lie under target\' }
}

foreach ($f in @($SvcExe, $HostExe, $SimExe)) { if (-not (Test-Path $f)) { throw "missing $f (build it first, see the header)" } }
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'elevated PowerShell required' }

# Live runs never overlap: someone else's service, window or simulator, or the developer pipe, means "not now".
$others = @(Get-Process | Where-Object { $_.ProcessName -match '^(radar13|radar13-service|r13-.+)$' })
$pipeTaken = @([IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_.ToLowerInvariant().EndsWith('\radar13-dev-v1') -or $_.ToLowerInvariant().EndsWith('\radar13-dev-v1-control') }).Count -gt 0
if ($others.Count -gt 0 -or $pipeTaken) {
  Write-Host ("busy: {0} RADAR-13 process(es) running, developer pipe present: {1}; nothing started" -f $others.Count, $pipeTaken)
  exit 4
}

New-Item -ItemType Directory -Force $Work | Out-Null
New-Item -ItemType Directory -Force $OutDir | Out-Null
Get-ChildItem $OutDir -Filter '*.png' -File | Remove-Item -Force   # pictures of an earlier run would be confused with these

Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, WindowsBase, System.Drawing
if (-not ('R13Desk' -as [type])) {
  $refs = @([System.Windows.Automation.AutomationElement].Assembly.Location, [System.Windows.Automation.ControlType].Assembly.Location, [System.Windows.Rect].Assembly.Location, 'System.Drawing')
  Add-Type -TypeDefinition ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'r13desk-uia.cs'))) -ReferencedAssemblies $refs
}

# ---------------------------------------------------------------- helpers
$Checks = New-Object System.Collections.ArrayList
$Started = New-Object System.Collections.ArrayList   # every process this script started
$Timings = [ordered]@{}
$Captures = New-Object System.Collections.ArrayList
$Deadline = (Get-Date).AddSeconds($TimeLimitSec)
$RunWatch = [Diagnostics.Stopwatch]::StartNew()
$RepoTail = $Repo.TrimEnd('\').ToLowerInvariant().Substring(2)

function Add-Check([string]$Name, [bool]$Pass, [string]$Note, $Detail) {
  $null = $Checks.Add([ordered]@{ check = $Name; pass = $Pass; note = $Note; detail = $Detail })
  Write-Host ("[{0}] {1} -- {2}" -f $(if ($Pass) { 'PASS' } else { 'FAIL' }), $Name, $Note)
}
function Test-Deadline { if ((Get-Date) -gt $Deadline) { throw "overall time limit of $TimeLimitSec s reached" } }
function Get-Seconds($Stopwatch) { [math]::Round($Stopwatch.Elapsed.TotalSeconds, 1) }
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
function ConvertTo-RepoPath([string]$Path) {
  if (-not $Path) { return $Path }
  $i = $Path.ToLowerInvariant().IndexOf($RepoTail + '\')
  if ($i -ge 0) { return $Path.Substring($i + $RepoTail.Length + 1) }
  'outside-the-repository'
}
function Test-OwnTestExe([string]$Path) {
  $rel = ConvertTo-RepoPath $Path
  ($rel -like 'target\*') -and ((Split-Path -Leaf $rel) -like 'r13-*.exe')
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
function Invoke-Ctl([string[]]$ArgList, [int]$TimeoutSec = 30) {
  $r = Invoke-Tool $SvcExe (@('ctl', '--pipe', $Pipe) + $ArgList) $TimeoutSec
  [pscustomobject]@{ Exit = $r.Exit; Lines = @(ConvertFrom-JsonLines $r.Out) }
}
# A process whose output goes to files (the service, the host, a long ctl watch): nothing can block on a pipe.
function Start-Logged([string]$Exe, [string[]]$ArgList, [string]$Label) {
  $out = Join-Path $Work "$Label.out"; $err = Join-Path $Work "$Label.err"
  $p = Start-Process -FilePath $Exe -ArgumentList (($ArgList | ForEach-Object { Format-Arg $_ }) -join ' ') -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -NoNewWindow
  $null = $p.Handle   # keeps the exit code readable
  $null = $Started.Add($p)
  [pscustomobject]@{ Proc = $p; Out = $out; Err = $err; Label = $Label }
}
function Get-LoggedLines($s) { ConvertFrom-JsonLines (Read-Shared $s.Out) }
function Wait-Ready($s, [int]$TimeoutSec = 40) {
  Wait-Until {
    if ($s.Proc.HasExited) { throw "service exited early with $($s.Proc.ExitCode)" }
    $ev = @(Get-LoggedLines $s | Where-Object { $_.event -eq 'started' }) | Select-Object -First 1
    if ($ev) { $st = Invoke-Ctl @('status') 15; if ($st.Exit -eq 0) { return $ev } }
    $null
  } $TimeoutSec 300
}
function Get-Status {
  $st = Invoke-Ctl @('status') 15
  @($st.Lines | Where-Object { $_.type -eq 'status' }) | Select-Object -First 1
}
function Get-ScanStatus {
  # Read only: `scan-events status` never changes the setting.
  $r = Invoke-Ctl @('scan-events', 'status') 20
  $line = @($r.Lines | Where-Object { $_.type -eq 'ctl_scan_events' }) | Select-Object -First 1
  $se = $(if ($line) { $line.scan_events } else { $null })
  [ordered]@{ exit = $r.Exit; outcome = $se.outcome; keywords = $se.keywords; port_scan_bit = $se.port_scan_bit; saved_original = $se.saved_original; wfp_inbound_state = $se.wfp_inbound_state; wfp_inbound_reason = $se.wfp_inbound_reason }
}
function Get-EtwSessions { @(logman query -ets | ForEach-Object { if ($_ -match '^(RADAR13-\S+)') { $Matches[1] } }) }
function Get-WfpCount {
  $f = Join-Path $Work ('wfp-' + [guid]::NewGuid().ToString('N') + '.xml')
  netsh wfp show state file=$f | Out-Null
  try { ([regex]::Matches([IO.File]::ReadAllText($f), 'RADAR-13')).Count } finally { Remove-Item $f -Force -ErrorAction SilentlyContinue }
}
function Get-NetshKeywords {
  $line = @(netsh wfp show options optionsfor=keywords | Where-Object { "$_" -match 'keywords\s*=' }) | Select-Object -First 1
  $text = $(if ($line) { "$line".Trim() } else { '' })
  $value = $(if ($text -match '=\s*(\S+)\s*$') { $Matches[1] } else { '' })
  [pscustomobject]@{ Line = $text; Value = $value; PortScanOn = ($value -match '^(0x)?[0-9a-fA-F]+$') -and ((([Convert]::ToUInt32(($value -replace '^0x', ''), 16)) -band 0x20) -ne 0) }
}
function Get-DevPipes { @([IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_.ToLowerInvariant().Contains('radar13-dev-v1') }) }
function Get-OurProcesses { @(Get-Process | Where-Object { $_.ProcessName -match '^(radar13|radar13-service|r13-.+)$' }) }
function Get-FileHashOrNull([string]$Path) { if (Test-Path $Path) { (Get-FileHash $Path -Algorithm SHA256).Hash } else { $null } }
function Read-Policy([string]$Dir) {
  $f = Join-Path $Dir 'policy.json'
  if (-not (Test-Path $f)) { return [pscustomobject]@{ Exists = $false; Mode = $null; Rules = @(); RulesJson = '[]' } }
  $p = (Read-Shared $f) | ConvertFrom-Json
  $rules = @(@($p.rules) | Where-Object { $_ })
  [pscustomobject]@{ Exists = $true; Mode = $p.mode; Rules = $rules; RulesJson = (ConvertTo-Json -InputObject $rules -Depth 12 -Compress) }
}
function Get-JournalLines {
  $dir = Join-Path $Data 'journal'
  $lines = New-Object System.Collections.ArrayList
  foreach ($f in @(Get-ChildItem $dir -Filter 'journal-*.jsonl' -ErrorAction SilentlyContinue | Sort-Object Name)) {
    foreach ($l in ((Read-Shared $f.FullName) -split "`n")) { if ($l.Trim()) { $null = $lines.Add($l.Trim()) } }
  }
  $lines
}
function Get-Records([string[]]$Patterns) {
  $out = New-Object System.Collections.ArrayList
  foreach ($l in (Get-JournalLines)) {
    foreach ($p in $Patterns) { if ($l.Contains($p)) { try { $null = $out.Add(($l | ConvertFrom-Json)) } catch {}; break } }
  }
  $out
}
# This run's records: every line from the last ServiceStart on (parsed only from there: the developer journal may be
# large). Returns counts only; the hook groups are keyed internally and never leave this function.
function Get-RunTail {
  $lines = @(Get-JournalLines)
  $startAt = -1
  for ($i = $lines.Count - 1; $i -ge 0; $i--) { if ($lines[$i].Contains('"type":"service_start"')) { $startAt = $i; break } }
  $byLevel = [ordered]@{ none = 0; info = 0; attention = 0; suspicious = 0 }
  $byKind = [ordered]@{}
  $hooks = [ordered]@{ records = 0; firsts = 0; summaries = 0; calls_folded = 0; above_info = 0; groups = 0; groups_over_limit = 0; ui_automation_module = 0 }
  $kbdHooks = 0
  $own = [ordered]@{ records = 0; asked = 0; not_asked_own_component = 0 }
  $notAsked = [ordered]@{}
  $groups = @{}
  $count = 0
  # hook types that can see keystrokes (r13_model::hook::sees_keystrokes): WH_JOURNALRECORD, WH_KEYBOARD, WH_GETMESSAGE, WH_KEYBOARD_LL
  $keyboardTypes = @(0, 2, 3, 13)
  if ($startAt -ge 0) {
    for ($i = $startAt; $i -lt $lines.Count; $i++) {
      $r = $null; try { $r = $lines[$i] | ConvertFrom-Json } catch {}
      if (-not $r) { continue }
      $count++
      $b = $r.body
      $kind = $(if ($b.type -eq 'observation' -and $b.observation.kind.type) { "$($b.observation.kind.type)" } else { "$($b.type)" })
      if (-not $byKind.Contains($kind)) { $byKind[$kind] = 0 }
      $byKind[$kind]++
      $level = $(if ($b.risk -and $b.risk.level) { "$($b.risk.level)" } else { 'none' })
      if (-not $byLevel.Contains($level)) { $byLevel[$level] = 0 }
      $byLevel[$level]++
      $v = $b.verdict
      if ($v -and $v.not_asked) { $na = "$($v.not_asked)"; if (-not $notAsked.Contains($na)) { $notAsked[$na] = 0 }; $notAsked[$na]++ }
      if ($b.app -and ((Test-SamePath $b.app.path $SvcExe) -or (Test-SamePath $b.app.path $HostExe))) {
        $own.records++
        if ($v -and ($v.decision -eq 'ask') -and -not $v.not_asked) { $own.asked++ }
        if ($v -and ($v.not_asked -eq 'prompt.own_component')) { $own.not_asked_own_component++ }
      }
      if ($kind -eq 'windows_hook') {
        $k = $b.observation.kind
        if ($keyboardTypes -contains [int]$k.hook_type) { $kbdHooks++; continue }
        $hooks.records++
        if ($k.repeats) { $hooks.summaries++; $hooks.calls_folded += [long]$k.repeats.calls } else { $hooks.firsts++ }
        if ($level -ne 'info') { $hooks.above_info++ }
        if ($k.module -and "$($k.module)".ToLowerInvariant().EndsWith('uiautomationcore.dll')) { $hooks.ui_automation_module++ }
        $gk = "$($k.process.pid):$($k.process.created)|$($k.hook_type)|$($k.module)|$($k.succeeded)"
        if (-not $groups.ContainsKey($gk)) { $groups[$gk] = New-Object 'int[]' 2 }
        $g = $groups[$gk]   # [first records, summaries]; the array is changed in place
        if ($k.repeats) { $g[1] = $g[1] + 1 } else { $g[0] = $g[0] + 1 }
      }
    }
  }
  $hooks.groups = $groups.Count
  $hooks.groups_over_limit = @($groups.Values | Where-Object { $_[0] -gt 1 -or $_[1] -gt 1 }).Count
  [ordered]@{ found = ($startAt -ge 0); records = $count; by_level = $byLevel; by_kind = $byKind; non_keyboard_hooks = $hooks; keyboard_hooks = $kbdHooks; own_images = $own; not_asked_by_reason = $notAsked }
}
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
# Revokes every rule this run created for the simulator (not in $rulesBefore, subject the simulator) while the service
# runs, so that a run which failed half way leaves the developer policy as it found it. Returns [revoked, failed].
function Revoke-NewSimRules {
  $done = 0; $failed = 0
  if ($null -eq $rulesBefore) { return @(0, 0) }
  $mine = @((Invoke-Ctl @('rules') 20).Lines | Where-Object { $_.type -eq 'rules' } | ForEach-Object { @($_.rules) } | Where-Object { $_ -and ($rulesBefore -notcontains [long]$_.id) -and (Test-SamePath $_.subject.app $SimExe) })
  foreach ($m in $mine) {
    $r = Invoke-Ctl @('revoke', '--rule', "$($m.id)") 20
    $d = @($r.Lines | Where-Object { $_.type -eq 'decision_result' }) | Select-Object -Last 1
    if (($r.Exit -eq 0) -and $d -and -not $d.error) { $done++ } else { $failed++ }
  }
  @($done, $failed)
}

# ---------------------------------------------------------------- the interface's own texts
function Read-UiDictionary([string]$Locale) {
  $dict = @{}
  foreach ($f in @(Get-ChildItem (Join-Path $Repo "ui\js\i18n\$Locale") -Filter '*.js')) {
    $text = [IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8)
    foreach ($m in [regex]::Matches($text, '"([A-Za-z0-9_.]+)"\s*:\s*"((?:[^"\\]|\\.)*)"')) {
      if (-not $dict.ContainsKey($m.Groups[1].Value)) { $dict[$m.Groups[1].Value] = ($m.Groups[2].Value -replace '\\"', '"') }
    }
  }
  $need = @('nav.overview', 'nav.apps', 'nav.history', 'nav.remote', 'nav.health', 'doc.title', 'overview.sources.title', 'health.title',
    'panel.connecting.title', 'panel.no_service.title', 'panel.untrusted.title', 'panel.mismatch.title', 'panel.render_failed.title',
    'strip.stale.tag', 'strip.lost.tag', 'strip.connecting.tag', 'prompt.record', 'prompt.accepted.rule', 'prompt.accepted.rule.scope',
    'scope.machine', 'scope.user', 'offer.term.until_reboot', 'spine.ver.dev', 'shell.dev.label')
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
    # since model v5b the card names whom the rule applies to (DecisionResult.scope): group 1 the rule, group 2 the scope
    AcceptedScope = '^' + (([regex]::Escape($dict['prompt.accepted.rule.scope']) -replace '\\\{n\}', '(\d+)') -replace '\\\{scope\}', '(.+)') + '$'
    ScopeMachine = $dict['scope.machine']
    ScopeUser = $dict['scope.user']
    Reboot = $dict['offer.term.until_reboot']
    DevMark = ($dict['spine.ver.dev'] -replace '^\{v\}', '')
    DevTag = $dict['shell.dev.label']
  }
}
$Ui = @{ ru = (Read-UiDictionary 'ru'); en = (Read-UiDictionary 'en') }
$T = $Ui.ru   # replaced by the locale the page shows

# The page as UI Automation sees it.
function Get-PageState([IntPtr]$Hwnd) {
  $rows = @([R13Desk]::Elements($Hwnd, 20000) | ForEach-Object { $p = $_ -split '\|', 3; [pscustomobject]@{ Type = $p[0]; Class = $p[1]; Name = $(if ($p.Count -gt 2) { $p[2] } else { '' }) } })
  $names = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
  foreach ($r in $rows) { if ($r.Name) { $null = $names.Add($r.Name) } }
  $navLinks = @($rows | Where-Object { $_.Type -eq 'Hyperlink' -and $_.Class -like 'nav__item*' } | ForEach-Object { $_.Name })
  $locale = $null
  foreach ($l in @('ru', 'en')) { if (@($Ui[$l].Nav.Values | Where-Object { $navLinks -notcontains $_ }).Count -eq 0) { $locale = $l; break } }
  $t = $(if ($locale) { $Ui[$locale] } else { $T })
  $panel = $null; for ($i = 0; $i -lt $t.Panels.Count; $i++) { if ($names.Contains($t.Panels[$i])) { $panel = $t.PanelIds[$i] } }
  # The status strip exists in the page only while the status is not fresh (shell.js renderStrip): class "strip s-*".
  $strip = $null
  if (@($rows | Where-Object { $_.Class -match '^strip(\s|$)' }).Count -gt 0) {
    $strip = 'shown'
    for ($i = 0; $i -lt $t.Strips.Count; $i++) { if ($names.Contains($t.Strips[$i])) { $strip = $t.StripIds[$i] } }
  }
  $doc = @($rows | Where-Object { $_.Type -eq 'Document' }) | Select-Object -First 1
  # The overview's sources heading is a kicker (shown in capitals by CSS): compared without regard to case.
  $sourcesBlock = @($rows | Where-Object { $_.Name -and [string]::Equals($_.Name, $t.Sources, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
  [pscustomobject]@{
    Rows = $rows; Names = $names; Count = $rows.Count; Error = (@($rows | Where-Object { $_.Type -eq 'Error' }) | Select-Object -First 1)
    Locale = $locale; NavLinks = $navLinks.Count; Doc = $(if ($doc) { $doc.Name } else { $null }); Panel = $panel; Strip = $strip
    # the spine's version line (hidden in a low window) or the masthead tag (shown at every size)
    DevMark = (@($rows | Where-Object { $_.Name -and $_.Name.EndsWith($t.DevMark) }).Count -gt 0)
    DevTag = (@($rows | Where-Object { $_.Class -eq 'devtag' -or ($_.Name -and $_.Name -eq $t.DevTag) }).Count -gt 0)
    SourcesBlock = $sourcesBlock
    Connected = ($null -ne $locale) -and ($null -eq $panel) -and ($null -eq $strip) -and ($null -ne $doc)
  }
}
function Get-ClientText([IntPtr]$Hwnd) { $c = [R13Desk]::ClientLogical($Hwnd); if ($c) { "$($c[0])x$($c[1])" } else { $null } }
function Get-DocTitle([string]$View) { $T.DocTitle.Replace('{view}', $T.Nav[$View]) }
function Save-Shot([IntPtr]$Hwnd, [string]$Name) {
  $path = Join-Path $OutDir "$Name.png"
  $r = [R13Desk]::Capture($Hwnd, $path)
  $entry = [ordered]@{ shot = "$Name.png"; ok = $r.StartsWith('ok '); stats = ($r -replace '^ok ', '') }
  $null = $Captures.Add($entry)
  Write-Host "  shot $Name.png: $r"
  $entry
}
function Get-VisiblePopup([int]$ProcessId) { @([R13Desk]::Windows([uint32]$ProcessId, 'RADAR13.Popup.v1', $true)) | Select-Object -First 1 }

# Navigates the main window to one view with Invoke on its nav link and captures it.
function Open-View([IntPtr]$Hwnd, [string]$View, [string]$Shot, [int]$SettleMs = 2500) {
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $want = Get-DocTitle $View
  $invoke = [R13Desk]::Invoke($Hwnd, 'Hyperlink', $T.Nav[$View], $false, 'nav__item')
  $reached = Wait-Until { $s = Get-PageState $Hwnd; if ($s.Doc -eq $want) { $s } } 10 300
  Start-Sleep -Milliseconds $SettleMs
  $state = Get-PageState $Hwnd
  $picture = Save-Shot $Hwnd $Shot
  $healthText = $null
  if ($View -eq 'health') { $healthText = @($state.Rows | Where-Object { $_.Name -eq $T.Health -and $_.Type -ne 'Hyperlink' }).Count -gt 0 }
  [ordered]@{
    view = $View; invoke = $invoke; title_reached = [bool]$reached; connected = $state.Connected; panel = $state.Panel; strip = $state.Strip
    elements = $state.Count; health_view_text = $healthText; seconds = (Get-Seconds $sw); shot = $picture.shot; capture_ok = $picture.ok; capture = $picture.stats
  }
}

# ---------------------------------------------------------------- run
$Data = $null
$svc = $null; $hostRun = $null; $watch = $null
$hostPid = 0; $Main = [IntPtr]::Zero
$webviewIds = @()
$ruleCreated = $null; $ruleRevoked = $false; $rulesBefore = $null
$before = [ordered]@{}
$exitPath = $null
$dataKind = $null
$policySafe = $null
try {
  # ============================================================ 1 baselines
  $before.clipboard_sequence = [R13Desk]::GetClipboardSequenceNumber()
  $before.product_dir = Test-Path $ProductDir
  $before.keywords = Get-NetshKeywords
  $before.etw = @(Get-EtwSessions)
  $before.wfp = Get-WfpCount
  if ($DataDir) { $Data = $DataDir; $dataKind = $(if ($DataDir.TrimEnd('\') -eq $DevData.TrimEnd('\')) { 'developer' } else { 'given' }) }
  else { $Data = $DevData; $dataKind = 'developer' }
  $pol = Read-Policy $Data
  $unsafe = @($pol.Rules | Where-Object { $_.decision -eq 'deny' -and -not (Test-OwnTestExe $_.subject.app) })
  if ($unsafe.Count -gt 0) {
    if ($DataDir) { throw "the policy of the given data directory denies something to $($unsafe.Count) program(s) other than RADAR-13's test executables" }
    $policySafe = [ordered]@{ developer_policy_safe = $false; deny_rules_for_other_programs = $unsafe.Count }
    $Data = Join-Path $Work 'data'; $dataKind = 'fresh'
    $pol = Read-Policy $Data
  } else { $policySafe = [ordered]@{ developer_policy_safe = $true; deny_rules_for_other_programs = 0 } }
  $before.policy = $pol
  $before.settings_hash = Get-FileHashOrNull (Join-Path $Data 'system-settings.json')
  $setupNote = $(if ($dataKind -eq 'fresh') { "the developer policy denies something to another program: a fresh data directory is used" } else { "data directory: $dataKind; mode $($pol.Mode); $($pol.Rules.Count) rule(s); none denies anything to another program" })
  Add-Check 'setup.data_dir_policy_safe' $true $setupNote ([ordered]@{
      data_dir = $dataKind; policy_file = $pol.Exists; mode = $pol.Mode; rules = $pol.Rules.Count; check = $policySafe; system_settings_file = ($null -ne $before.settings_hash)
    })
  Add-Check 'setup.wfp_port_scan_keyword_on_before' $before.keywords.PortScanOn "netsh keywords = $($before.keywords.Value) (read only)" ([ordered]@{ keywords = $before.keywords.Value; radar13_etw_sessions = $before.etw.Count; radar13_wfp_matches = $before.wfp })

  # ============================================================ 2 service
  $swSvc = [Diagnostics.Stopwatch]::StartNew()
  $svc = Start-Logged $SvcExe @('run', '--dev', '--data-dir', $Data, '--pipe', $Pipe) 'service'
  $startedEv = Wait-Ready $svc 40
  $Timings.service_ready_s = Get-Seconds $swSvc
  if (-not $startedEv) { throw 'the service did not become ready' }
  $sensors = @(@($startedEv.sensors) | ForEach-Object { [ordered]@{ source = $_.source; state = $_.state; reason = $_.reason } })
  Add-Check 'service.ready_pipe_answers' $true "ready after $($Timings.service_ready_s) s on the developer pipe" ([ordered]@{ sensors_at_start = $sensors; dev_mode = $startedEv.dev_mode })
  # Rules an earlier run left for RADAR-13's own test executables (it stopped half way): revoked first, so that the
  # simulator is asked about again; the policy's baseline is then the one without them.
  $leftover = @((Invoke-Ctl @('rules') 20).Lines | Where-Object { $_.type -eq 'rules' } | ForEach-Object { @($_.rules) } | Where-Object { $_ -and (Test-OwnTestExe $_.subject.app) })
  $leftRevoked = 0
  foreach ($lr in $leftover) {
    $r = Invoke-Ctl @('revoke', '--rule', "$($lr.id)") 20
    $d = @($r.Lines | Where-Object { $_.type -eq 'decision_result' }) | Select-Object -Last 1
    if (($r.Exit -eq 0) -and $d -and -not $d.error) { $leftRevoked++ }
  }
  if ($leftover.Count -gt 0) {
    $null = Wait-Until { $p = Read-Policy $Data; if (@($p.Rules | Where-Object { Test-OwnTestExe $_.subject.app }).Count -eq 0) { $true } } 10 300
    $before.policy = Read-Policy $Data
  }
  Add-Check 'setup.leftover_test_rules_revoked' ($leftRevoked -eq $leftover.Count) "$($leftover.Count) rule(s) for RADAR-13's own test executables left by an earlier run; $leftRevoked revoked" $null
  $scan1 = Get-ScanStatus
  Add-Check 'service.scan_events_status_read_only' (($scan1.exit -eq 0) -and ($scan1.port_scan_bit -eq $true) -and ($scan1.keywords -eq '0x00000020')) "keywords $($scan1.keywords), wfp_inbound $($scan1.wfp_inbound_state) ($($scan1.wfp_inbound_reason))" $scan1
  $swSelf = [Diagnostics.Stopwatch]::StartNew()
  $st = Wait-Until {
    $s = Get-Status
    $c = @($s.heartbeat.sources | Where-Object { $_.source -eq 'win32k_clipboard' })[0]
    $k = @($s.heartbeat.sources | Where-Object { $_.source -eq 'win32k_keyboard' })[0]
    if ($c.last_selftest_utc_ms -and $k.last_selftest_utc_ms) { $s }
  } 45 1000
  $Timings.first_self_tests_s = Get-Seconds $swSelf
  if (-not $st) { $st = Get-Status }
  $sources = @(@($st.heartbeat.sources) | ForEach-Object { [ordered]@{ source = $_.source; state = $_.state; reason = $_.reason; self_tested = [bool]$_.last_selftest_utc_ms } })
  $notWorking = @($sources | Where-Object { $_.state -ne 'working' })
  Add-Check 'service.source_states_read' ($sources.Count -gt 0) ("{0} sources, {1} not working{2}" -f $sources.Count, $notWorking.Count, $(if ($notWorking.Count) { ': ' + (($notWorking | ForEach-Object { "$($_.source)=$($_.state)/$($_.reason)" }) -join ', ') } else { '' })) ([ordered]@{ sources = $sources; mode = $st.heartbeat.mode })

  # ============================================================ 3 window
  $swWin = [Diagnostics.Stopwatch]::StartNew()
  $hostRun = Start-Logged $HostExe @('--dev', '--allow-capture') 'host'
  $hostPid = $hostRun.Proc.Id
  $Main = Wait-Until { $h = @([R13Desk]::Windows([uint32]$hostPid, 'RADAR13.Main.v1', $true)) | Select-Object -First 1; if ($h) { $h } } 20 200
  $Timings.main_window_s = Get-Seconds $swWin
  if (-not $Main) { throw "no main window (host exited: $($hostRun.Proc.HasExited))" }
  $Main = [IntPtr]$Main
  Add-Check 'window.main_window_shown' $true "visible after $($Timings.main_window_s) s" ([ordered]@{ dpi = [R13Desk]::Dpi($Main); main_windows_of_any_process = [R13Desk]::CountClass('RADAR13.Main.v1') })
  # The window is made for 1280 x 800 logical pixels at its own DPI, never less than 1024 x 640 unless the screen's
  # work area is smaller (crates/r13-ui/src/geometry.rs).
  $client0 = [R13Desk]::ClientLogical($Main)
  $clientOk = $client0 -and ($client0[0] -ge 1023) -and ($client0[1] -ge 639) -and ($client0[0] -le 1281) -and ($client0[1] -le 801)
  Add-Check 'window.main_client_size_logical' ([bool]$clientOk) ("client area {0} logical pixels at {1} dpi (made for 1280x800, at least 1024x640)" -f (Get-ClientText $Main), $(if ($client0) { $client0[2] } else { '?' })) ([ordered]@{ client_logical = (Get-ClientText $Main); dpi = $(if ($client0) { $client0[2] } else { $null }) })
  $tray = Wait-Until { $r = [R13Desk]::TrayRect($Main, 1); if ($r -eq 'found') { $r } } 5 250
  $trayUia = [R13Desk]::TrayUia('RADAR-13')
  Add-Check 'window.tray_icon_added' ($tray -eq 'found') ("Shell_NotifyIconGetRect(host window, id 1): {0}; taskbar UI Automation: {1}" -f $(if ($tray) { 'found' } else { 'absent' }), $(if ($trayUia) { "found in $trayUia" } else { 'not found (informational)' })) ([ordered]@{ method = 'Shell_NotifyIconGetRect'; shell_rect = [bool]$tray; uia_window_class = $trayUia })
  $swConn = [Diagnostics.Stopwatch]::StartNew()
  $page = Wait-Until { $s = Get-PageState $Main; if ($s.Connected -and $s.SourcesBlock) { $s } } 40 700
  $Timings.page_connected_s = Get-Seconds $swConn
  if (-not $page) { $page = Get-PageState $Main }
  if ($page.Locale) { $T = $Ui[$page.Locale] }
  $pageOk = [bool]$page.Connected -and [bool]$page.SourcesBlock -and ($page.Doc -eq (Get-DocTitle 'overview'))
  Add-Check 'window.page_connected' $pageOk ("locale {0}; {1} nav links; overview with its sources block: {2}; panel {3}; strip {4}; developer mark {5}" -f $page.Locale, $page.NavLinks, [bool]$page.SourcesBlock, $(if ($page.Panel) { $page.Panel } else { 'none' }), $(if ($page.Strip) { $page.Strip } else { 'none' }), $page.DevMark) ([ordered]@{
      seconds = $Timings.page_connected_s; elements = $page.Count; document_is_overview = ($page.Doc -eq (Get-DocTitle 'overview')); sources_block = [bool]$page.SourcesBlock; developer_mark = [bool]$page.DevMark
      host_output = [ordered]@{ stdout_bytes = (Read-Shared $hostRun.Out).Length; stderr_bytes = (Read-Shared $hostRun.Err).Length; note = 'the host writes nothing in normal mode' }
      uia_error = $(if ($page.Error) { $page.Error.Name } else { $null })
    })
  if (-not $page.Connected) { throw 'the page did not reach the connected state' }
  # The service runs in developer mode: the masthead says so at every window size (the spine's line hides in a low window).
  Add-Check 'window.developer_tag_in_masthead' ([bool]$page.DevTag) ("masthead developer tag: {0}; spine version mark: {1}" -f $(if ($page.DevTag) { 'shown' } else { 'absent' }), $(if ($page.DevMark) { 'shown' } else { 'hidden (low window)' })) ([ordered]@{ masthead_tag = [bool]$page.DevTag; spine_mark = [bool]$page.DevMark })

  # ============================================================ 4 five views, 1024 x 640 and back
  $views = @('overview', 'apps', 'history', 'remote', 'health')
  $nav = New-Object System.Collections.ArrayList
  for ($i = 0; $i -lt $views.Count; $i++) { Test-Deadline; $null = $nav.Add((Open-View $Main $views[$i] ("{0:D2}-{1}" -f ($i + 1), $views[$i]))) }
  $navOk = @($nav | Where-Object { -not ($_.invoke -eq 'ok' -and $_.title_reached -and $_.connected -and $_.capture_ok) }).Count -eq 0
  Add-Check 'window.five_views_navigated_and_captured' $navOk ("{0} of 5 views reached through Invoke, connected and captured" -f @($nav | Where-Object { $_.invoke -eq 'ok' -and $_.title_reached -and $_.connected -and $_.capture_ok }).Count) ([ordered]@{ views = $nav })
  $healthNav = @($nav | Where-Object { $_.view -eq 'health' })[0]
  Add-Check 'window.health_view_text_present' ([bool]$healthNav.health_view_text) 'the view heading of 05 is in the accessibility tree (besides the nav link)' $null

  $orig = [R13Desk]::Rect($Main)
  # the CLIENT area (what the page gets) to 1024 x 640 logical pixels, the smallest size the window allows
  $resized = [R13Desk]::ResizeClientLogical($Main, 1024, 640)
  Start-Sleep -Milliseconds 1200
  $now = [R13Desk]::Rect($Main)
  $clientSmall = [R13Desk]::ClientLogical($Main)
  $clientSmallOk = $clientSmall -and ([math]::Abs($clientSmall[0] - 1024) -le 1) -and ([math]::Abs($clientSmall[1] - 640) -le 1)
  $small = New-Object System.Collections.ArrayList
  for ($i = 0; $i -lt $views.Count; $i++) { Test-Deadline; $null = $small.Add((Open-View $Main $views[$i] ("1024-{0:D2}-{1}" -f ($i + 1), $views[$i]) 2000)) }
  # below the smallest size: the window keeps its minimum (WM_GETMINMAXINFO), the page never gets less
  $tooSmall = [R13Desk]::ResizeClientLogical($Main, 800, 480)
  Start-Sleep -Milliseconds 800
  $clientFloor = [R13Desk]::ClientLogical($Main)
  $floorOk = $clientFloor -and ($clientFloor[0] -ge 1023) -and ($clientFloor[1] -ge 639)
  $restored = [R13Desk]::SetRect($Main, $orig[0], $orig[1], $orig[2], $orig[3])
  Start-Sleep -Milliseconds 1200
  $after = [R13Desk]::Rect($Main)
  $back = Open-View $Main 'overview' 'restored-01-overview' 2000
  $sizeOk = (-not $resized.StartsWith('error')) -and $clientSmallOk -and $restored -and (($after -join ',') -eq ($orig -join ','))
  $smallOk = @($small | Where-Object { -not ($_.title_reached -and $_.connected -and $_.capture_ok) }).Count -eq 0
  Add-Check 'window.resized_1024x640_and_back' ($sizeOk -and $smallOk -and $back.capture_ok -and $back.connected) "client 1024 x 640 logical = $resized physical (read back: $(if ($clientSmall) { "$($clientSmall[0])x$($clientSmall[1])" } else { '?' })); 5 views captured; original rectangle restored" ([ordered]@{
      dpi = [R13Desk]::Dpi($Main); physical_size_original = "$($orig[2] - $orig[0])x$($orig[3] - $orig[1])"; physical_size_resized = "$($now[2] - $now[0])x$($now[3] - $now[1])"
      client_logical_resized = $(if ($clientSmall) { "$($clientSmall[0])x$($clientSmall[1])" } else { $null })
      views = $small; restored_same_rectangle = (($after -join ',') -eq ($orig -join ',')); restored_view = $back
    })
  Add-Check 'window.never_smaller_than_1024x640' ([bool]$floorOk) ("asked for a client of 800 x 480 logical ({0}); the window kept {1}" -f $tooSmall, $(if ($clientFloor) { "$($clientFloor[0])x$($clientFloor[1])" } else { '?' })) $null

  # The lower parts of the views whose charts and lanes show the last hour and day, including the time the service
  # did not run: scrolled one window height at a time (10 % overlap) through the page's ScrollPattern, captured.
  $invariant = [Globalization.CultureInfo]::InvariantCulture
  $pages = New-Object System.Collections.ArrayList
  foreach ($view in @('overview', 'remote', 'health')) {
    Test-Deadline
    $top = Open-View $Main $view ("page-{0}-0" -f $view) 1500
    $first = [R13Desk]::ScrollTo($Main, 0)
    $entry = [ordered]@{ view = $view; top_captured = $top.capture_ok; scroll = $first; view_size_percent = $null; shots = 0; shots_ok = 0 }
    if ($first.StartsWith('ok ')) {
      $v = [double]::Parse(($first -split ' ')[2], $invariant)
      $entry.view_size_percent = $v
      $step = $(if ($v -gt 0 -and $v -lt 100) { 0.9 * 100.0 * $v / (100.0 - $v) } else { 0.0 })
      $pos = 0.0
      while (($step -gt 0) -and ($pos -lt 100) -and ($entry.shots -lt 5)) {
        $pos = [math]::Min(100.0, $pos + $step)
        $null = [R13Desk]::ScrollTo($Main, $pos)
        Start-Sleep -Milliseconds 800
        $entry.shots++
        $pic = Save-Shot $Main ("page-{0}-{1}" -f $view, $entry.shots)
        if ($pic.ok) { $entry.shots_ok++ }
      }
      $null = [R13Desk]::ScrollTo($Main, 0)
    }
    $null = $pages.Add($entry)
  }
  $pagesOk = @($pages | Where-Object { -not ($_.top_captured -and $_.scroll.StartsWith('ok ') -and ($_.shots -ge 1) -and ($_.shots_ok -eq $_.shots)) }).Count -eq 0
  Add-Check 'window.lower_parts_of_three_views_captured' $pagesOk ("{0}" -f (($pages | ForEach-Object { "$($_.view): $($_.shots_ok) of $($_.shots) lower picture(s)" }) -join '; ')) ([ordered]@{ views = @($pages) })

  # ============================================================ 5 close hides; a second start shows the first window
  $null = [R13Desk]::Post($Main, $WM_CLOSE, 0, 0)
  $hidden = Wait-Until { if (-not [R13Desk]::IsWindowVisible($Main)) { $true } } 5 150
  $trayHidden = [R13Desk]::TrayRect($Main, 1)
  Add-Check 'window.close_hides_to_tray' ([bool]$hidden -and ($trayHidden -eq 'found') -and -not $hostRun.Proc.HasExited) 'WM_CLOSE hid the main window; the host and its icon stay' $null
  $sw2 = [Diagnostics.Stopwatch]::StartNew()
  $second = Start-Logged $HostExe @('--dev', '--allow-capture') 'host-second'
  $script:secondWindows = 0
  $exited2 = Wait-Until { $script:secondWindows = [math]::Max($script:secondWindows, @([R13Desk]::Windows([uint32]$second.Proc.Id, [NullString]::Value, $true)).Count); if ($second.Proc.HasExited) { $true } } 15 100
  $Timings.second_start_exit_s = Get-Seconds $sw2
  $shown = Wait-Until { if ([R13Desk]::IsWindowVisible($Main) -and -not [R13Desk]::IsIconic($Main)) { $true } } 5 150
  $mainCount = [R13Desk]::CountClass('RADAR13.Main.v1')
  $fg = ([R13Desk]::GetForegroundWindow() -eq $Main)
  $code2 = $(if ($exited2) { $second.Proc.ExitCode } else { $null })
  Add-Check 'window.second_start_exits_and_shows_the_first' ([bool]$exited2 -and ($code2 -eq 0) -and [bool]$shown -and ($mainCount -eq 1) -and ($secondWindows -eq 0)) ("second host exited with {0} after {1} s; first window shown: {2}; main windows: {3}; foreground: {4}" -f $code2, $Timings.second_start_exit_s, [bool]$shown, $mainCount, $fg) ([ordered]@{
      exit_code = $code2; visible_windows_of_the_second_process = $secondWindows; main_windows = $mainCount; first_window_foreground = $fg
    })
  if ($shown) { $null = Save-Shot $Main 'second-start-shown' }

  # ============================================================ 6 prompt in the prompt window, answered through UI Automation
  Test-Deadline
  $policyVersionBefore = (Get-Status).heartbeat.policy_version
  $rulesBefore = @((Invoke-Ctl @('rules') 20).Lines | Where-Object { $_.type -eq 'rules' } | ForEach-Object { @($_.rules) } | Where-Object { $_ } | ForEach-Object { [long]$_.id })
  $null = [R13Desk]::Post($Main, $WM_CLOSE, 0, 0)
  $null = Wait-Until { if (-not [R13Desk]::IsWindowVisible($Main)) { $true } } 5 150
  $watch = Start-Logged $SvcExe @('ctl', '--pipe', $Pipe, 'watch', '--seconds', '150') 'watch'
  Start-Sleep -Milliseconds 1500
  $swPrompt = [Diagnostics.Stopwatch]::StartNew()
  $simRun = Invoke-Tool $SimExe @('kbd-raw', '--hold-ms', '100', '--time-limit-ms', '10000') 30
  $simPrompt = Wait-Until {
    @(Get-LoggedLines $watch | Where-Object { $_.type -eq 'prompt' -and (Test-SamePath $_.prompt.app.path $SimExe) -and $_.prompt.capability -eq 'kbd.raw' } | ForEach-Object { $_.prompt }) | Select-Object -Last 1
  } 12 300
  if (-not $simPrompt) { throw "no prompt about the simulator (sim exit $($simRun.Exit))" }
  $seq = [long]$simPrompt.seq
  $offerIndex = -1
  for ($i = 0; $i -lt @($simPrompt.offers).Count; $i++) { $o = @($simPrompt.offers)[$i]; if ($o.decision -eq 'allow' -and $o.term.type -eq 'until_reboot') { $offerIndex = $i } }
  $otherPrompts = @(Get-LoggedLines $watch | Where-Object { $_.type -eq 'prompt' -and -not (Test-SamePath $_.prompt.app.path $SimExe) } | ForEach-Object { $_.prompt.seq } | Select-Object -Unique).Count
  Add-Check 'prompt.simulator_prompt_issued' ($offerIndex -ge 0) "record $seq, $($simPrompt.timing) prompt about kbd.raw with $(@($simPrompt.offers).Count) offers; until-restart offer at $offerIndex" ([ordered]@{
      seq = $seq; timing = $simPrompt.timing; capability = $simPrompt.capability; offers = @(@($simPrompt.offers) | ForEach-Object { [ordered]@{ capability = $_.capability; decision = $_.decision; term = $_.term.type } })
      withheld = @(@($simPrompt.withheld) | Where-Object { $_ } | ForEach-Object { [ordered]@{ capability = $_.capability; decision = $_.decision; reason = $_.reason } })
      other_programs_prompts_seen = $otherPrompts; sim_exit = $simRun.Exit
    })
  $Popup = Wait-Until { Get-VisiblePopup $hostPid } 15 200
  $Timings.popup_shown_s = Get-Seconds $swPrompt
  Add-Check 'prompt.popup_shown_while_main_hidden' ([bool]$Popup) "prompt window visible $($Timings.popup_shown_s) s after the simulator started" ([ordered]@{ topmost_popup_windows = @([R13Desk]::Windows([uint32]$hostPid, 'RADAR13.Popup.v1', $true)).Count })
  if (-not $Popup) { throw 'no prompt window' }
  $Popup = [IntPtr]$Popup
  $popupClient = [R13Desk]::ClientLogical($Popup)
  $popupClientOk = $popupClient -and ([math]::Abs($popupClient[0] - 440) -le 1) -and ($popupClient[1] -ge 419) -and ($popupClient[1] -le 641)
  Add-Check 'prompt.popup_client_size_logical' ([bool]$popupClientOk) ("prompt window client {0} logical pixels at {1} dpi (made for 440x640, not taller than the work area)" -f (Get-ClientText $Popup), $(if ($popupClient) { $popupClient[2] } else { '?' })) $null
  # Other programs' questions may be open too (the service observes the whole computer). The front card is the
  # simulator's when its foot names the simulator's record, or the card's own name (its title) names the simulator.
  # Otherwise the simulator's peek button is invoked, else the "+N" button, which only moves the front card to the
  # back of this window's queue (prompt/back): no other question is answered or touched.
  $recordText = $T.Record.Replace('{seq}', "$seq")
  $script:reorders = [ordered]@{ peek = 0; more = 0 }
  $script:lastFront = $null
  $front = Wait-Until {
    $s = Get-PageState $Popup
    $card = @($s.Rows | Where-Object { $_.Class -match '^pcard(\s|$)' -and $_.Class -notmatch 'pcard--peek' }) | Select-Object -First 1
    $script:lastFront = $(if ($card) { 'other' } else { 'none' })
    if ($s.Names.Contains($recordText) -or ($card -and $card.Name -and $card.Name.IndexOf('r13-sim', [StringComparison]::OrdinalIgnoreCase) -ge 0)) { return $s }
    if ($card -and ($script:reorders.peek + $script:reorders.more) -lt 12) {
      if ([R13Desk]::Invoke($Popup, 'Button', 'r13-sim', $true, 'pcard__peek') -eq 'ok') { $script:reorders.peek++ }
      elseif ([R13Desk]::Invoke($Popup, 'Button', '', $true, 'pcard__more') -eq 'ok') { $script:reorders.more++ }
    }
    $null
  } 20 600
  Add-Check 'prompt.front_card_is_the_simulator' ([bool]$front) ("the front card is the simulator's (record {0}); reordered with peek {1}x, +N {2}x" -f $seq, $script:reorders.peek, $script:reorders.more) ([ordered]@{ reorders = $script:reorders; front_seen = $script:lastFront })
  if (-not $front) {
    $null = Save-Shot $Popup 'popup-prompt-not-found'
    # Diagnosis (real program names: stays in the work directory under target\, kept only with -KeepWork).
    $dump = @(Get-PageState $Popup).Rows | Where-Object { $_.Class -match 'pcard|pstack|btn' } | ForEach-Object { "$($_.Type)|$($_.Class)|$($_.Name)" }
    [IO.File]::WriteAllLines((Join-Path $Work 'popup-uia.txt'), [string[]]@($dump), (New-Object Text.UTF8Encoding($false)))
    throw 'the simulator card is not in front'
  }
  Start-Sleep -Milliseconds 1200   # a card that has just come to the front ignores clicks for 600 ms
  $null = Save-Shot $Popup 'popup-prompt'
  $swDecide = [Diagnostics.Stopwatch]::StartNew()
  # The card can be re-rendered between finding the button and invoking it (ElementNotAvailable), so the invoke is
  # tried up to 4 times, 500 ms apart. A retry happens only while the simulator's card is still in front and shows
  # no result yet: a click that went through is never repeated and no other program's question is ever answered.
  $invTries = New-Object 'System.Collections.Generic.List[string]'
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
    $inv = [R13Desk]::Invoke($Popup, 'Button', $T.Reboot, $true, 'btn')
    $invTries.Add($inv)
    if ($inv -eq 'ok') { break }
  }
  $invText = ($invTries -join ', then ')
  # The card says which rule was created and, since model v5b, whom it applies to: this window runs elevated, so the
  # rule is for every user of the computer (scope machine).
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
  $Timings.decision_result_s = Get-Seconds $swDecide
  if ($accepted) { $ruleCreated = $accepted; $null = Save-Shot $Popup 'popup-accepted' }
  $scopeShown = $(if ($null -eq $script:acceptedScope) { 'not shown' } elseif ($script:acceptedScope -eq $T.ScopeMachine) { 'machine' } elseif ($script:acceptedScope -eq $T.ScopeUser) { 'user' } else { 'other' })
  Add-Check 'prompt.answered_through_uia_and_decision_result_shown' (($inv -eq 'ok') -and [bool]$accepted -and ($scopeShown -eq 'machine')) ("Invoke on the until-restart offer: {0}; the card says rule {1} was created after {2} s, scope: {3}" -f $invText, $accepted, $Timings.decision_result_s, $scopeShown) ([ordered]@{ invoke = $inv; invoke_tries = @($invTries); rule = $accepted; scope_shown = $scopeShown })
  # The answered card leaves the window (after its short "accepted" line); the window hides itself only when no
  # question is left (popup.js): other programs' open questions keep it on screen, by design.
  $cardLeft = Wait-Until {
    if (-not [R13Desk]::IsWindowVisible($Popup)) { return 'window_hidden' }
    $s = Get-PageState $Popup
    $simCards = @($s.Rows | Where-Object { $_.Class -match '^pcard(\s|$)' -and $_.Name -and $_.Name.IndexOf('r13-sim', [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count
    if (($s.Count -gt 0) -and -not $s.Error -and ($simCards -eq 0) -and -not $s.Names.Contains($recordText)) { 'card_gone' }
  } 10 400
  $hiddenPopup = Wait-Until { if (-not [R13Desk]::IsWindowVisible($Popup)) { $true } } 6 250
  $Timings.popup_after_answer_s = Get-Seconds $swDecide
  $openOthers = 0
  if (-not $hiddenPopup) {
    $null = Save-Shot $Popup 'popup-after-answer'
    $w2 = Invoke-Ctl @('watch', '--seconds', '2') 20
    $openSeqs = @($w2.Lines | Where-Object { $_.type -eq 'prompt' } | ForEach-Object { [long]$_.prompt.seq } | Select-Object -Unique)
    $closedSeqs = @($w2.Lines | Where-Object { $_.type -eq 'prompt_closed' } | ForEach-Object { [long]$_.seq })
    $openOthers = @($openSeqs | Where-Object { $closedSeqs -notcontains $_ -and $_ -ne $seq }).Count
  }
  $popupOk = [bool]$cardLeft -and ([bool]$hiddenPopup -or ($openOthers -gt 0))
  Add-Check 'prompt.answered_card_leaves_and_window_hides_when_nothing_is_left' $popupOk ("simulator card: {0}; window {1}" -f $(if ($cardLeft) { 'gone' } else { 'still shown' }), $(if ($hiddenPopup) { "hid itself $($Timings.popup_after_answer_s) s after the answer" } else { "stays: $openOthers other question(s) still open (by design)" })) ([ordered]@{ other_open_questions = $openOthers })
  $closed = Wait-Until { @(Get-LoggedLines $watch | Where-Object { $_.type -eq 'prompt_closed' -and [long]$_.seq -eq $seq }) | Select-Object -First 1 } 5 300
  Add-Check 'prompt.service_closed_it_as_answered' ($closed.reason -eq 'answered') "prompt_closed for record $seq in a second client: $($closed.reason)" $null
  $rulesNow = @((Invoke-Ctl @('rules') 20).Lines | Where-Object { $_.type -eq 'rules' } | ForEach-Object { @($_.rules) } | Where-Object { $_ })
  $rule = @($rulesNow | Where-Object { $ruleCreated -and [long]$_.id -eq $ruleCreated }) | Select-Object -First 1
  # Rule.scope is absent for a machine-wide rule (since model v5b); an elevated client's rule is machine-wide.
  $ruleScope = $(if ($rule) { if ($rule.PSObject.Properties.Name -contains 'scope' -and $rule.scope) { "$($rule.scope)" } else { 'machine' } } else { $null })
  $ruleOk = $rule -and (Test-SamePath $rule.subject.app $SimExe) -and $rule.capability -eq 'kbd.raw' -and $rule.decision -eq 'allow' -and $rule.term.type -eq 'until_reboot' -and ($ruleScope -eq 'machine')
  $newRules = @($rulesNow | Where-Object { $rulesBefore -notcontains [long]$_.id })
  Add-Check 'prompt.rule_for_the_simulator_only' ([bool]$ruleOk -and ($newRules.Count -eq 1)) ("rule {0}: {1} {2} {3}, scope {4}, subject is the simulator: {5}; new rules: {6}" -f $ruleCreated, $rule.capability, $rule.decision, $rule.term.type, $ruleScope, $(if ($rule) { Test-SamePath $rule.subject.app $SimExe } else { $false }), $newRules.Count) ([ordered]@{
      rule = $(if ($rule) { [ordered]@{ id = $rule.id; capability = $rule.capability; decision = $rule.decision; term = $rule.term.type; scope = $ruleScope; subject = (ConvertTo-RepoPath $rule.subject.app); pinned_to_content = [bool]$rule.subject.sha256; origin_seq = $rule.origin_seq } } else { $null })
    })
  $added = Wait-Until { @(Get-Records @('"type":"rule_added"') | Where-Object { $ruleCreated -and [long]$_.body.change.rule.id -eq $ruleCreated }) | Select-Object -First 1 } 5 500
  Add-Check 'prompt.journal_has_the_decision' ($added -and ([long]$added.body.change.rule.origin_seq -eq $seq)) ("rule_added at record {0}, origin record {1}" -f $added.seq, $added.body.change.rule.origin_seq) $null

  # the policy back as it began: revoke over the pipe
  $rev = $null; $revoked = $null; $rulesEnd = @()
  if ($ruleCreated) {
    $r = Invoke-Ctl @('revoke', '--rule', "$ruleCreated") 20
    $rev = @($r.Lines | Where-Object { $_.type -eq 'decision_result' }) | Select-Object -Last 1
    $ruleRevoked = ($r.Exit -eq 0) -and $rev -and -not $rev.error -and ([long]$rev.rule -eq $ruleCreated)
    $revoked = Wait-Until { @(Get-Records @('"type":"rule_revoked"') | Where-Object { [long]$_.body.change.id -eq $ruleCreated }) | Select-Object -First 1 } 5 500
  }
  $rulesEnd = @((Invoke-Ctl @('rules') 20).Lines | Where-Object { $_.type -eq 'rules' } | ForEach-Object { @($_.rules) } | Where-Object { $_ } | ForEach-Object { [long]$_.id })
  $sameRules = (($rulesEnd | Sort-Object) -join ',') -eq (($rulesBefore | Sort-Object) -join ',')
  Add-Check 'prompt.rule_revoked_rules_as_before' ($ruleRevoked -and [bool]$revoked -and $sameRules) ("ctl revoke --rule {0}: {1}; rule_revoked at record {2}; rules before {3}, after {4}" -f $ruleCreated, $(if ($ruleRevoked) { 'ok' } else { 'failed' }), $revoked.seq, $rulesBefore.Count, $rulesEnd.Count) ([ordered]@{ policy_version_before = $policyVersionBefore; policy_version_after = (Get-Status).heartbeat.policy_version })

  # ============================================================ 7 exit through the tray menu
  Test-Deadline
  $webviewIds = @(Get-ProcessTree $hostPid)
  $swExit = [Diagnostics.Stopwatch]::StartNew()
  $null = [R13Desk]::Post($Main, $WM_APP_TRAY, 0, ((1 -shl 16) -bor $WM_CONTEXTMENU))
  $menu = Wait-Until { @([R13Desk]::Windows([uint32]$hostPid, '#32768', $true)) | Select-Object -First 1 } 5 100
  $menuInfo = [ordered]@{ shown = [bool]$menu; items = $null; separator_at = $null; exit_highlighted = $false; keys_up = 0 }
  if ($menu) {
    $menu = [IntPtr]$menu
    $items = @([R13Desk]::MenuItems($menu))
    $menuInfo.items = $items.Count
    $menuInfo.separator_at = @(for ($i = 0; $i -lt $items.Count; $i++) { if (($items[$i] -split '\|', 3)[1] -eq '1') { $i } })
    $null = Save-Shot $menu 'tray-menu'
    $last = $items.Count - 1
    for ($k = 0; $k -lt 4 -and $last -ge 0; $k++) {
      $null = [R13Desk]::Post($menu, $WM_KEYDOWN, $VK_UP, 1); $menuInfo.keys_up++
      Start-Sleep -Milliseconds 300
      $now = @([R13Desk]::MenuItems($menu))
      if ($now.Count -eq $items.Count -and $now[$last].StartsWith('1|')) { $menuInfo.exit_highlighted = $true; break }
    }
    if ($menuInfo.exit_highlighted -and $items.Count -eq 4 -and (@($menuInfo.separator_at) -join ',') -eq '2') {
      $null = [R13Desk]::Post($menu, $WM_KEYDOWN, $VK_RETURN, 1)
      if ($hostRun.Proc.WaitForExit(20000)) { $exitPath = 'tray_menu' }
    } else {
      $null = [R13Desk]::Post($menu, $WM_KEYDOWN, $VK_ESCAPE, 1)
    }
  }
  if (-not $exitPath) {
    $null = [R13Desk]::Post($Main, $WM_DESTROY, 0, 0)
    if ($hostRun.Proc.WaitForExit(15000)) { $exitPath = 'wm_destroy_fallback' }
  }
  $Timings.host_exit_s = Get-Seconds $swExit
  $hostCode = $(if ($hostRun.Proc.HasExited) { $hostRun.Proc.ExitCode } else { $null })
  Add-Check 'exit.tray_menu_exit' (($exitPath -eq 'tray_menu') -and ($hostCode -eq 0)) ("path {0}; exit code {1} after {2} s; menu items {3}, separator at {4}" -f $exitPath, $hostCode, $Timings.host_exit_s, $menuInfo.items, (@($menuInfo.separator_at) -join ',')) ([ordered]@{ menu = $menuInfo; stderr_bytes = (Read-Shared $hostRun.Err).Length })
  $trayGone = Wait-Until { $r = [R13Desk]::TrayRect($Main, 1); if ($r -ne 'found') { $r } } 5 250
  $trayUiaEnd = [R13Desk]::TrayUia('RADAR-13')
  Add-Check 'exit.tray_icon_removed' ([bool]$trayGone -and -not $trayUiaEnd) ("Shell_NotifyIconGetRect: {0}; taskbar UI Automation: {1}" -f $(if ($trayGone) { 'absent' } else { 'still found' }), $(if ($trayUiaEnd) { 'found' } else { 'not found' })) $null
  $leftWebview = Wait-Until { $a = @(Get-AliveIds $webviewIds); if ($a.Count -eq 0) { 'none' } } 15 500
  Add-Check 'exit.webview2_processes_ended' ([bool]$leftWebview) ("{0} child process(es) of the host; alive after exit: {1}" -f $webviewIds.Count, @(Get-AliveIds $webviewIds).Count) $null

  # ============================================================ 8 stop the service
  $scan2 = Get-ScanStatus
  # Safety net while the service still runs: a rule this run created for the simulator and did not revoke in step 6.
  $safetyNet = $(if (-not $ruleRevoked) { Revoke-NewSimRules } else { @(0, 0) })
  $swStop = [Diagnostics.Stopwatch]::StartNew()
  $stop = Invoke-Ctl @('shutdown') 15
  $svcExited = $svc.Proc.WaitForExit(30000)
  $Timings.service_stop_s = Get-Seconds $swStop
  $stopped = @(Get-LoggedLines $svc | Where-Object { $_.event -eq 'stopped' }) | Select-Object -Last 1
  $lastStop = @(Get-Records @('"type":"service_stop"')) | Select-Object -Last 1
  Add-Check 'stop.ctl_shutdown_clean' ($svcExited -and ($svc.Proc.ExitCode -eq 0) -and $stopped.clean -and ($lastStop.body.reason -eq 'service.stop_requested')) ("exit code {0} after {1} s; stopped clean: {2}; journal ServiceStop {3}" -f $(if ($svcExited) { $svc.Proc.ExitCode } else { 'none' }), $Timings.service_stop_s, $stopped.clean, $lastStop.body.reason) ([ordered]@{ scan_events_status_before_stop = $scan2; ctl_exit = $stop.Exit; simulator_rules_revoked_by_the_safety_net = $safetyNet[0]; safety_net_revokes_failed = $safetyNet[1] })
  $ver = Invoke-Tool $SvcExe @('verify-journal', '--data-dir', $Data) 90
  $v = $null; try { $v = $ver.Out | ConvertFrom-Json } catch {}
  Add-Check 'stop.journal_verifies' (($ver.Exit -eq 0) -and $v.ok -and $v.anchored) ("ok {0}, chain intact {1}, anchored {2}, {3} records" -f $v.ok, $v.chain_intact, $v.anchored, $v.records) ([ordered]@{ exit = $ver.Exit; breaks_total = $v.breaks_total; anomalies_total = $v.anomalies_total; torn_tail = $v.torn_tail })

  # This run's records, read only: counts by level and kind; hooks that cannot see keystrokes stay information and are
  # folded; RADAR-13's own images are never asked about. Counts only: no name, path or module reaches the result.
  $tail = Get-RunTail
  Add-Check 'journal.run_tail_quiet_for_own_window_and_ui_automation_hooks' ($tail.found -and ($tail.non_keyboard_hooks.above_info -eq 0) -and ($tail.non_keyboard_hooks.groups_over_limit -eq 0) -and ($tail.own_images.asked -eq 0)) ("{0} records from this run's start: {1}; hooks that cannot see keystrokes: {2} record(s) ({3} first, {4} summaries of {5} calls; {6} from UIAutomationCore), {7} above info; own images asked about: {8}" -f $tail.records, (($tail.by_level.Keys | ForEach-Object { "$_ $($tail.by_level[$_])" }) -join ', '), $tail.non_keyboard_hooks.records, $tail.non_keyboard_hooks.firsts, $tail.non_keyboard_hooks.summaries, $tail.non_keyboard_hooks.calls_folded, $tail.non_keyboard_hooks.ui_automation_module, $tail.non_keyboard_hooks.above_info, $tail.own_images.asked) $tail
} catch {
  Add-Check 'script.completed_without_error' $false ("error at line {0}: {1}" -f $_.InvocationInfo.ScriptLineNumber, ("$_" -replace [regex]::Escape($Repo), '<repo>')) $null
  if ($svc) { Write-Host '--- service stderr (tail)'; Write-Host ((Read-Shared $svc.Err) -split "`n" | Select-Object -Last 15 | Out-String) }
} finally {
  # ------------------------------------------------------------ cleanup: everything this script started
  $cleanupNotes = New-Object System.Collections.ArrayList
  # A rule this run created for the simulator is revoked also when a step failed, while the service still runs.
  if ($svc -and -not $svc.Proc.HasExited -and ($null -ne $rulesBefore) -and -not $ruleRevoked) {
    try {
      $net = Revoke-NewSimRules
      for ($i = 0; $i -lt $net[0]; $i++) { $null = $cleanupNotes.Add('a rule this run created for the simulator was revoked by the cleanup') }
      for ($i = 0; $i -lt $net[1]; $i++) { $null = $cleanupNotes.Add('revoking a rule for the simulator failed') }
    } catch { $null = $cleanupNotes.Add('revoking the simulator rules failed') }
  }
  if ($hostRun -and -not $hostRun.Proc.HasExited) {
    if ($Main -ne [IntPtr]::Zero) { $null = [R13Desk]::Post($Main, $WM_DESTROY, 0, 0) }
    if (-not $hostRun.Proc.WaitForExit(10000)) { try { $hostRun.Proc.Kill(); $null = $hostRun.Proc.WaitForExit(5000) } catch {}; $null = $cleanupNotes.Add('host killed') } else { $null = $cleanupNotes.Add('host ended through WM_DESTROY') }
    if (-not $webviewIds -or $webviewIds.Count -eq 0) { $webviewIds = @() }
  }
  if ($svc -and -not $svc.Proc.HasExited) {
    try { $null = Invoke-Ctl @('shutdown') 15 } catch {}
    if (-not $svc.Proc.WaitForExit(30000)) { try { $svc.Proc.Kill(); $null = $svc.Proc.WaitForExit(5000) } catch {}; $null = $cleanupNotes.Add('service killed') } else { $null = $cleanupNotes.Add('service stopped by the cleanup') }
  }
  foreach ($p in $Started) { try { if (-not $p.HasExited) { $p.Kill(); $null = $p.WaitForExit(5000) } } catch {} }
  foreach ($id in @(Get-AliveIds $webviewIds)) { try { Stop-Process -Id $id -Force -ErrorAction Stop; $null = $cleanupNotes.Add('a WebView2 process of the host was stopped') } catch {} }
  Start-Sleep -Milliseconds 500
  try {
    $leftEtw = @(Get-EtwSessions | Where-Object { $before.etw -notcontains $_ })
    foreach ($n in $leftEtw) { if ($svc -and $n -like "RADAR13-*-$($svc.Proc.Id)") { cmd /c "logman stop $n -ets >nul 2>&1" | Out-Null } }
    $wfpEnd = $(try { Get-WfpCount } catch { -1 })
    $leftProcs = @(Get-OurProcesses).Count
    $leftPipes = @(Get-DevPipes).Count
    $kwEnd = Get-NetshKeywords
    $settingsEnd = $(if ($Data) { Get-FileHashOrNull (Join-Path $Data 'system-settings.json') } else { $null })
    $polEnd = $(if ($Data) { Read-Policy $Data } else { $null })
    $productRemoved = $null
    if ($before.Contains('product_dir') -and -not $before.product_dir -and (Test-Path $ProductDir)) {
      for ($i = 0; $i -lt 30; $i++) { try { Remove-Item -Recurse -Force $ProductDir -ErrorAction Stop; break } catch { Start-Sleep -Milliseconds 500 } }
      $productRemoved = -not (Test-Path $ProductDir)
    }
    if (-not $KeepWork) { Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue }
    $Timings.total_s = Get-Seconds $RunWatch
    Add-Check 'cleanup.nothing_left_running' (($leftEtw.Count -eq 0) -and ($wfpEnd -eq $before.wfp) -and ($leftProcs -eq 0) -and ($leftPipes -eq 0)) ("RADAR-13 processes {0}, developer pipes {1}, new RADAR13 ETW sessions {2}, RADAR-13 WFP matches {3} (before {4})" -f $leftProcs, $leftPipes, $leftEtw.Count, $wfpEnd, $before.wfp) ([ordered]@{ cleanup_actions = @($cleanupNotes); work_directory_kept = [bool]$KeepWork })
    Add-Check 'cleanup.wfp_port_scan_keyword_still_on' ($kwEnd.PortScanOn -and ($kwEnd.Value -eq $before.keywords.Value)) "netsh keywords before $($before.keywords.Value), after $($kwEnd.Value); no setter was called" $null
    Add-Check 'cleanup.system_settings_file_unchanged' (($null -ne $Data) -and ($settingsEnd -eq $before.settings_hash)) ("system-settings.json {0}" -f $(if ($null -eq $before.settings_hash -and $null -eq $settingsEnd) { 'absent before and after' } elseif ($settingsEnd -eq $before.settings_hash) { 'has the same SHA-256 as before' } else { 'changed or missing' })) $null
    Add-Check 'cleanup.policy_rules_as_before' (($null -ne $polEnd) -and $before.Contains('policy') -and ($polEnd.RulesJson -eq $before.policy.RulesJson) -and ($polEnd.Mode -eq $before.policy.Mode)) ("policy.json rules {0} -> {1}, mode {2} -> {3}" -f $before.policy.Rules.Count, $polEnd.Rules.Count, $before.policy.Mode, $polEnd.Mode) $null
    if ($null -ne $productRemoved) { Add-Check 'cleanup.product_user_folder_removed' $productRemoved 'the per-user folder (WebView2 profile) did not exist before this run and was removed' $null }
    $clipEnd = [R13Desk]::GetClipboardSequenceNumber()
    $Timings.clipboard_sequence_changed_informational = ($before.Contains('clipboard_sequence') -and ($clipEnd -ne $before.clipboard_sequence))
  } catch {
    Add-Check 'cleanup.checks_completed' $false ("error at line {0}: {1}" -f $_.InvocationInfo.ScriptLineNumber, "$_") $null
  }
}

# ---------------------------------------------------------------- result
$buildText = '26200.9974'
try { $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'; $buildText = "$($cv.CurrentBuild).$($cv.UBR)" } catch {}
function New-Result {
  $passed = @($Checks | Where-Object { $_.pass }).Count
  $failed = $Checks.Count - $passed
  [ordered]@{
    experiment = 'desktop-live'
    build = $buildText
    run_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    service = "radar13-service run --dev (debug build, target\$TargetDir), developer pipe"
    window = 'radar13 --dev --allow-capture (debug build), started from the elevated lab shell'
    model = 'v5b'
    data_dir = $dataKind
    verdict = $(if (($Checks.Count -gt 0) -and ($failed -eq 0)) { 'pass' } else { 'fail' })
    summary = [ordered]@{ checks = $Checks.Count; passed = $passed; failed = $failed }
    timings_s = $Timings
    captures = $Captures
    checks = $Checks
  }
}
function ConvertTo-ResultJson($Result, [switch]$Redact) {
  $json = $Result | ConvertTo-Json -Depth 24
  if ($Redact) {
    # Defence in depth (the values are built without these; the privacy check below counts them before this).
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
    pid_fields = [regex]::Matches($Json, '"(pid|process_id)"\s*:').Count
    user_sids = [regex]::Matches($Json, 'S-1-5-21-\d').Count
    ipv4_addresses = [regex]::Matches($Json, '\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b').Count
    user_name = $(if ($env:USERNAME) { [regex]::Matches($Json, '\b' + [regex]::Escape($env:USERNAME) + '\b').Count } else { 0 })
    machine_name = $(if ($env:COMPUTERNAME) { [regex]::Matches($Json, '(?i)\b' + [regex]::Escape($env:COMPUTERNAME) + '\b').Count } else { 0 })
  }
}
$privacy = Get-PrivacyFindings (ConvertTo-ResultJson (New-Result))
$clean = @($privacy.Values | Where-Object { $_ -ne 0 }).Count -eq 0
Add-Check 'privacy.result_has_no_personal_data' $clean 'no paths, process ids, SIDs, addresses, user or machine name in this file' $privacy
$result = New-Result
$json = ConvertTo-ResultJson $result -Redact
[IO.File]::WriteAllText($ResultFile, $json, (New-Object Text.UTF8Encoding($false)))
Write-Host "result: $($result.summary.passed) / $($result.summary.checks) checks passed, verdict $($result.verdict) -> lab\results\26200.9974\desktop-live.json; screenshots in $(ConvertTo-RepoPath $OutDir)"
