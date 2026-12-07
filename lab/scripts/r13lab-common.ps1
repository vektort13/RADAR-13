# r13lab-common.ps1 -- shared harness for the RADAR-13 Win32k ETW lab (dot-source it; elevated PowerShell 5.1).
#
# What it does for every experiment script:
#   1. records the INTERACTIVE clipboard sequence number (proof that the lab did not touch the user's clipboard),
#   2. starts a file-mode ETW session named r13lab-<tag> (Microsoft-Windows-Win32k + Microsoft-Windows-Kernel-Clipboard),
#   3. runs the harmless test subject (r13lab-helper-x64/x86.exe, see r13lab-helper.cs),
#   4. queries the session health BEFORE stopping it (logman query + ControlTrace: EventsLost / buffers lost),
#   5. stops the session in a finally block, converts the .etl with tracerpt and maps every ETW event that involves
#      one of the helper PIDs to the exact API call (STEP line) whose time window contains it.
# Raw artefacts go to lab\results\26200.9974\raw\ (git-ignored).
$ErrorActionPreference = 'Stop'

$script:R13Lab     = Split-Path -Parent $PSScriptRoot
$script:R13Raw     = Join-Path $script:R13Lab 'results\26200.9974\raw'
$script:R13Bin     = Join-Path $script:R13Raw 'bin'
$script:R13X64     = Join-Path $script:R13Bin 'r13lab-helper-x64.exe'
$script:R13X86     = Join-Path $script:R13Bin 'r13lab-helper-x86.exe'
$script:R13Budget  = Join-Path $script:R13Raw 'f24-budget.txt'
$script:R13Win32k  = '{8C416C79-D49B-4F01-A467-E56D3AA8234C}'
$script:R13KClip   = '{FA8B6373-5A3D-5411-8D69-FA704C43D68C}'
New-Item -ItemType Directory -Force $script:R13Raw, $script:R13Bin | Out-Null

if (-not ('R13Etw' -as [type])) {
  Add-Type -TypeDefinition (Get-Content (Join-Path $PSScriptRoot 'r13lab-etw.cs') -Raw) -ReferencedAssemblies 'System.Xml', 'System.Xml.Linq', 'System.Core'
}

function Assert-R13Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $p = New-Object Security.Principal.WindowsPrincipal($id)
  if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'elevated PowerShell required' }
}

function Start-R13Session {
  param([string]$Name, [string]$Etl, [string]$Win32kKeywords = '0xC0000000400', [switch]$NoKernelClipboard, [string[]]$ExtraLogmanArgs = @())
  if ($Name -notlike 'r13lab-*') { throw "session name must start with r13lab-: $Name" }
  cmd /c "logman stop $Name -ets >nul 2>&1" | Out-Null
  if (Test-Path $Etl) { Remove-Item $Etl -Force }
  $extra = ($ExtraLogmanArgs -join ' ')
  $o = cmd /c "logman start $Name -p `"Microsoft-Windows-Win32k`" $Win32kKeywords 0x5 -o `"$Etl`" $extra -ets 2>&1"
  if ($LASTEXITCODE -ne 0) { throw "logman start failed: $o" }
  if (-not $NoKernelClipboard) {
    $o = cmd /c "logman update $Name -p `"Microsoft-Windows-Kernel-Clipboard`" 0xFFFFFFFFFFFFFFFF 0x5 -ets 2>&1"
    if ($LASTEXITCODE -ne 0) { cmd /c "logman stop $Name -ets >nul 2>&1" | Out-Null; throw "logman update failed: $o" }
  }
  Start-Sleep -Milliseconds 400
}

function Get-R13Health {
  param([string]$Name)
  $q = (cmd /c "logman query $Name -ets 2>&1") -join "`r`n"
  $c = [R13Etw]::Query($Name)
  return "=== logman query $Name -ets (taken BEFORE stop)`r`n$q`r`n=== ControlTrace(EVENT_TRACE_CONTROL_QUERY)`r`n$c`r`n"
}

function Stop-R13Session {
  param([string]$Name)
  cmd /c "logman stop $Name -ets >nul 2>&1" | Out-Null
}

function Invoke-R13Helper {
  # Runs the helper synchronously with no console window; returns exit code. All evidence goes to the --log file.
  param([string]$Exe, [string[]]$HelperArgs, [int]$TimeoutSec = 150)
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $Exe
  $psi.Arguments = ($HelperArgs | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $p = [System.Diagnostics.Process]::Start($psi)
  $so = $p.StandardOutput.ReadToEndAsync()
  $se = $p.StandardError.ReadToEndAsync()
  if (-not $p.WaitForExit($TimeoutSec * 1000)) { try { $p.Kill() } catch {}; throw "helper timed out: $($psi.Arguments)" }
  $p.WaitForExit()
  $out = $so.Result; $err = $se.Result
  if ($out) { Write-Host "[helper stdout] $out" }
  if ($err) { Write-Host "[helper stderr] $err" }
  return [pscustomobject]@{ ExitCode = $p.ExitCode; Pid = $p.Id }
}

function Start-R13HelperAsync {
  # Starts the helper without waiting (still inside one synchronous script run; caller must wait for it).
  param([string]$Exe, [string[]]$HelperArgs)
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $Exe
  $psi.Arguments = ($HelperArgs | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  return [System.Diagnostics.Process]::Start($psi)
}

function Read-R13Steps {
  param([string]$Log)
  $steps = New-Object System.Collections.ArrayList
  $infos = New-Object System.Collections.ArrayList
  $pids = New-Object 'System.Collections.Generic.HashSet[int]'
  if (-not (Test-Path $Log)) { return [pscustomobject]@{ Steps = $steps; Infos = $infos; Pids = $pids } }
  foreach ($line in [System.IO.File]::ReadAllLines($Log)) {
    $f = $line.Split('|')
    if ($f[0] -eq 'STEP' -and $f.Length -ge 6) {
      $null = $pids.Add([int]$f[1])
      $null = $steps.Add([pscustomobject]@{
          Pid = [int]$f[1]; Name = $f[2]; T0 = [R13Etw]::ParseTime($f[3]); T1 = [R13Etw]::ParseTime($f[4])
          Result = ($f[5..($f.Length - 1)] -join '|'); Events = (New-Object System.Collections.ArrayList) })
    } elseif ($f[0] -eq 'INFO' -and $f.Length -ge 4) {
      $null = $pids.Add([int]$f[1])
      $null = $infos.Add([pscustomobject]@{ Pid = [int]$f[1]; Key = $f[2]; Value = ($f[3..($f.Length - 1)] -join '|') })
    } elseif ($f[0] -eq 'FATAL') {
      $null = $infos.Add([pscustomobject]@{ Pid = [int]$f[1]; Key = 'FATAL'; Value = ($f[2..($f.Length - 1)] -join '|') })
    }
  }
  return [pscustomobject]@{ Steps = $steps; Infos = $infos; Pids = $pids }
}

function Invoke-R13Capture {
  # -Body receives the path of the step log; it runs helpers and may return extra PIDs to treat as "ours".
  param([string]$Tag, [scriptblock]$Body, [string]$Win32kKeywords = '0xC0000000400', [switch]$NoKernelClipboard, [string[]]$ExtraLogmanArgs = @())
  Assert-R13Admin
  $session = "r13lab-$Tag"
  $etl = Join-Path $script:R13Raw "$Tag.etl"
  $xml = Join-Path $script:R13Raw "$Tag.xml"
  $log = Join-Path $script:R13Raw "$Tag.steps.log"
  $healthFile = Join-Path $script:R13Raw "$Tag.health.txt"
  foreach ($f in $etl, $xml, $log, $healthFile) { if (Test-Path $f) { Remove-Item $f -Force } }
  $seqBefore = [R13Etw]::GetClipboardSequenceNumber()
  $health = ''
  $extraPids = @()
  $tStart = [DateTime]::UtcNow
  Start-R13Session -Name $session -Etl $etl -Win32kKeywords $Win32kKeywords -NoKernelClipboard:$NoKernelClipboard -ExtraLogmanArgs $ExtraLogmanArgs
  try {
    $extraPids = @(& $Body $log)
    Start-Sleep -Milliseconds 700
    $health = Get-R13Health $session
  } finally {
    Stop-R13Session $session
  }
  $tEnd = [DateTime]::UtcNow
  $seqAfter = [R13Etw]::GetClipboardSequenceNumber()
  Set-Content -Path $healthFile -Value $health -Encoding UTF8
  Push-Location $script:R13Raw
  try { $null = cmd /c "tracerpt `"$etl`" -o `"$xml`" -of XML -lr -y 2>&1" } finally { Pop-Location }
  $events = [R13Etw]::Parse($xml)
  $st = Read-R13Steps $log
  foreach ($x in $extraPids) { if ($x -is [int]) { $null = $st.Pids.Add($x) } }
  return [pscustomobject]@{
    Tag = $Tag; Session = $session; Etl = $etl; Xml = $xml; Log = $log; Events = $events; Steps = $st.Steps; Infos = $st.Infos; Pids = $st.Pids
    SeqBefore = $seqBefore; SeqAfter = $seqAfter; Health = $health; Start = $tStart; End = $tEnd; Keywords = $Win32kKeywords
  }
}

function Test-R13EventIsOurs {
  param($Ev, $Pids)
  if ($Pids.Contains($Ev.Pid)) { return $true }
  foreach ($v in $Ev.Values) { $n = 0; if ([int]::TryParse($v, [ref]$n)) { if ($n -gt 4 -and $Pids.Contains($n)) { return $true } } }
  return $false
}

function Format-R13Event {
  param($Ev, [long]$RelTo = 0)
  $rel = if ($RelTo -gt 0) { '{0,9:N3}ms' -f (($Ev.TimeTicksUtc - $RelTo) / 10000.0) } else { '' }
  $prov = $Ev.Provider -replace 'Microsoft-Windows-', ''
  return ('{0} {1}/{2} v{3} execPid={4} tid={5} :: {6}' -f $rel, $prov, $Ev.Id, $Ev.Version, $Ev.Pid, $Ev.Tid, $Ev.Data)
}

function Write-R13Report {
  # Prints and saves the evidence table: every STEP with the events that fall into its time window.
  param($Cap, [int]$ToleranceMs = 3, [int]$MaxEventsPerStep = 12, [switch]$Quiet)
  $out = New-Object System.Collections.ArrayList
  $null = $out.Add("##### capture '$($Cap.Tag)'  session=$($Cap.Session)  Win32k keywords=$($Cap.Keywords)  window(UTC)=$($Cap.Start.ToString('o')) .. $($Cap.End.ToString('o'))")
  $null = $out.Add("interactive clipboard sequence number: before=$($Cap.SeqBefore) after=$($Cap.SeqAfter) -> " + $(if ($Cap.SeqBefore -eq $Cap.SeqAfter) { 'UNCHANGED' } else { 'CHANGED (see note below)' }))
  $lossLine = ($Cap.Health -split "`r?`n" | Where-Object { $_ -match 'EventsLost=' }) -join ' '
  $bufLine = ($Cap.Health -split "`r?`n" | Where-Object { $_ -match 'Buffers Lost|Buffers Written|Buffer Size|Clock Type' }) -join ' | '
  $null = $out.Add("session health before stop: $lossLine")
  $null = $out.Add("logman: $bufLine")
  $null = $out.Add("our PIDs: " + (($Cap.Pids | Sort-Object) -join ', '))
  $tot = @{}
  foreach ($e in $Cap.Events) { if ($e.Provider -like '*9e814aad*') { continue }; $k = "$($e.Provider)/$($e.Id)"; if ($tot.ContainsKey($k)) { $tot[$k]++ } else { $tot[$k] = 1 } }
  $null = $out.Add("all events in the trace (system-wide): " + (($tot.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name) x$($_.Value)" }) -join ', '))
  foreach ($i in $Cap.Infos) { $null = $out.Add("  info [pid $($i.Pid)] $($i.Key): $($i.Value)") }

  $tol = [long]$ToleranceMs * 10000
  $unmatched = New-Object System.Collections.ArrayList
  $ours = 0
  foreach ($e in $Cap.Events) {
    if ($e.Provider -eq 'MSNT_SystemTrace' -or $e.Provider -like '*9e814aad*' -or $e.Id -lt 0) { continue }
    if (-not (Test-R13EventIsOurs $e $Cap.Pids)) { continue }
    $ours++
    $best = $null
    foreach ($s in $Cap.Steps) {
      if ($e.TimeTicksUtc -ge ($s.T0 - $tol) -and $e.TimeTicksUtc -le ($s.T1 + $tol)) {
        $score = ($s.T1 - $s.T0)
        if ($s.Pid -ne $e.Pid) { $score += 100000000000 }
        if ($null -eq $best -or $score -lt $best.Score) { $best = [pscustomobject]@{ Step = $s; Score = $score } }
      }
    }
    if ($null -ne $best) { $null = $best.Step.Events.Add($e) } else { $null = $unmatched.Add($e) }
  }
  $null = $out.Add("events involving our PIDs: $ours")
  $null = $out.Add('--- STEP -> events inside its time window (time relative to step start)')
  foreach ($s in ($Cap.Steps | Sort-Object T0)) {
    $dur = '{0:N3}' -f (($s.T1 - $s.T0) / 10000.0)
    $null = $out.Add("[pid $($s.Pid)] $($s.Name)  => $($s.Result)  (took ${dur}ms)")
    if ($s.Events.Count -eq 0) { $null = $out.Add('        (no event)') }
    else {
      $n = 0
      foreach ($e in $s.Events) {
        $n++
        if ($n -le $MaxEventsPerStep) { $null = $out.Add('        ' + (Format-R13Event $e $s.T0)) }
      }
      if ($s.Events.Count -gt $MaxEventsPerStep) {
        $byId = ($s.Events | Group-Object { "$($_.Provider -replace 'Microsoft-Windows-','')/$($_.Id)" } | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '
        $null = $out.Add("        ... $($s.Events.Count) events in total in this step: $byId")
      }
    }
  }
  $null = $out.Add("--- events involving our PIDs that fall outside every step window: $($unmatched.Count)")
  $firstT = if ($Cap.Steps.Count -gt 0) { ($Cap.Steps | Sort-Object T0 | Select-Object -First 1).T0 } else { 0 }
  $n = 0
  foreach ($e in $unmatched) { $n++; if ($n -le 40) { $null = $out.Add('        ' + (Format-R13Event $e $firstT) + '   [relative to first step]') } }
  # events from other processes (PIDs only; no content exists in these events)
  $others = @{}
  foreach ($e in $Cap.Events) {
    if ($e.Provider -eq 'MSNT_SystemTrace' -or $e.Provider -like '*9e814aad*' -or $e.Id -lt 0) { continue }
    if (Test-R13EventIsOurs $e $Cap.Pids) { continue }
    $k = "$($e.Provider -replace 'Microsoft-Windows-','')/$($e.Id) execPid=$($e.Pid)"
    if ($others.ContainsKey($k)) { $others[$k]++ } else { $others[$k] = 1 }
  }
  $null = $out.Add('--- events from other processes during the capture (counts only): ' + $(if ($others.Count -eq 0) { 'none' } else { (($others.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name) x$($_.Value)" }) -join ', ') }))
  $file = Join-Path $script:R13Raw "$($Cap.Tag).analysis.txt"
  Set-Content -Path $file -Value $out -Encoding UTF8
  if (-not $Quiet) { $out | ForEach-Object { $_ } }
}

function Assert-R13NoLeftoverSessions {
  $left = @(cmd /c "logman query -ets" | Where-Object { $_ -match '^r13lab-|^r13smoke' })
  if ($left.Count -gt 0) {
    foreach ($l in $left) { $n = ($l -split '\s+')[0]; cmd /c "logman stop $n -ets >nul 2>&1" | Out-Null }
    "LEFTOVER SESSIONS WERE FOUND AND STOPPED: $($left -join '; ')"
  } else { 'no r13lab-* session is running' }
}
