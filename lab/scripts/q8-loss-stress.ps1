# q8-loss-stress.ps1 -- Q8: does the session lose events under a burst, and do the loss counters report it?
#
# A helper in a PRIVATE window station performs N GetClipboardData(CF_WAVE) calls in a tight loop while the format
# is absent (every call fails, nothing is read, nothing is modified). Q2 proved that each such call produces exactly
# one Win32k event 463, so the trace must contain N events 463 from that PID -- any shortfall is loss.
# The session health (logman query + ControlTrace: EventsLost / LogBuffersLost / RealTimeBuffersLost) is taken
# BEFORE the session is stopped. Two buffer configurations are compared:
#   default  logman defaults (8 KB buffers; the same as every other capture of this lab)
#   big      -bs 256 -nb 64 256   (256 KB buffers)
param([int]$N = 200000)
. (Join-Path $PSScriptRoot 'r13lab-common.ps1')
Assert-R13Admin
$lines = New-Object System.Collections.ArrayList
function Say([string]$s) { $null = $lines.Add($s); $s }

foreach ($cfg in @(@{ Tag = 'q8-stress-default'; Extra = @() }, @{ Tag = 'q8-stress-big'; Extra = @('-bs', '256', '-nb', '64', '256') })) {
  $tag = $cfg.Tag; $session = "r13lab-$tag"
  $etl = Join-Path $script:R13Raw "$tag.etl"; $csv = Join-Path $script:R13Raw "$tag.csv"; $log = Join-Path $script:R13Raw "$tag.steps.log"
  $sum = Join-Path $script:R13Raw "$tag.summary.txt"
  foreach ($f in $etl, $csv, $log, $sum) { if (Test-Path $f) { Remove-Item $f -Force } }
  $seq0 = [R13Etw]::GetClipboardSequenceNumber()
  $health = ''
  Start-R13Session -Name $session -Etl $etl -Win32kKeywords '0x80000000000' -NoKernelClipboard -ExtraLogmanArgs $cfg.Extra
  try {
    $r = Invoke-R13Helper -Exe $script:R13X64 -HelperArgs @('host', '--log', $log, '--scenario', 'stress', '--n', "$N")
    Start-Sleep -Milliseconds 1500
    $health = Get-R13Health $session
  } finally { Stop-R13Session $session }
  $seq1 = [R13Etw]::GetClipboardSequenceNumber()
  Set-Content -Path (Join-Path $script:R13Raw "$tag.health.txt") -Value $health -Encoding UTF8
  Push-Location $script:R13Raw
  try { $null = cmd /c "tracerpt `"$etl`" -o `"$csv`" -of CSV -summary `"$sum`" -y 2>&1" } finally { Pop-Location }
  $st = Read-R13Steps $log
  $step = $st.Steps | Where-Object { $_.Name -like 's2 *' } | Select-Object -First 1
  # CSV columns: Event Name, Type, Event ID, Version, Channel, Level, Opcode, Task, Keyword, PID, TID, ...
  $n463 = 0; $n463ours = 0; $other = 0
  $rd = New-Object System.IO.StreamReader($csv)
  try {
    while ($null -ne ($l = $rd.ReadLine())) {
      $c = $l.Split(',')
      if ($c.Length -lt 11) { continue }
      if ($c[2].Trim() -eq '463') {
        $n463++
        $p = 0; $ps = $c[9].Trim()
        if ($ps.StartsWith('0x')) { $p = [Convert]::ToInt32($ps, 16) } else { $null = [int]::TryParse($ps, [ref]$p) }
        if ($step -and $p -eq $step.Pid) { $n463ours++ }
      } elseif ($c[2].Trim() -match '^\d+$') { $other++ }
    }
  } finally { $rd.Dispose() }
  $dur = if ($step) { ($step.T1 - $step.T0) / 10000.0 } else { 0 }
  Say "##### capture '$tag'  logman extra args: $(if ($cfg.Extra.Count) { $cfg.Extra -join ' ' } else { '(defaults)' })  Win32k keywords=0x80000000000 (ReadClipboard only)"
  Say "  helper exit=$($r.ExitCode); step: $($step.Name) => $($step.Result) in $('{0:N1}' -f $dur) ms ($('{0:N0}' -f ($N / [Math]::Max($dur, 0.001) * 1000)) calls/s)"
  Say "  interactive clipboard sequence number: before=$seq0 after=$seq1 -> $(if ($seq0 -eq $seq1) { 'UNCHANGED' } else { 'CHANGED (not by this script: it only reads inside a private window station)' })"
  foreach ($l in ($health -split "`r?`n" | Where-Object { $_ -match 'EventsLost=|Buffers Lost|Buffer Size|Buffers Written|Minimum Buffers|Maximum Buffers' })) { Say "  health before stop: $($l.Trim())" }
  Say "  events 463 in the trace: total=$n463, from the stress PID $($step.Pid)=$n463ours; calls made=$N; missing=$($N - $n463ours); other events in the trace=$other"
  Say "  etl size: $((Get-Item $etl).Length) bytes"
  Remove-Item $csv -Force   # large and derivable from the .etl
}
Set-Content -Path (Join-Path $script:R13Raw 'q8-loss-stress.txt') -Value $lines -Encoding UTF8
Assert-R13NoLeftoverSessions
