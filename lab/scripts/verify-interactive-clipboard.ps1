# verify-interactive-clipboard.ps1 -- safety check: was the INTERACTIVE clipboard changed by the lab?
#
# Every capture records the interactive GetClipboardSequenceNumber before/after. If the number moved, this script
# attributes the change WITHOUT touching clipboard content:
#   1. GetClipboardSequenceNumber + GetClipboardOwner -> owner window -> owner PID -> process name / creation time
#      (metadata only; no format is enumerated, no data handle is requested),
#   2. one GetClipboardData(CF_LOCALE) by a fresh helper under an r13lab ETW session: Win32k event 463 carries
#      OwnerPid + OwnerProcessCreateTime as seen by the kernel,
#   3. compares the owner PID with every PID that appears in the lab's step logs (*.steps.log),
#   4. prints the before/after sequence numbers that every earlier capture recorded (from *.analysis.txt).
. (Join-Path $PSScriptRoot 'r13lab-common.ps1')
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class R13Own {
    [DllImport("user32.dll")] public static extern IntPtr GetClipboardOwner();
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
}
'@
$lines = New-Object System.Collections.ArrayList
function Say([string]$s) { $null = $lines.Add($s); $s }

$labPids = New-Object 'System.Collections.Generic.HashSet[int]'
foreach ($f in Get-ChildItem $script:R13Raw -Filter '*.steps.log') {
  foreach ($l in [IO.File]::ReadAllLines($f.FullName)) { $p = $l.Split('|'); $n = 0; if ($p.Length -gt 1 -and [int]::TryParse($p[1], [ref]$n)) { $null = $labPids.Add($n) } }
}
Say "##### interactive clipboard attribution, $((Get-Date).ToUniversalTime().ToString('o'))"
$seq = [R13Etw]::GetClipboardSequenceNumber()
$h = [R13Own]::GetClipboardOwner(); $op = 0; $null = [R13Own]::GetWindowThreadProcessId($h, [ref]$op)
Say "interactive sequence number now: $seq; owner window: $(if ($h -eq [IntPtr]::Zero) { 'NULL' } else { 'present' }); owner PID: $op"
if ($op -ne 0) {
  $pr = Get-CimInstance Win32_Process -Filter "ProcessId=$op"
  Say "owner process: name=$($pr.Name) created(UTC)=$($pr.CreationDate.ToUniversalTime().ToString('o'))"
}
Say "owner PID is one of the $($labPids.Count) lab helper PIDs recorded in the step logs: $($labPids.Contains([int]$op))"

$cap = Invoke-R13Capture -Tag 'verify-interactive-owner' -Body {
  param($log)
  $r = Invoke-R13Helper -Exe $script:R13X64 -HelperArgs @('direct', '--log', $log, '--scenario', 'locale')
  $r.Pid
}
foreach ($e in @($cap.Events | Where-Object { $_.Id -eq 463 -and $cap.Pids.Contains($_.Pid) })) { Say ('ETW: ' + (Format-R13Event $e)) }
Say "this check itself: interactive sequence number before=$($cap.SeqBefore) after=$($cap.SeqAfter)"
Say '--- sequence numbers recorded by every capture of the lab (from *.analysis.txt and q7-kernel-clipboard.txt)'
foreach ($f in Get-ChildItem $script:R13Raw -Filter '*.analysis.txt' | Sort-Object LastWriteTime) {
  $l = Select-String -Path $f.FullName -Pattern 'interactive clipboard sequence number' | Select-Object -First 1
  if ($l) { Say ("  {0}  {1}  {2}" -f $f.LastWriteTimeUtc.ToString('HH:mm:ss'), $f.Name, ($l.Line -replace '^.*number: ', '')) }
}
$q7 = Join-Path $script:R13Raw 'q7-kernel-clipboard.txt'
if (Test-Path $q7) { Select-String -Path $q7 -Pattern "^##### capture|interactive clipboard sequence number" | ForEach-Object { Say ("  q7: " + $_.Line.Trim()) } | Out-Null }
Set-Content -Path (Join-Path $script:R13Raw 'interactive-clipboard-attribution.txt') -Value $lines -Encoding UTF8
Assert-R13NoLeftoverSessions
