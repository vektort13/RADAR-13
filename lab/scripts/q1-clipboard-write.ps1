# q1-clipboard-write.ps1 -- Q1: do Win32k events 459 / 460 (keyword WriteClipboard 0x40000000000) arrive, what
# distinguishes them, which fields do they carry?
#
# Proves: which of OpenClipboard / EmptyClipboard / SetClipboardData(real handle | NULL = delayed) / CloseClipboard
# emits which event, one API call per STEP with 150 ms between calls, so each event is attributable to one call.
# Everything runs in a PRIVATE window station (helper "host" mode); only the constant "RADAR13-LAB" is written.
# The interactive clipboard sequence number is recorded before/after and must not change.
param([string]$Tag = 'q1-write', [string]$Bits = 'x64')
. (Join-Path $PSScriptRoot 'r13lab-common.ps1')
$exe = if ($Bits -eq 'x86') { $script:R13X86 } else { $script:R13X64 }
$cap = Invoke-R13Capture -Tag $Tag -Body {
  param($log)
  $r = Invoke-R13Helper -Exe $exe -HelperArgs @('host', '--log', $log, '--scenario', 'q1')
  Write-Host "helper exit code: $($r.ExitCode)"
  $r.Pid
}
Write-R13Report $cap
Assert-R13NoLeftoverSessions
