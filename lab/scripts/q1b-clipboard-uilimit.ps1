# q1b-clipboard-uilimit.ps1 -- Q1 (second half): what is Win32k event 459 (task WriteClipboard, same template as 460)?
#
# Hypothesis from reading win32kfull!NtUserSetClipboardData on this build: 460 is written at the entry of every
# SetClipboardData call; 459 is written only when tagPROCESSINFO::CanPerformUIOperation(write clipboard) says NO,
# i.e. when the caller sits in a job object with JOB_OBJECT_UILIMIT_WRITECLIPBOARD (0x4). This script tests it.
#
# Everything runs in a PRIVATE window station. Three child processes put THEMSELVES (nobody else) into a fresh,
# unnamed job object with UI restrictions and then try to write / read the constant "RADAR13-LAB":
#   J1  UILIMIT_WRITECLIPBOARD (0x4)            -> Open, Empty, SetClipboardData, Close, then a read
#   J2  UILIMIT_READCLIPBOARD  (0x2)            -> Open, Empty, SetClipboardData, Close, then a read
#   J3  both (0x6), OpenClipboard(NULL), no Empty -> SetClipboardData, then a read
# The job object is process-local and disappears with the child; no system policy is touched.
# Also answers: does a read that the job limit BLOCKS still produce event 463?
param([string]$Tag = 'q1b-uilimit', [string]$Bits = 'x64')
. (Join-Path $PSScriptRoot 'r13lab-common.ps1')
$exe = if ($Bits -eq 'x86') { $script:R13X86 } else { $script:R13X64 }
$cap = Invoke-R13Capture -Tag $Tag -Body {
  param($log)
  $r = Invoke-R13Helper -Exe $exe -HelperArgs @('host', '--log', $log, '--scenario', 'q1job')
  Write-Host "helper exit code: $($r.ExitCode)"
  $r.Pid
}
Write-R13Report $cap
Assert-R13NoLeftoverSessions
