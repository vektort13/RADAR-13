# q5-q6-hooks-hotkey.ps1
#   Q5: is Win32k event 1002 (SetWindowsHookEx, keyword AuditApiCalls 0x400) emitted for every hook type or only for
#       keyboard hooks? Is a FAILED call logged (ReturnValue=0)? Is UnhookWindowsHookEx visible?
#   Q6: RegisterHotKey -- confirm that no event is produced.
#
# Hook-type tests run on a PRIVATE desktop inside a private window station: no user input exists there, so even an
# installed WH_KEYBOARD_LL hook can never see a keystroke. Every hook procedure is a no-op (CallNextHookEx) and is
# removed after <= 150 ms (or in the same instant), always in try/finally.
# The hot key test registers CTRL+ALT+SHIFT+F24 for a moment: once on the private desktop, once on the interactive
# desktop (real-life condition), and removes it immediately.
param([string]$Bits = 'x64', [string]$Suffix = '')
. (Join-Path $PSScriptRoot 'r13lab-common.ps1')
$exe = if ($Bits -eq 'x86') { $script:R13X86 } else { $script:R13X64 }

$cap = Invoke-R13Capture -Tag "q5-hooks$Suffix" -Body {
  param($log)
  $r = Invoke-R13Helper -Exe $exe -HelperArgs @('host', '--log', $log, '--scenario', 'hooks')
  Write-Host "helper exit code: $($r.ExitCode)"
  $r.Pid
}
Write-R13Report $cap
''
$cap = Invoke-R13Capture -Tag "q6-hotkey$Suffix" -Body {
  param($log)
  $r1 = Invoke-R13Helper -Exe $exe -HelperArgs @('host', '--log', $log, '--scenario', 'hotkey')
  $r2 = Invoke-R13Helper -Exe $exe -HelperArgs @('direct', '--log', $log, '--scenario', 'hotkey')
  Write-Host "helper exit codes: $($r1.ExitCode) $($r2.ExitCode)"
  $r1.Pid; $r2.Pid
}
Write-R13Report $cap
Assert-R13NoLeftoverSessions
