# q3-wow64.ps1 -- Q3: does a 32-bit (WOW64) process produce the same Win32k audit events with a correct PID?
#
# Runs the 32-bit build of the helper (csc /platform:x86) through:
#   * interactive desktop:  GetClipboardData(CF_LOCALE) only (the same harmless read as the smoke test),
#                           WH_KEYBOARD_LL set + removed in the same instant (no-op procedure),
#                           RegisterRawInputDevices(keyboard, flags 0) + RIDEV_REMOVE,
#   * private window station: clipboard write + read (constant "RADAR13-LAB"), the full hook-type matrix.
# For comparison the 64-bit helper performs the same interactive actions in the same capture.
. (Join-Path $PSScriptRoot 'r13lab-common.ps1')

$cap = Invoke-R13Capture -Tag 'q3-wow64-interactive' -Body {
  param($log)
  $pids = @()
  foreach ($exe in $script:R13X86, $script:R13X64) {
    foreach ($sc in 'locale', 'hookll-instant', 'rawinput') {
      $r = Invoke-R13Helper -Exe $exe -HelperArgs @('direct', '--log', $log, '--scenario', $sc)
      Write-Host "$([IO.Path]::GetFileName($exe)) $sc exit=$($r.ExitCode)"
      $pids += $r.Pid
    }
  }
  $pids
}
Write-R13Report $cap
''
$cap = Invoke-R13Capture -Tag 'q3-wow64-private' -Body {
  param($log)
  $r1 = Invoke-R13Helper -Exe $script:R13X86 -HelperArgs @('host', '--log', $log, '--scenario', 'readbasic')
  $r2 = Invoke-R13Helper -Exe $script:R13X86 -HelperArgs @('host', '--log', $log, '--scenario', 'hooks')
  Write-Host "x86 readbasic exit=$($r1.ExitCode) hooks exit=$($r2.ExitCode)"
  $r1.Pid; $r2.Pid
}
Write-R13Report $cap
Assert-R13NoLeftoverSessions
