# q10-raw-input-arrays.ps1 -- Q10: one RegisterRawInputDevices call with several RAWINPUTDEVICE entries.
#
# Does Win32k write event 1001 once per entry (each with its own UsagePage/Usage/Flags), or once per call,
# and then for which entry? The classification of crates/r13-model (only an entry that adds a keyboard
# device is kbd.raw) relies on the answer. The 64-bit helper registers, in the interactive session:
#   [mouse, keyboard], [keyboard, mouse], [mouse, keyboard, gamepad]   (usage page 1, flags 0, no target window)
# and removes each array again at once (RIDEV_REMOVE). Nothing reads input: the helper has no window.
# Run build-helper.ps1 first. Raw artefacts go to lab\results\26200.9974\raw\ (git-ignored); the ETL and
# its XML conversion hold system-wide events and are deleted after the report is written.
. (Join-Path $PSScriptRoot 'r13lab-common.ps1')

$cap = Invoke-R13Capture -Tag 'q10-raw-input-arrays' -NoKernelClipboard -Body {
  param($log)
  $r = Invoke-R13Helper -Exe $script:R13X64 -HelperArgs @('direct', '--log', $log, '--scenario', 'rawinput-arrays')
  Write-Host "x64 rawinput-arrays exit=$($r.ExitCode)"
  $r.Pid
}
try {
  Write-R13Report $cap
  ''
  '=== 1001 events of the helper, in order (UsagePage / Usage / Flags as Win32k wrote them)'
  foreach ($e in ($cap.Events | Where-Object { $_.Id -eq 1001 -and (Test-R13EventIsOurs $_ $cap.Pids) } | Sort-Object TimeTicksUtc)) {
    Format-R13Event $e
  }
} finally {
  foreach ($f in $cap.Etl, $cap.Xml) { if (Test-Path $f) { Remove-Item $f -Force } }
}
Assert-R13NoLeftoverSessions
