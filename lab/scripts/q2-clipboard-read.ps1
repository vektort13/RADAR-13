# q2-clipboard-read.ps1 -- Q2: semantics of Win32k event 463 (keyword ReadClipboard 0x80000000000).
#
# Five short captures, all inside a PRIVATE window station (reader = scenario process, owners = child processes):
#   q2a  one event per GetClipboardData call or aggregated? repeated reads of the same sequence number?
#        synthesized formats? FAILED reads (format absent / clipboard not open)?
#   q2b  which clipboard APIs are INVISIBLE (OpenClipboard, IsClipboardFormatAvailable, EnumClipboardFormats,
#        GetClipboardSequenceNumber, AddClipboardFormatListener, ...).
#   q2c  what OwnerPid means: owner window process vs process that wrote the data; owner exited; NULL owner.
#   q2d  delayed rendering (SetClipboardData(fmt, NULL) + WM_RENDERFORMAT / WM_RENDERALLFORMATS).
#   q2e  OLE path (OleSetClipboard / OleGetClipboard + IDataObject::GetData / OleFlushClipboard).
# Only the constant "RADAR13-LAB" is written; content is never printed (only match / MISMATCH).
param([string[]]$Parts = @('q2a', 'q2b', 'q2c', 'q2d', 'q2e'), [string]$Bits = 'x64', [string]$Suffix = '')
. (Join-Path $PSScriptRoot 'r13lab-common.ps1')
$exe = if ($Bits -eq 'x86') { $script:R13X86 } else { $script:R13X64 }
$Parts = @($Parts | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
foreach ($part in $Parts) {
  $cap = Invoke-R13Capture -Tag "$part$Suffix" -Body {
    param($log)
    $r = Invoke-R13Helper -Exe $exe -HelperArgs @('host', '--log', $log, '--scenario', $part)
    Write-Host "helper exit code: $($r.ExitCode)"
    $r.Pid
  }
  Write-R13Report $cap -MaxEventsPerStep 6
  ''
}
Assert-R13NoLeftoverSessions
