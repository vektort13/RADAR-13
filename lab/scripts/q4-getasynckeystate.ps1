# q4-getasynckeystate.ps1 -- Q4: when is Win32k event 1003 (GetAsyncKeyState, keyword AuditApiCalls 0x400) emitted?
#
# Each case runs in a fresh helper process on the interactive desktop (the async key state belongs to the input
# desktop). ALL return values of GetAsyncKeyState / GetKeyState / GetKeyboardState are discarded inside the helper.
# The only injected key is VK_F24 (press + release); the helper enforces a budget of 20 injections in
# lab\results\26200.9974\raw\f24-budget.txt (the earlier smoke test already used 1).
#
# Cases (-Cases a,b,c; a case may carry its own numbers as name:N:holdMs):
#   baseline        poll VK_F24 N times in a tight loop, nothing pressed                              (0 injections)
#   vk              poll ONE virtual key (4th field, hex: vk:N:0:10 = VK_SHIFT) N times tight, nothing pressed (0)
#   letters         poll VK_A..VK_Z + VK_SHIFT, N rounds (27 calls each) tight, nothing pressed        (0)
#   hold            F24 down, 10 calls spread over ~150 ms, F24 up, 10 more calls                      (1)
#   tap             100 calls, F24 down+up in one SendInput, 10 calls                                  (1)
#   burst           F24 down, wait holdMs, N calls tight, F24 up   -> calls-per-ms between 2 key events (1)
#   burst-letters   same but polling VK_A..VK_Z + VK_SHIFT (N rounds), F24 itself is not polled        (1)
#   counter         tap, 5000 calls, 300 ms, F24 down, 3000 calls, F24 up, 1 call                      (2)
#   gui-timer       thread with a hidden window + message loop; every WM_TIMER does N calls; F24 held  (1)
#   getkeystate     F24 held, N x GetKeyState and N x GetKeyboardState, no GetAsyncKeyState            (1)
#   twoproc         process A holds F24, process B (injects nothing) does N calls: who is named?       (1)
#   private         like twoproc, but the poller lives on a PRIVATE (non-input) desktop                (1)
param([string[]]$Cases = @('baseline', 'hold', 'tap'), [string]$Bits = 'x64', [int]$N = 1000, [int]$Hold = 60, [string]$Tag = 'q4-gaks')
. (Join-Path $PSScriptRoot 'r13lab-common.ps1')
$exe = if ($Bits -eq 'x86') { $script:R13X86 } else { $script:R13X64 }
$Cases = @($Cases | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
if (-not (Test-Path $script:R13Budget)) { Set-Content -Path $script:R13Budget -Value '1' -Encoding ASCII }   # 1 = the smoke test's injection
"F24 injection budget used before this run: $((Get-Content $script:R13Budget -Raw).Trim())/20"

$cap = Invoke-R13Capture -Tag $Tag -Body {
  param($log)
  $pids = @()
  foreach ($spec in $Cases) {
    $parts = $spec -split ':'
    $c = $parts[0]
    $n = if ($parts.Length -gt 1) { [int]$parts[1] } else { $N }
    $h = if ($parts.Length -gt 2) { [int]$parts[2] } else { $Hold }
    $vk = if ($parts.Length -gt 3) { $parts[3] } else { '87' }
    if ($c -eq 'private' -or $c -eq 'twoproc') {
      $ev = "R13Lab-go-$PID-$([Environment]::TickCount)"
      $go = New-Object System.Threading.EventWaitHandle($false, [System.Threading.EventResetMode]::ManualReset, $ev)
      $done = New-Object System.Threading.EventWaitHandle($false, [System.Threading.EventResetMode]::ManualReset, "$ev-done")
      if ($c -eq 'private') {
        $poller = Start-R13HelperAsync -Exe $exe -HelperArgs @('host', '--log', $log, '--scenario', 'gaks-private', '--go', $ev, '--n', "$n")
      } else {
        $poller = Start-R13HelperAsync -Exe $exe -HelperArgs @('direct', '--log', $log, '--scenario', 'gaks', '--case', 'poll-on-go', '--go', $ev, '--n', "$n")
      }
      try {
        Start-Sleep -Milliseconds 1500
        $r = Invoke-R13Helper -Exe $exe -HelperArgs @('direct', '--log', $log, '--scenario', 'gaks', '--case', 'hold-go', '--go', $ev, '--budget', $script:R13Budget)
        Write-Host "case ${c}: holder pid=$($r.Pid) exit=$($r.ExitCode); poller launcher pid=$($poller.Id)"
        $pids += $r.Pid
      } finally {
        if (-not $poller.WaitForExit(30000)) { try { $poller.Kill() } catch {} }
        $pids += $poller.Id
        $go.Dispose(); $done.Dispose()
      }
    } else {
      $r = Invoke-R13Helper -Exe $exe -HelperArgs @('direct', '--log', $log, '--scenario', 'gaks', '--case', $c, '--n', "$n", '--hold', "$h", '--vk', $vk, '--budget', $script:R13Budget)
      Write-Host "case $spec pid=$($r.Pid) exit=$($r.ExitCode)"
      $pids += $r.Pid
    }
    Start-Sleep -Milliseconds 400
  }
  $pids
}
Write-R13Report $cap -MaxEventsPerStep 14
# every 1003 event in the capture: header PID/TID (who was running when it was written) versus payload PID (who polled)
$all = @($cap.Events | Where-Object { $_.Id -eq 1003 })
"--- all 1003 events in this capture: $($all.Count)"
foreach ($e in $all) {
  $payloadPid = [int]$e.Get('PID')
  $ours = if ($cap.Pids.Contains($payloadPid)) { 'OUR helper' } else {
    $nm = try { (Get-Process -Id $payloadPid -ErrorAction Stop).ProcessName } catch { '(exited)' }
    "other process: $nm"
  }
  $hdr = if ($cap.Pids.Contains($e.Pid)) { 'our helper' } else { try { (Get-Process -Id $e.Pid -ErrorAction Stop).ProcessName } catch { '(exited)' } }
  "    {0}  headerPid={1} ({2}) tid={3}  payload: {4}  -> polled by {5}" -f ([DateTime]::new($e.TimeTicksUtc, 'Utc').ToString('HH:mm:ss.fffffff')), $e.Pid, $hdr, $e.Tid, $e.Data, $ours
}
"F24 injection budget used after this run: $((Get-Content $script:R13Budget -Raw).Trim())/20"
Assert-R13NoLeftoverSessions
