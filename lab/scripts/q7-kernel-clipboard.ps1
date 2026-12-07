# q7-kernel-clipboard.ps1 -- Q7: can Microsoft-Windows-Kernel-Clipboard {FA8B6373-5A3D-5411-8D69-FA704C43D68C}
# events 705 (write) / 706 (read) fire at all on this build?
#
# What it does (everything read-only except two short ETW file sessions named r13lab-q7-*):
#   1. prints the manifest view of the provider (events, keywords, channel) and the state of its event-log channel
#      (wevtutil gl / gli: enabled?, record count BEFORE),
#   2. asks the kernel who has the provider registered / enabled (EnumerateTraceGuidsEx TraceGuidQueryInfo),
#   3. asks ntdll (read-only RtlQueryFeatureConfiguration) whether feature id 63155952 (0x03C3AEF0) -- the WIL feature
#      gate that the 705/706 writers in win32kbase.sys check on this build -- has any configuration on this machine,
#   4. capture A: session with Win32k (clipboard keywords) + Kernel-Clipboard (all keywords, level 0xFF);
#      capture B: session with Kernel-Clipboard ONLY (all keywords, level 0xFF);
#      in each: a fresh process writes + reads "RADAR13-LAB" in a PRIVATE window station, and a fresh process reads
#      CF_LOCALE on the interactive station. `logman query <session> -ets` is taken before stopping,
#   5. prints the channel record count AFTER.
# It does NOT change the channel configuration, feature configuration, registry or any policy.
. (Join-Path $PSScriptRoot 'r13lab-common.ps1')
Assert-R13Admin
$out = Join-Path $script:R13Raw 'q7-kernel-clipboard.txt'
$lines = New-Object System.Collections.ArrayList
function Say([string]$s) { $null = $lines.Add($s); $s }

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class R13Feature {
    [StructLayout(LayoutKind.Sequential)] struct RTL_FEATURE_CONFIGURATION { public uint FeatureId; public uint Flags; public uint VariantPayload; }
    [DllImport("ntdll.dll")] static extern int RtlQueryFeatureConfiguration(uint featureId, int type, ref ulong changeStamp, ref RTL_FEATURE_CONFIGURATION cfg);
    public static string Query(uint id) {
        string s = "";
        for (int type = 0; type <= 1; type++) {
            ulong stamp = 0; RTL_FEATURE_CONFIGURATION c = new RTL_FEATURE_CONFIGURATION();
            int st = RtlQueryFeatureConfiguration(id, type, ref stamp, ref c);
            s += (type == 0 ? "boot" : "runtime") + ": NTSTATUS=0x" + st.ToString("X8");
            if (st == 0) s += " priority=" + (c.Flags & 0xF) + " enabledState=" + ((c.Flags >> 4) & 3) + " (0=default 1=disabled 2=enabled) variant=" + ((c.Flags >> 8) & 0x3F);
            else if ((uint)st == 0xC0000225) s += " (STATUS_NOT_FOUND: no configuration stored for this feature id -> compiled-in default applies)";
            s += "; ";
        }
        return s;
    }
}
'@

Say "##### Q7 Kernel-Clipboard, $(Get-Date -Format o)"
Say '--- manifest view (Get-WinEvent -ListProvider)'
$prov = Get-WinEvent -ListProvider 'Microsoft-Windows-Kernel-Clipboard'
Say ("provider id={0} logLinks={1}" -f $prov.Id, (($prov.LogLinks | ForEach-Object { $_.LogName }) -join ','))
foreach ($e in $prov.Events) {
  $fields = ([regex]::Matches($e.Template, 'name="([^"]+)" inType="([^"]+)"') | ForEach-Object { $_.Groups[1].Value + ':' + $_.Groups[2].Value }) -join ', '
  [long]$kw = 0; foreach ($k in $e.Keywords) { $kw = $kw -bor [long]$k.Value }
  Say ("  event {0} v{1} level={2} task={3} keywords=0x{4:X} channel={5} :: {6}" -f $e.Id, $e.Version, $e.Level.Value, $e.Task.Name, $kw, $e.LogLink.LogName, $fields)
}
Say '--- logman query providers "Microsoft-Windows-Kernel-Clipboard"'
cmd /c 'logman query providers "Microsoft-Windows-Kernel-Clipboard" 2>&1' | ForEach-Object { Say "  $_" } | Out-Null
Say '--- wevtutil gl Microsoft-Windows-Kernel-Clipboard/Operational (read-only)'
cmd /c 'wevtutil gl Microsoft-Windows-Kernel-Clipboard/Operational 2>&1' | ForEach-Object { Say "  $_" } | Out-Null
Say '--- wevtutil gli Microsoft-Windows-Kernel-Clipboard/Operational BEFORE'
$gliBefore = cmd /c 'wevtutil gli Microsoft-Windows-Kernel-Clipboard/Operational 2>&1'
$gliBefore | ForEach-Object { Say "  $_" } | Out-Null
Say '--- kernel view of the provider BEFORE our sessions (EnumerateTraceGuidsEx)'
Say ("  Kernel-Clipboard: " + [R13Etw]::ProviderInfo($script:R13KClip))
Say ("  Win32k:           " + [R13Etw]::ProviderInfo($script:R13Win32k))
Say '--- feature gate checked by the 705/706 writers (static analysis of win32kbase.sys 10.0.26200.9974): id 63155952'
Say ("  RtlQueryFeatureConfiguration(63155952): " + [R13Feature]::Query(63155952))

function Invoke-Q7Capture([string]$Tag, [string]$StartArgs, [bool]$AddKClip) {
  $session = "r13lab-$Tag"
  $etl = Join-Path $script:R13Raw "$Tag.etl"; $xml = Join-Path $script:R13Raw "$Tag.xml"; $log = Join-Path $script:R13Raw "$Tag.steps.log"
  foreach ($f in $etl, $xml, $log) { if (Test-Path $f) { Remove-Item $f -Force } }
  $seq0 = [R13Etw]::GetClipboardSequenceNumber()
  cmd /c "logman stop $session -ets >nul 2>&1" | Out-Null
  $o = cmd /c "logman start $session $StartArgs -o `"$etl`" -ets 2>&1"
  if ($LASTEXITCODE -ne 0) { throw "logman start failed: $o" }
  $health = ''
  try {
    if ($AddKClip) {
      $o = cmd /c "logman update $session -p `"Microsoft-Windows-Kernel-Clipboard`" 0xFFFFFFFFFFFFFFFF 0xFF -ets 2>&1"
      if ($LASTEXITCODE -ne 0) { throw "logman update failed: $o" }
    }
    Start-Sleep -Milliseconds 400
    $kc = [R13Etw]::ProviderInfo($script:R13KClip)
    $r1 = Invoke-R13Helper -Exe $script:R13X64 -HelperArgs @('host', '--log', $log, '--scenario', 'readbasic')
    $r2 = Invoke-R13Helper -Exe $script:R13X64 -HelperArgs @('direct', '--log', $log, '--scenario', 'locale')
    $r3 = Invoke-R13Helper -Exe $script:R13X86 -HelperArgs @('host', '--log', $log, '--scenario', 'readbasic')
    Start-Sleep -Milliseconds 1200
    $health = Get-R13Health $session
  } finally { Stop-R13Session $session }
  $seq1 = [R13Etw]::GetClipboardSequenceNumber()
  Set-Content -Path (Join-Path $script:R13Raw "$Tag.health.txt") -Value $health -Encoding UTF8
  Push-Location $script:R13Raw
  try { $null = cmd /c "tracerpt `"$etl`" -o `"$xml`" -of XML -lr -y 2>&1" } finally { Pop-Location }
  $events = [R13Etw]::Parse($xml)
  $st = Read-R13Steps $log
  Say "##### capture '$Tag'  logman start args: $StartArgs  (+Kernel-Clipboard all keywords level 0xFF added by update: $AddKClip)"
  Say "  helper exit codes: private x64=$($r1.ExitCode) interactive CF_LOCALE=$($r2.ExitCode) private x86=$($r3.ExitCode); helper PIDs: $(($st.Pids | Sort-Object) -join ', ')"
  Say "  interactive clipboard sequence number: before=$seq0 after=$seq1 -> $(if ($seq0 -eq $seq1) { 'UNCHANGED' } else { 'CHANGED' })"
  Say "  kernel view of Kernel-Clipboard while the session runs: $kc"
  foreach ($l in ($health -split "`r?`n" | Where-Object { $_ -match 'EventsLost=|Buffers Lost|Events Lost|Kernel-Clipboard|Win32k|KeywordsAny|Level:|Provider Guid' })) { Say "  health: $($l.Trim())" }
  $tot = @{}
  foreach ($e in $events) { if ($e.Provider -like '*9e814aad*') { continue }; $k = "$($e.Provider)/$($e.Id)"; if ($tot.ContainsKey($k)) { $tot[$k]++ } else { $tot[$k] = 1 } }
  Say ("  all events in the trace (system-wide): " + $(if ($tot.Count -eq 0) { 'NONE' } else { (($tot.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name) x$($_.Value)" }) -join ', ') }))
  $steps = @($st.Steps | Where-Object { $_.Name -match 'SetClipboardData|GetClipboardData' })
  Say ("  clipboard data calls made by the helpers in this capture: " + $steps.Count + " (" + (($steps | Group-Object { if ($_.Name -match 'SetClipboardData') { 'SetClipboardData' } else { 'GetClipboardData' } } | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', ') + ")")
  $kcEvents = @($events | Where-Object { $_.Provider -like '*Kernel-Clipboard*' -or $_.Id -eq 705 -or $_.Id -eq 706 })
  Say "  Kernel-Clipboard events (705/706 or anything from that provider): $($kcEvents.Count)"
  foreach ($e in $kcEvents | Select-Object -First 10) { Say ('    ' + (Format-R13Event $e)) }
}

Invoke-Q7Capture 'q7-kclip-with-win32k' '-p "Microsoft-Windows-Win32k" 0xC0000000400 0xFF' $true
Invoke-Q7Capture 'q7-kclip-only' '-p "Microsoft-Windows-Kernel-Clipboard" 0xFFFFFFFFFFFFFFFF 0xFF' $false

Say '--- wevtutil gli Microsoft-Windows-Kernel-Clipboard/Operational AFTER'
cmd /c 'wevtutil gli Microsoft-Windows-Kernel-Clipboard/Operational 2>&1' | ForEach-Object { Say "  $_" } | Out-Null
$n = 0
try { $n = @(Get-WinEvent -LogName 'Microsoft-Windows-Kernel-Clipboard/Operational' -MaxEvents 5 -ErrorAction Stop).Count } catch { $n = 0 }
Say "  Get-WinEvent -LogName Microsoft-Windows-Kernel-Clipboard/Operational -MaxEvents 5 -> $n record(s)"
Say '--- ETW sessions that have the Kernel-Clipboard provider enabled right now (after our sessions stopped)'
Say ("  Kernel-Clipboard: " + [R13Etw]::ProviderInfo($script:R13KClip))
Set-Content -Path $out -Value $lines -Encoding UTF8
Assert-R13NoLeftoverSessions
