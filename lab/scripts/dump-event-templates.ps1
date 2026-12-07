# dump-event-templates.ps1 -- saves the manifest templates (field names + in-types) of the events the lab studied:
# Microsoft-Windows-Win32k 459, 460, 463, 1000, 1001, 1002, 1003 and Microsoft-Windows-Kernel-Clipboard 705, 706.
# Read-only (Get-WinEvent -ListProvider). Output: lab\results\26200.9974\raw\event-templates.txt
. (Join-Path $PSScriptRoot 'r13lab-common.ps1')
$lines = New-Object System.Collections.ArrayList
function Say([string]$s) { $null = $lines.Add($s); $s }
$want = @{ 'Microsoft-Windows-Win32k' = 459, 460, 463, 1000, 1001, 1002, 1003; 'Microsoft-Windows-Kernel-Clipboard' = 705, 706 }
foreach ($name in $want.Keys | Sort-Object -Descending) {
  $prov = Get-WinEvent -ListProvider $name
  Say "##### $name {$($prov.Id)}"
  foreach ($e in $prov.Events | Where-Object { $want[$name] -contains $_.Id } | Sort-Object Id, Version) {
    [long]$kw = 0; $kwNames = @(); foreach ($k in $e.Keywords) { $kw = $kw -bor [long]$k.Value; if ($k.Name) { $kwNames += $k.Name } }
    $fields = ([regex]::Matches($e.Template, 'name="([^"]+)" inType="([^"]+)"(?: outType="([^"]+)")?') | ForEach-Object { $_.Groups[1].Value + ':' + ($_.Groups[2].Value -replace 'win:', '') + $(if ($_.Groups[3].Success) { '/' + ($_.Groups[3].Value -replace 'win:|xs:', '') } else { '' }) }) -join ', '
    Say ("event {0} v{1} level={2} opcode={3} task={4} keywords=0x{5:X} [{6}] channel={7}" -f $e.Id, $e.Version, $e.Level.Value, $e.Opcode.Value, $e.Task.Name, $kw, ($kwNames -join ','), $e.LogLink.LogName)
    Say "    fields: $fields"
  }
}
Set-Content -Path (Join-Path $script:R13Raw 'event-templates.txt') -Value $lines -Encoding UTF8
