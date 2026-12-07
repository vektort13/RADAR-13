# Terminates only a runtime process belonging to the supplied self-check's
# unique temporary profile. Brokered WebView runtimes need not have the host
# as their parent, so the profile marker identifies the process group.
param(
    [Parameter(Mandatory=$true)][uint32]$HostProcessId,
    [ValidateSet('renderer','browser')][string]$Kind = 'renderer'
)
$ErrorActionPreference = 'Stop'
$hostProcess = Get-CimInstance Win32_Process -Filter "ProcessId=$HostProcessId AND Name='radar13.exe'"
if (-not $hostProcess -or $hostProcess.CommandLine -notmatch '--self-check') { throw 'A running RADAR-13 self-check is required' }
$target = $null
$deadline = [DateTime]::UtcNow.AddSeconds(12)
while ([DateTime]::UtcNow -lt $deadline) {
    $browser = Get-CimInstance Win32_Process -Filter "Name='msedgewebview2.exe'" | Where-Object {
        $_.CommandLine -notmatch '--type=' -and $_.CommandLine -like "*radar13-selfcheck-$HostProcessId-*"
    } | Select-Object -First 1
    if ($browser) {
        if ($Kind -eq 'browser') { $target = $browser }
        else {
            $target = Get-CimInstance Win32_Process -Filter "ParentProcessId=$($browser.ProcessId) AND Name='msedgewebview2.exe'" |
                Where-Object { $_.CommandLine -match '--type=renderer' } | Select-Object -First 1
        }
        if ($target) { break }
    }
    Start-Sleep -Milliseconds 200
}
if (-not $target) { throw "The self-check's $Kind process was not found" }
Start-Sleep -Seconds 3
$current = Get-CimInstance Win32_Process -Filter "ProcessId=$($target.ProcessId)"
if (-not $current -or $current.CreationDate -ne $target.CreationDate -or $current.ParentProcessId -ne $target.ParentProcessId) {
    throw 'The target process identity changed before fault injection'
}
Stop-Process -Id $current.ProcessId -Force
Write-Output "Terminated self-check $Kind $($current.ProcessId) for host $HostProcessId"
