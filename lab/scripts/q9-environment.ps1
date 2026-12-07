# q9-environment.ps1 -- Q9: environment facts that decide whether the Win32k auditing events can be collected.
#
# Read-only. Prints and saves (raw\q9-environment.txt):
#   * OS build / UBR / edition, versions of win32k.sys, win32kbase.sys, win32kfull.sys, ntoskrnl.exe,
#   * Secure Boot (Confirm-SecureBootUEFI), VBS / HVCI (Win32_DeviceGuard),
#   * the token of THIS process: elevated?, member of BUILTIN\Administrators / Performance Log Users (booleans only,
#     no user name, no SID list),
#   * the access control the kernel applies to the two provider GUIDs (EventAccessQuery -> SDDL, read-only),
#   * proof that a plain elevated Administrator (no SYSTEM, no PPL, no driver) can start the session:
#     a 1-second r13lab-q9-probe session with the Win32k provider is started and stopped.
# Nothing is changed: no registry write, no policy, no EventAccessControl call.
. (Join-Path $PSScriptRoot 'r13lab-common.ps1')
$lines = New-Object System.Collections.ArrayList
function Say([string]$s) { $null = $lines.Add($s); $s }

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class R13Sec {
    [DllImport("advapi32.dll")] static extern uint EventAccessQuery(ref Guid guid, IntPtr buffer, ref uint size);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr sd, uint rev, uint info, out IntPtr str, out uint len);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
    public static string Sddl(string guid) {
        Guid g = new Guid(guid); uint size = 0;
        uint rc = EventAccessQuery(ref g, IntPtr.Zero, ref size);
        if (rc != 234 /*ERROR_MORE_DATA*/ && rc != 122) return "EventAccessQuery rc=" + rc;
        IntPtr buf = Marshal.AllocHGlobal((int)size);
        try {
            rc = EventAccessQuery(ref g, buf, ref size);
            if (rc != 0) return "EventAccessQuery rc=" + rc;
            IntPtr s; uint len;
            if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(buf, 1, 7 /*OWNER|GROUP|DACL*/, out s, out len)) return "convert failed " + Marshal.GetLastWin32Error();
            string r = Marshal.PtrToStringUni(s); LocalFree(s); return r;
        } finally { Marshal.FreeHGlobal(buf); }
    }
}
'@

Say "##### Q9 environment, $((Get-Date).ToUniversalTime().ToString('o'))"
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Say "OS: ProductName=$($cv.ProductName) EditionID=$($cv.EditionID) DisplayVersion=$($cv.DisplayVersion) CurrentBuild=$($cv.CurrentBuild) UBR=$($cv.UBR) BuildLabEx=$($cv.BuildLabEx) arch=$env:PROCESSOR_ARCHITECTURE"
foreach ($f in 'win32k.sys', 'win32kbase.sys', 'win32kfull.sys', 'ntoskrnl.exe', 'user32.dll') {
  $vi = (Get-Item (Join-Path $env:SystemRoot "System32\$f")).VersionInfo
  Say ("  {0,-15} {1}.{2}.{3}.{4}" -f $f, $vi.FileMajorPart, $vi.FileMinorPart, $vi.FileBuildPart, $vi.FilePrivatePart)
}
$sb = try { "Confirm-SecureBootUEFI = $(Confirm-SecureBootUEFI -ErrorAction Stop)" } catch { "Confirm-SecureBootUEFI failed: $($_.Exception.Message)" }
Say "Secure Boot: $sb"
try {
  $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
  Say ("Win32_DeviceGuard: VirtualizationBasedSecurityStatus={0} (0=off 1=enabled-not-running 2=running) SecurityServicesConfigured=[{1}] SecurityServicesRunning=[{2}] (1=CredentialGuard 2=HVCI/MemoryIntegrity 3=SystemGuard 4=SMM 5=KernelShadowStack ...) CodeIntegrityPolicyEnforcementStatus={3} UsermodeCodeIntegrityPolicyEnforcementStatus={4} AvailableSecurityProperties=[{5}] RequiredSecurityProperties=[{6}]" -f `
      $dg.VirtualizationBasedSecurityStatus, ($dg.SecurityServicesConfigured -join ','), ($dg.SecurityServicesRunning -join ','), $dg.CodeIntegrityPolicyEnforcementStatus, $dg.UsermodeCodeIntegrityPolicyEnforcementStatus, ($dg.AvailableSecurityProperties -join ','), ($dg.RequiredSecurityProperties -join ','))
} catch { Say "Win32_DeviceGuard query failed: $($_.Exception.Message)" }
$hv = (Get-CimInstance Win32_ComputerSystem).HypervisorPresent
Say "HypervisorPresent=$hv"

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$pr = New-Object Security.Principal.WindowsPrincipal($id)
$isAdmin = $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$plu = $pr.IsInRole((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-559')))
$pmu = $pr.IsInRole((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-558')))
$isSystem = $id.IsSystem
$il = (& (Join-Path $env:SystemRoot 'System32\whoami.exe') /groups /fo csv | Select-String 'Mandatory Label' | ForEach-Object { ($_.Line -split '","')[0].Trim('"') }) -join ','
Say "token of this lab process: Administrators enabled=$isAdmin  PerformanceLogUsers(S-1-5-32-559) enabled=$plu  PerformanceMonitorUsers(S-1-5-32-558) enabled=$pmu  IsSystem=$isSystem  integrity=$il"
$uac = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Say "UAC (read-only): EnableLUA=$($uac.EnableLUA)"

Say '--- access control on the provider GUIDs (EventAccessQuery, read-only). Rights: 0x20 TRACELOG_CREATE_REALTIME, 0x40 TRACELOG_CREATE_ONDISK, 0x80 TRACELOG_GUID_ENABLE, 0x100 TRACELOG_ACCESS_KERNEL_LOGGER, 0x200 TRACELOG_LOG_EVENT, 0x400 TRACELOG_ACCESS_REALTIME, 0x800 TRACELOG_REGISTER_GUIDS, 0x1000 TRACELOG_JOIN_GROUP; 0x120fff = all. SIDs: BA Administrators, SY LocalSystem, LS LocalService, NS NetworkService, LU Performance Log Users, MU Performance Monitor Users, WD Everyone, AC all app packages'
Say ("  Microsoft-Windows-Win32k           " + [R13Sec]::Sddl('8C416C79-D49B-4F01-A467-E56D3AA8234C'))
Say ("  Microsoft-Windows-Kernel-Clipboard " + [R13Sec]::Sddl('FA8B6373-5A3D-5411-8D69-FA704C43D68C'))
Say ("  default (0811c1af-7a07-4a06-82ed-869455cdf713) " + [R13Sec]::Sddl('0811c1af-7a07-4a06-82ed-869455cdf713'))
$wmiSec = 'HKLM:\SYSTEM\CurrentControlSet\Control\WMI\Security'
$names = @((Get-Item $wmiSec).GetValueNames())
Say ("  explicit per-GUID entries under Control\WMI\Security: Win32k=" + ($names -contains '8c416c79-d49b-4f01-a467-e56d3aa8234c') + " Kernel-Clipboard=" + ($names -contains 'fa8b6373-5a3d-5411-8d69-fa704c43d68c') + " (of $($names.Count) entries)")

Say '--- probe: can this plain elevated Administrator start/stop a session with the Win32k provider?'
$etl = Join-Path $script:R13Raw 'q9-probe.etl'
if (Test-Path $etl) { Remove-Item $etl -Force }
$started = $false
try {
  $o = cmd /c "logman start r13lab-q9-probe -p `"Microsoft-Windows-Win32k`" 0xC0000000400 0x5 -o `"$etl`" -ets 2>&1"
  $started = ($LASTEXITCODE -eq 0)
  Say "  logman start exit=$LASTEXITCODE :: $(($o | Where-Object { $_ }) -join ' ')"
  if ($started) { Start-Sleep -Milliseconds 800; Say ("  " + [R13Etw]::Query('r13lab-q9-probe')) }
} finally {
  $o = cmd /c "logman stop r13lab-q9-probe -ets 2>&1"
  Say "  logman stop exit=$LASTEXITCODE :: $(($o | Where-Object { $_ }) -join ' ')"
}
Set-Content -Path (Join-Path $script:R13Raw 'q9-environment.txt') -Value $lines -Encoding UTF8
Assert-R13NoLeftoverSessions
