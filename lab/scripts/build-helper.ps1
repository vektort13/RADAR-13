# build-helper.ps1 -- compiles the lab test subject (r13lab-helper.cs) with the in-box .NET Framework C# compiler.
# Produces a 64-bit and a 32-bit (WOW64, Q3) executable under lab\results\26200.9974\raw\bin\ (git-ignored).
# Nothing is installed; no network is used.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'r13lab-common.ps1')
$src = Join-Path $PSScriptRoot 'r13lab-helper.cs'
$csc64 = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$csc32 = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe'
$o = & $csc64 /nologo /optimize+ /warn:3 /platform:x64 /target:exe "/out:$script:R13X64" $src
$o
if ($LASTEXITCODE -ne 0) { throw 'x64 build failed' }
$o = & $csc32 /nologo /optimize+ /warn:3 /platform:x86 /target:exe "/out:$script:R13X86" $src
$o
if ($LASTEXITCODE -ne 0) { throw 'x86 build failed' }
Get-Item $script:R13X64, $script:R13X86 | ForEach-Object { '{0}  {1} bytes' -f $_.FullName, $_.Length }
