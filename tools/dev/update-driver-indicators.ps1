param([string]$Archive = '')
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$sourceUrl = 'https://aka.ms/VulnerableDriverBlockList'
if (!$Archive) {
    $Archive = Join-Path $repo 'target\defense\VulnerableDriverBlockList.zip'
    New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($Archive)) -Force | Out-Null
    Invoke-WebRequest -UseBasicParsing -Uri $sourceUrl -OutFile $Archive
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead([IO.Path]::GetFullPath($Archive))
try {
    $entry = $zip.GetEntry('VulnerableDriverBlockList/DriverPolicy_Enforced.xml')
    if (!$entry -or $entry.Length -gt 8MB) { throw 'Unexpected Microsoft driver policy archive' }
    $reader = New-Object IO.StreamReader($entry.Open())
    try { $policyText = $reader.ReadToEnd() } finally { $reader.Dispose() }
} finally { $zip.Dispose() }
$settings = New-Object Xml.XmlReaderSettings
$settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
$settings.XmlResolver = $null
$xmlReader = [Xml.XmlReader]::Create((New-Object IO.StringReader($policyText)), $settings)
$policy = New-Object Xml.XmlDocument
$policy.XmlResolver = $null
try { $policy.Load($xmlReader) } finally { $xmlReader.Dispose() }
$namespace = New-Object Xml.XmlNamespaceManager($policy.NameTable)
$namespace.AddNamespace('p', 'urn:schemas-microsoft-com:sipolicy')
$hashes = [ordered]@{}
foreach ($deny in $policy.SelectNodes('//p:FileRules/p:Deny[@Hash]', $namespace)) {
    # WDAC page hashes and Authenticode file hashes are different algorithms.
    # Only whole-image SHA-256 Authenticode hashes belong in this matcher.
    if ($deny.Hash -match '^[0-9A-Fa-f]{64}$' -and $deny.ID -notmatch '_PAGE' -and $deny.FriendlyName -notmatch '(?i)\bpage\b') {
        $hashes[$deny.Hash.ToLowerInvariant()] = [string]$deny.FriendlyName
    }
}
if ($hashes.Count -lt 100 -or $hashes.Count -gt 10000) { throw 'Unexpected driver indicator count' }
$result = [ordered]@{
    source = 'Microsoft recommended driver block rules'
    url = $sourceUrl
    retrieved_utc = [DateTime]::UtcNow.ToString('yyyy-MM-dd')
    archive_sha256 = (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant()
    policy_version = $policy.SelectSingleNode('//p:VersionEx', $namespace).InnerText
    algorithm = 'sha256_authenticode'
    hashes = $hashes
}
$destination = Join-Path $repo 'crates\r13-service\data\driver-indicators.json'
New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($destination)) -Force | Out-Null
[IO.File]::WriteAllText($destination, ($result | ConvertTo-Json -Depth 4) + "`n", (New-Object Text.UTF8Encoding($false)))
Write-Output ('Imported {0} whole-image Authenticode SHA-256 indicators, policy {1}' -f $hashes.Count, $result.policy_version)
