<#
.SYNOPSIS
  Downloads the CISA Known Exploited Vulnerabilities (KEV) catalog and merges it into WinScanner vulns.json.

.DESCRIPTION
  Maps each KEV row to the WinScanner Threat shape (PascalCase) for System.Text.Json.
  When -MergeWith points to an existing array file (default: WinScanner\vulns.json if it exists),
  entries are keyed by CVE: existing rows are updated with KEV flags; new CVEs are appended.

  The Name field uses KEV product (then vendorProject) for substring matching against
  installed DisplayNames — many KEV products will not match Windows uninstall names; that is expected.

.PARAMETER KevUri
  Official JSON feed URL.

.PARAMETER MergeWith
  Path to existing threats JSON. Ignored when -KevOnly.

.PARAMETER OutputPath
  Output JSON path (default: WinScanner\vulns.json under repo root).

.PARAMETER StagingDir
  Raw download directory (default .kev-staging, listed in repo .gitignore).

.PARAMETER MaxKevEntries
  If greater than zero, only the first N KEV rows are imported (for quick tests).

.PARAMETER KevOnly
  Emit only KEV-derived threats (no merge with local file).
#>
[CmdletBinding()]
param(
    [string] $KevUri = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    [string] $MergeWith = '',
    [string] $OutputPath = '',
    [string] $StagingDir = '.kev-staging',
    [int] $MaxKevEntries = 0,
    [switch] $KevOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-RepoRoot {
    if (-not $PSScriptRoot) { throw 'PSScriptRoot is not set; run this script from its file path.' }
    return (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
}

function New-ThreatFromKevRow {
    param([psobject] $V)
    $product = [string]$V.product
    $vendor = [string]$V.vendorProject
    $name = $product.Trim()
    if ([string]::IsNullOrWhiteSpace($name)) { $name = $vendor.Trim() }
    if ([string]::IsNullOrWhiteSpace($name)) {
        $vn = [string]$V.vulnerabilityName
        $take = [Math]::Min(120, $vn.Length)
        if ($take -gt 0) { $name = $vn.Substring(0, $take) } else { $name = 'KEV' }
    }

    $ransom = [string]$V.knownRansomwareCampaignUse
    $sev = if ($ransom -eq 'Known') { 'CRITICAL' } else { 'HIGH' }
    $pub = ($ransom -eq 'Known')
    $rem = [string]$V.requiredAction
    $short = [string]$V.shortDescription
    if (-not [string]::IsNullOrWhiteSpace($short)) {
        if ($rem.Length -gt 400) { $rem = $rem.Substring(0, 400) }
        $rem = "$rem | $($short.Substring(0, [Math]::Min(200, $short.Length)))"
    }

    [pscustomobject]@{
        Name                     = $name
        MaxVulnerableVersion     = $null
        CVE                      = [string]$V.cveID
        Severity                 = $sev
        Remediation              = $rem
        CvssScore                = $null
        WeaknessDiscoveredDate   = [string]$V.dateAdded
        KnownExploited           = $true
        PublicExploitAvailable   = $pub
        CisaKev                  = $true
        PatchAvailable           = $false
    }
}

function Merge-OneThreat {
    param([psobject] $Existing, [psobject] $KevDerived)
    $eName = [string]$Existing.Name
    $kName = [string]$KevDerived.Name
    $namePick = if ($eName.Length -ge $kName.Length) { $eName } else { $kName }
    $sevOld = [string]$Existing.Severity
    $remOld = [string]$Existing.Remediation
    $dateOld = [string]$Existing.WeaknessDiscoveredDate
    $pub = $false
    try { $pub = [bool]$Existing.PublicExploitAvailable } catch { $pub = $false }
    if ([bool]$KevDerived.PublicExploitAvailable) { $pub = $true }
    $patch = $false
    try { $patch = [bool]$Existing.PatchAvailable } catch { $patch = $false }

    return [pscustomobject]@{
        Name                     = $namePick
        MaxVulnerableVersion     = $Existing.MaxVulnerableVersion
        CVE                      = [string]$Existing.CVE
        Severity                 = $(if (-not [string]::IsNullOrWhiteSpace($sevOld)) { $sevOld } else { $KevDerived.Severity })
        Remediation              = $(if (-not [string]::IsNullOrWhiteSpace($remOld)) { $remOld } else { $KevDerived.Remediation })
        CvssScore                = $Existing.CvssScore
        WeaknessDiscoveredDate   = $(if (-not [string]::IsNullOrWhiteSpace($dateOld)) { $dateOld } else { $KevDerived.WeaknessDiscoveredDate })
        KnownExploited           = $true
        PublicExploitAvailable   = $pub
        CisaKev                  = $true
        PatchAvailable           = $patch
    }
}

$root = Get-RepoRoot
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $OutputPath = Join-Path $root 'WinScanner\vulns.json'
}
if ([string]::IsNullOrWhiteSpace($MergeWith) -and -not $KevOnly) {
    $defaultMerge = Join-Path $root 'WinScanner\vulns.json'
    if (Test-Path -LiteralPath $defaultMerge) { $MergeWith = $defaultMerge }
}

$staging = Join-Path $root $StagingDir
New-Item -ItemType Directory -Force -Path $staging | Out-Null
$rawPath = Join-Path $staging 'known_exploited_vulnerabilities.json'

Write-Host "[i] Downloading KEV catalog..."
Invoke-WebRequest -Uri $KevUri -OutFile $rawPath -UseBasicParsing

$doc = Get-Content -LiteralPath $rawPath -Encoding UTF8 | ConvertFrom-Json
$rows = @($doc.vulnerabilities)
if ($MaxKevEntries -gt 0 -and $rows.Count -gt $MaxKevEntries) {
    $rows = $rows[0..($MaxKevEntries - 1)]
}
Write-Host "[i] Processing $($rows.Count) KEV row(s)..."

$byCve = [ordered]@{}

if (-not $KevOnly -and -not [string]::IsNullOrWhiteSpace($MergeWith) -and (Test-Path -LiteralPath $MergeWith)) {
    $existingArr = @(Get-Content -LiteralPath $MergeWith -Encoding UTF8 | ConvertFrom-Json)
    foreach ($e in $existingArr) {
        $cve = [string]$e.CVE
        if (-not [string]::IsNullOrWhiteSpace($cve)) {
            $byCve[$cve.Trim().ToUpperInvariant()] = $e
        }
    }
    Write-Host "[i] Loaded $($byCve.Count) existing threat(s) by CVE from: $MergeWith"
}

$nMerged = 0
$nAdded = 0
foreach ($V in $rows) {
    $kevThreat = New-ThreatFromKevRow -V $V
    $key = $kevThreat.CVE.Trim().ToUpperInvariant()
    if ([string]::IsNullOrWhiteSpace($key)) { continue }
    if ($byCve.Contains($key)) {
        $byCve[$key] = Merge-OneThreat -Existing $byCve[$key] -KevDerived $kevThreat
        $nMerged++
    }
    else {
        $byCve[$key] = $kevThreat
        $nAdded++
    }
}

$outList = [System.Collections.Generic.List[object]]::new()
foreach ($k in $byCve.Keys) { $null = $outList.Add($byCve[$k]) }

if ($outList.Count -eq 0) {
    $json = '[]'
}
elseif ($outList.Count -eq 1) {
    $json = '[' + (ConvertTo-Json $outList[0] -Depth 8 -Compress) + ']'
}
else {
    $json = ConvertTo-Json $outList -Depth 8
}
[System.IO.File]::WriteAllText($OutputPath, $json, [System.Text.UTF8Encoding]::new($false))
Write-Host "[+] Wrote $($outList.Count) threat(s) to: $OutputPath (KEV updated existing: $nMerged, KEV new CVE: $nAdded)"
