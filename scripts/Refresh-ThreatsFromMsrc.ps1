[CmdletBinding()]
param(
    [string] $InputPath = '',
    [string] $OutputPath = '',
    [string] $ApiRoot = 'https://api.msrc.microsoft.com/cvrf/v3.0'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not $InputPath) { $InputPath = Join-Path $root 'WinScanner\vulns.json' }
if (-not $OutputPath) { $OutputPath = $InputPath }

$threats = Get-Content -Raw -Path $InputPath | ConvertFrom-Json
$headers = @{ Accept = 'application/json' }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Get-KbFromUrl([string]$Url) {
    if ($Url -match '(KB\d+)') { return $Matches[1] }
    return $null
}

$updated = 0
foreach ($t in $threats) {
    $cve = [string]$t.CVE
    if ([string]::IsNullOrWhiteSpace($cve) -or $cve -notmatch '^CVE-\d') { continue }
    $uri = "$ApiRoot/vulnerability/$cve"
    Write-Host "[i] MSRC $cve"
    Start-Sleep -Milliseconds 400
    try {
        $doc = Invoke-RestMethod -Uri $uri -Headers $headers -Method Get
        $kbs = @()
        foreach ($v in @($doc.Vulnerability)) {
            foreach ($r in @($v.Remediations)) {
                $kb = Get-KbFromUrl([string]$r.URL)
                if ($kb) { $kbs += $kb }
            }
        }
        $kbs = $kbs | Select-Object -Unique
        if ($kbs.Count -gt 0) {
            $t.FixedKbIds = @($kbs)
            if (-not $t.LatestAvailableVersion) {
                $t.LatestAvailableVersion = "PatchedBy:$($kbs[-1])"
            }
            $updated++
        }
    } catch {
        Write-Warning "MSRC failed for ${cve}: $($_.Exception.Message)"
    }
}

$threats | ConvertTo-Json -Depth 8 | Set-Content -Path $OutputPath -Encoding UTF8
Write-Host "[+] MSRC enriched $updated CVE row(s) -> $OutputPath"
