[CmdletBinding()]
param(
    [string] $InputPath = '',
    [string] $OutputPath = '',
    [string] $NvdApiKey = $env:NVD_API_KEY
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if (-not $InputPath) { $InputPath = Join-Path $root 'WinScanner\vulns.json' }
if (-not $OutputPath) { $OutputPath = $InputPath }

$threats = Get-Content -Raw -Path $InputPath | ConvertFrom-Json
$headers = @{ Accept = 'application/json' }
if ($NvdApiKey) { $headers['apiKey'] = $NvdApiKey }

$updated = 0
foreach ($t in $threats) {
    $cve = [string]$t.CVE
    if ([string]::IsNullOrWhiteSpace($cve) -or $cve -notmatch '^CVE-\d') { continue }
    $uri = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=$cve"
    Write-Host "[i] NVD $cve"
    Start-Sleep -Milliseconds 650
    try {
        $resp = Invoke-RestMethod -Uri $uri -Headers $headers -Method Get
        $item = $resp.vulnerabilities | Select-Object -First 1
        if (-not $item) { continue }
        $cvss = $item.cve.metrics.cvssMetricV31 | Select-Object -First 1
        if ($cvss) {
            $t.CvssScore = [double]$cvss.cvssData.baseScore
            if (-not $t.Severity) { $t.Severity = [string]$cvss.cvssData.baseSeverity }
        }
        $desc = $item.cve.descriptions | Where-Object { $_.lang -eq 'en' } | Select-Object -First 1
        if ($desc -and [string]::IsNullOrWhiteSpace([string]$t.Remediation)) {
            $t.Remediation = $desc.value.Substring(0, [Math]::Min(300, $desc.value.Length))
        }
        $pub = $item.cve.published
        if ($pub) { $t.WeaknessDiscoveredDate = ([datetime]$pub).ToString('yyyy-MM-dd') }
        $updated++
    } catch {
        Write-Warning "NVD failed for ${cve}: $($_.Exception.Message)"
    }
}

$threats | ConvertTo-Json -Depth 8 | Set-Content -Path $OutputPath -Encoding UTF8
Write-Host "[+] Updated $updated CVE row(s) -> $OutputPath"
