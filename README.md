# WinScanner-POC

Local-only Windows scanner (see `WinScanner/`): registry inventory, WMI OS + hotfixes, optional JSON report, CISA-style risk flags on findings.

## Build

Requires [.NET 8 SDK](https://dotnet.microsoft.com/download). On Windows, from `WinScanner/`:

```bash
dotnet build
```

Run the built exe from the output directory so `vulns.json` is found beside the binary (or pass `--vulns`).

## Run a scan

```text
WinScanner.exe scan -o report.json --verbose
```

## Threat database (`vulns.json`)

The scanner loads an array of **Threat** objects (PascalCase JSON fields: `Name`, `CVE`, `Severity`, optional `CvssScore`, `WeaknessDiscoveredDate`, booleans `KnownExploited`, `PublicExploitAvailable`, `CisaKev`, `PatchAvailable`, optional `MaxVulnerableVersion`, `Remediation`). Matching today is **substring** on installed app display name vs `Name`.

### Refresh from CISA KEV (recommended cadence: weekly)

From the **repository root** on a machine with PowerShell and internet access:

```powershell
# Merge official KEV into WinScanner\vulns.json (backs up implicitly: overwrite after download)
.\scripts\Refresh-ThreatsFromKev.ps1

# Smoke test: first 50 KEV rows only, write to a temp file
.\scripts\Refresh-ThreatsFromKev.ps1 -MaxKevEntries 50 -OutputPath .\WinScanner\vulns.kev-smoke.json

# KEV-only output (no merge with existing file)
.\scripts\Refresh-ThreatsFromKev.ps1 -KevOnly -OutputPath .\WinScanner\vulns.kev-only.json
```

- **Raw download** is stored under `.kev-staging/` (gitignored).
- **Merge rule:** existing threats are indexed by `CVE`. KEV updates set `CisaKev` and `KnownExploited` to true, merge `PublicExploitAvailable` if KEV marks ransomware campaign **Known**, and preserve your local `MaxVulnerableVersion`, `CvssScore`, `Severity`, `Remediation` when already set.
- **Limitation:** KEV `product` text often **will not** match Windows `DisplayName` strings; Day-18+ version/CPE work reduces false negatives.
- **Size:** A full KEV merge produces a **large** `vulns.json` (thousands of lines). Use **`-MaxKevEntries`** for laptops or CI smoke tests.

After refresh, run `WinScanner.exe scan -o out.json` once to sanity-check load time and JSON shape.

**Example Threat row shape** (from KEV import; `null` may be omitted depending on tool):

```json
{
  "Name": "Windows",
  "CVE": "CVE-2026-32202",
  "Severity": "HIGH",
  "Remediation": "Apply mitigations per vendor instructions...",
  "WeaknessDiscoveredDate": "2026-04-28",
  "KnownExploited": true,
  "PublicExploitAvailable": false,
  "CisaKev": true,
  "PatchAvailable": false
}
```

## Reports / planning

Daily and sprint notes live under [`reports/`](reports/).
