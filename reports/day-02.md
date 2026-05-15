# WinScanner

**Project:** WinScanner
**Date:** Friday 15 May 2026

## 1 What the project is

Same goal as yesterday: a **light local** scanner on Windows read only no portal UI The CLI runs a scan and the main artifact is still **one JSON file** that a future web portal could consume Day two was about **risk scoring metadata and documentation** not about adding a GUI

## 2 What I did today

On This Day I touched these areas:

### 2.1 `Models.cs`

- Extended **`Threat`** so each row in `vulns.json` can carry optional **CVSS** a weakness date string **CISA KEV** **known exploited** **public exploit** and **patch available** flags
- Extended **`Finding`** with **`riskScore`** (0 to 100) **`riskScoreBreakdown`** and **`cisaKevListed`** so the JSON explains *why* something ranks high not only that it matched

### 2.2 `RiskScoring.cs` (new)

- New static helper with **`Compute`** that builds a composite score from CVSS or severity fallback plus fixed boosts for CISA KEV known exploited and public exploit then caps at 100
- Private **`CvssContribution`** maps CVSS 0 to 10 into part of the score or falls back to the severity label when CVSS is missing

### 2.3 `Program.cs`

- **`BuildFindings`** now copies the new threat fields into each finding and calls **`RiskScoring.Compute`** for every match
- **`ParseOptionalThreatDate`** parses optional ISO style dates from the threat file into **`WeaknessDiscoveredDate`** on findings
- **`WriteJsonReport`** metadata now includes **`lastBootTimeUtc`** **`uptimeSecondsAtScanEnd`** an **`inventoryNote`** and **`inventorySummary`** (total apps vs distinct products that got a finding) so inventory stays explicit even when there are zero CVE rows for an app
- Scanner version and **`schemaVersion`** bumped to **0.3** / **0.3.0**
- Console line per finding shows a short **risk** value when not quiet

### 2.4 `WindowsAuditor.cs`

- New **`TryGetLastBootTimeUtc`** reads **`Win32_OperatingSystem.LastBootUpTime`** over WMI converts with **`ManagementDateTimeConverter`** returns UTC or null on failure

### 2.5 `vulns.json`

- Enriched the sample threats with realistic looking **CVSS** dates and boolean flags so we can demo the new JSON fields without a live NVD feed yet

### 2.6 `WMIDetector.cs`

- Stub still returns no findings but the **`ManagementObjectSearcher`** is now in a **`using`** so we do not leak handles Still **not wired** into **`Program`** so a normal scan never calls it yet

### 2.7 `winscanner-code-reference.md` (new under `reports/`)

- Function first reference: every method and constructor explained in one place plus an appendix for the model properties This is for the team and for onboarding not runtime behaviour

## 3 C# things I learned today

### 3.1 Tuple return types

`RiskScoring.Compute` returns **two values at once** `(double Score, RiskScoreBreakdown Breakdown)` and the caller can write `var (riskScore, riskBreakdown) = RiskScoring.Compute(...)` Very handy when you always want the score and the explanation object together

### 3.2 WMI datetime strings

WMI gives **`LastBootUpTime`** as a special string **`ManagementDateTimeConverter.ToDateTime`** turns that into a normal **`DateTime`** so we can store **`Utc`** in the report

### 3.3 `WhenWritingNull` on JSON

The report serializer uses **`JsonIgnoreCondition.WhenWritingNull`** so empty optional fields stay out of the JSON and the file stays readable

## 4 How the program runs step by step

1 The user runs something like **`WinScanner.exe scan -o report.json`** optional **`--vulns path`** **`--verbose`** or **`--quiet`**
2 The program loads **`vulns.json`** (next to the exe or current directory unless overridden)
3 It enumerates installed programs from the **three** uninstall registry roots same as day 01
4 It runs the **Guest account** drift check via **`net.exe`** (same as day 01)
5 It asks WMI for **last boot time** in UTC for metadata
6 For each app vs threat **name substring** match it builds a **`Finding`** with evidence dates flags and **composite risk**
7 If **`-o`** was passed it writes one JSON file with **`schemaVersion` `0.3`** full **`inventory.installedApps`** **`findings`** **`configurationDrift`** and the new metadata fields

Still **read only** except creating the output file and any log lines

## 5 Things I am not happy with yet

- **Matching is still substring based** on display names No semver or CPE compare yet so false positives are still possible
- **`confidenceScore`** is still a fixed placeholder for matched findings
- **`WMIDetector`** does not participate in the scan pipeline yet so **Windows hotfix / KB** story from the PDF is not implemented
- **Guest check** still depends on English phrasing **`Account active`** on **`net user Guest`** output
- **`vulns.json`** is still hand curated **no automatic NVD CISA KEV or MSRC pull**
- **`LatestAvailableVersion`** on findings is still always null

## 6 Next updates

- Wire **`Win32_QuickFixEngineering`** (or equivalent) into the main scan and correlate **KB** level gaps with Microsoft guidance when we have a data source
- Add a **small sync tool or documented script** to refresh threat data from **NVD** and **CISA KEV** (even if offline bundle) plus long term **MSRC / Security Update Guide** path from the requirements
- Replace name substring logic with **version compare** and later **CPE** style matching raise or compute **confidence** from evidence strength
- Document **Task Scheduler** (every 4 hours) and a one line demo command for stakeholders
- Keep **`reports/day-NN.md`** as a daily log so progress stays visible

## 7 Example of the JSON output

Illustrative fragment only real files include full **`inventory`** and all keys

```json
{
  "schemaVersion": "0.3",
  "scanner": { "name": "WinScanner", "version": "0.3.0" },
  "metadata": {
    "host": "DESKTOP-XYZ",
    "lastBootTimeUtc": "2026-05-14T08:12:33.0000000Z",
    "uptimeSecondsAtScanEnd": 93642,
    "scanStartUtc": "2026-05-15T10:00:00.0000000Z",
    "scanEndUtc": "2026-05-15T10:00:03.0000000Z",
    "durationMs": 3000,
    "installedAppsDiscovered": 120,
    "findingsCount": 1,
    "configurationDriftCount": 1,
    "inventoryNote": "inventory.installedApps lists every enumerated application for asset inventory; findings only include software matched to the local threat database.",
    "inventorySummary": {
      "totalInstalledApplications": 120,
      "distinctProductsWithFindings": 1
    }
  },
  "inventory": {
    "installedApps": []
  },
  "findings": [
    {
      "product": "WinRAR 6.20 (64-bit)",
      "cveId": "CVE-2023-38831",
      "cvssScore": 7.8,
      "cvssRating": "CRITICAL",
      "knownExploited": true,
      "cisaKevListed": true,
      "riskScore": 87.9,
      "riskScoreBreakdown": {
        "formulaVersion": "1.0",
        "cvssComponent": 42.9,
        "cisaKevComponent": 20,
        "knownExploitedComponent": 15,
        "publicExploitComponent": 10,
        "rawSum": 87.9,
        "cappedScore": 87.9
      },
      "detectionMethod": "Registry_Uninstall_NameSubstring",
      "confidenceScore": 50
    }
  ],
  "configurationDrift": []
}
```
