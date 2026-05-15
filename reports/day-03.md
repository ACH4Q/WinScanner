# WinScanner

**Project:** WinScanner  
**Date:** Friday 16 May 2026  

## 1 Focus (sprint day 1 — plan 16 May)

Ship **Windows patch inventory in JSON** plus **WMI OS caption/build/architecture** next to the existing CLR `Environment` OS strings, and bump the report **schema to 0.4**.

## 2 What shipped today

- **`WindowsOsSnapshot`** model and **`TryGetOperatingSystemSnapshot`** in **`WindowsAuditor`**: one WMI query (`Win32_OperatingSystem`) returns **Caption**, **Version**, **BuildNumber**, **OSArchitecture**, and **LastBootUtc** (replaces the separate last-boot-only query so we only hit WMI once for OS row).
- **`InstalledHotfix`** model and **`EnumerateInstalledHotfixes`**: reads **`Win32_QuickFixEngineering`** (`HotFixID`, `InstalledOn`, `Description`), **dedupes by HotFixID** (case-insensitive), stable sort; on failure returns empty list + **error message** for metadata instead of crashing the scan.
- **`Program` / `WriteJsonReport`**: top-level JSON array **`installedHotfixes`**; metadata adds **`osCaption`**, **`osBuildNumber`**, **`osVersionWmi`**, **`osArchitecture`**, **`installedHotfixesCount`**, **`wmiHotfixesError`** (when enumeration fails). Scanner version **0.4.0**, schema **0.4**.
- **Verbose** console logs hotfix count and prints hotfix WMI note when an error string is present.

## 3 Smoke test (run on a Windows VM)

```text
WinScanner.exe scan -o report.json --verbose
```

Confirm **`installedHotfixes`** has rows on a patched system and **`metadata.osBuildNumber`** matches **Settings → System → About**.

## 4 Carry-forward

- **`WMIDetector`** remains unused by the CLI; main path uses **`WindowsAuditor`**.
- MSRC / KB **correlation** (which KB fixes which CVE) is **not** in scope for this day — inventory only.

---

## 5 Also completed (17 May plan — threat refresh)

- Added **[scripts/Refresh-ThreatsFromKev.ps1](scripts/Refresh-ThreatsFromKev.ps1)**: downloads CISA KEV JSON, maps rows to WinScanner **Threat** JSON (PascalCase), merges with existing **`WinScanner/vulns.json`** by **CVE** (or **`-KevOnly`** / **`-MaxKevEntries`** for tests).
- Root **[README.md](../README.md)** documents schema, cadence, merge behaviour, and limitations.
- Root **[.gitignore](../.gitignore)** ignores **`.kev-staging/`** for raw feeds.
