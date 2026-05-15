# WinScanner-POC — handoff pack for a **new** AI conversation

**Copy everything below the line into your next chat** (or attach this file). It is written so another assistant can continue **without** re-reading the full thread.

---

## 0 Instructions for the next assistant

1. Assume the repo is **`WinScanner-POC`** — a **.NET 8** Windows console app under `WinScanner/` (C#). The user may be on Linux in Cursor; **build/run on Windows** for real behavior.
2. **Do not create git commits** unless the user explicitly asks (per their rules).
3. **Product goal:** local-only, read-only “light” vuln-style scanner; **no web UI** — primary artifact is **`JSON`** (+ CLI). Portal may consume JSON later.
4. Read these files in order if you need depth:  
   `README.md` → `reports/pdf-aligned-major-changes.md` → `reports/project-conceptual-overview.md` → `reports/day-03.md` → `WinScanner/Program.cs`.

---

## 1 One-paragraph project summary

WinScanner enumerates **installed software** from Windows **uninstall registry** keys (HKLM, WOW6432Node, HKCU), loads threats from **`vulns.json`**, matches with **case-insensitive substring** on display name vs threat `Name`, emits **`Finding`** rows with **CVE-style fields**, **composite risk score (0–100)** with **breakdown** (CVSS slice + CISA KEV + known exploited + public exploit boosts), runs a **Guest account** drift check (`net user Guest`), collects **WMI** `Win32_OperatingSystem` (caption, build, arch, **last boot UTC**) and **`Win32_QuickFixEngineering`** into **`installedHotfixes`** in JSON, and writes **`schemaVersion` `0.4`** reports. **CISA KEV** can be merged into `vulns.json` via **`scripts/Refresh-ThreatsFromKev.ps1`**.

---

## 2 Current versions and JSON contract

| Item | Value |
| ---- | ----- |
| Scanner version (`Program.Version`) | **0.4.0** |
| Report `schemaVersion` | **0.4** |
| Risk formula id (`RiskScoring.FormulaVersion`) | **1.0** |

**Top-level JSON keys (when `-o` is used):** `schemaVersion`, `scanner`, `metadata`, `inventory` (`installedApps`), **`installedHotfixes`**, `findings`, `configurationDrift`.

**Notable `metadata` fields:** host, user, CLR OS strings, **`osCaption`**, **`osBuildNumber`**, **`osVersionWmi`**, **`osArchitecture`**, **`lastBootTimeUtc`**, **`uptimeSecondsAtScanEnd`**, counts, **`inventoryNote`**, **`inventorySummary`**, **`installedHotfixesCount`**, **`wmiHotfixesError`**, invocation flags.

---

## 3 Repo map (what matters)

| Path | Role |
| ---- | ---- |
| `WinScanner/Program.cs` | CLI, `ScanRunner`, JSON report assembly |
| `WinScanner/WindowsAuditor.cs` | Registry inventory, WMI OS snapshot, hotfixes, Guest check |
| `WinScanner/Models.cs` | DTOs: `InstalledApp`, `Threat`, `Finding`, `RiskScoreBreakdown`, `WindowsOsSnapshot`, `InstalledHotfix`, `ConfigurationDriftCheck` |
| `WinScanner/RiskScoring.cs` | `Compute` + `CvssContribution` (55-point CVSS slice + 20/15/10 boosts, cap 100) |
| `WinScanner/VulnerabilityData.cs` | Load `vulns.json` |
| `WinScanner/vulns.json` | Threat DB (PascalCase); can grow huge after full KEV merge |
| `scripts/Refresh-ThreatsFromKev.ps1` | Download CISA KEV JSON → merge into threats by **CVE** |
| `.gitignore` | Ignores `.kev-staging/` |
| `reports/` | Day logs, sprint plans (`plan-2026-05-*.md`), `pdf-aligned-major-changes.md`, `winscanner-code-reference.md` |
| `WinScanner/Detectors/WMIDetector.cs` | **Stub** — **not** wired into `Program`; real hotfixes use `WindowsAuditor` |

---

## 4 Commands (Windows)

```powershell
cd WinScanner
dotnet build
dotnet run -- scan -o ..\report.json --verbose
# or use built exe next to copied vulns.json
.\scripts\Refresh-ThreatsFromKev.ps1 -MaxKevEntries 50 -OutputPath .\WinScanner\vulns.kev-smoke.json
```

---

## 5 Sprint / day context (already in repo)

- **Sprint index:** `reports/sprint-may-16-20-2026-index.md` (through **20 May 2026**).
- **Done early:** **16 May** plan (hotfixes + WMI OS in JSON) and **17 May** plan (KEV PowerShell + README) — see **`reports/day-03.md`**.
- **Still open per plans:** **18 May** version gating, **19 May** Task Scheduler hardening doc, **20 May** demo freeze / checklist.

---

## 6 Known limitations (do not “fix” silently without user intent)

- Matching is **substring on display name**, not semver/CPE.
- **`confidenceScore`** on findings may still be a placeholder in parts of the flow (verify in `BuildFindings`).
- **`WMIDetector`** unused; could be deleted or wired later.
- Full **KEV merge** → very large `vulns.json` and slower loads.
- **MSRC / missing KB** correlation **not** implemented.

---

## 7 Suggested **next tasks** (pick up here)

1. **Day 18 plan:** `Version.TryParse` (or similar) vs `MaxVulnerableVersion` + `versionCompareStatus` in JSON.  
2. **Day 19 plan:** Exportable **Task Scheduler** XML / doc + log path conventions.  
3. **Day 20 plan:** Demo script + smoke checklist + optional git tag `demo-may-2026`.  
4. Optional: **`AGENTS.md`** at repo root with “how AI should work on this repo” + link to this handoff.  
5. Optional: **`CHANGELOG.md`** for stakeholder-visible deltas.

---

## 8 Other ideas (besides this handoff file)

| Idea | Why it helps |
| ---- | -------------- |
| **`AGENTS.md`** (repo root) | Cursor/other agents read it automatically in many setups — shorter than re-pasting this file every time. |
| **Git tag after milestones** | e.g. `v0.4.0-poc` — gives humans and bots a stable diff range. |
| **`CHANGELOG.md`** | Executives read dates + bullets without opening `reports/`. |
| **Keep using `reports/day-NN.md`** | One file per workday is cheap context for humans. |
| **Pin a short “continuation prompt”** in Cursor | 5-line reminder: path, schema 0.4, next=sprint day 18, never commit unless asked. |
| **Issue checklist in GitHub** | Mirrors sprint days 18–20 as issues if you use GitHub. |

---

## 9 Paste-friendly **one-liner** continuation prompt (optional)

Use this if the platform truncates long files:

> Continue WinScanner-POC (.NET 8, `WinScanner/`): local CLI scanner, JSON `schemaVersion` **0.4**, registry inventory + WMI OS/hotfixes + risk score from `RiskScoring.cs`, threats in `vulns.json`, KEV merge script `scripts/Refresh-ThreatsFromKev.ps1`. Next: sprint **day 18** version gating per `reports/plan-2026-05-18.md`. Read `README.md` and `reports/day-03.md`. Do not git commit unless I ask.

---

*Generated as a portable context pack. Update **§2–§7** when you ship major milestones.*
