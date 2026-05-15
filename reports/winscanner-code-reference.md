# WinScanner — function reference

WinScanner is a local-only, read-oriented Windows scanner: it reads installed software from the registry, matches names against a JSON threat list, scores risk, collects WMI OS details and installed hotfixes, optionally writes one JSON report, and prints a short summary to the console. This document lists **every method and constructor** in the codebase in the order below (not grouped by file). File paths appear under **Defined in** for each entry. Types that only have properties (`Models.cs`) and the `IDetector` contract are in the appendix.

---

## Table of contents

1. [Program.Main](#programmain)
2. [Program.UsageError](#programusageerror)
3. [`CliUsageException` constructor](#cliusageexception-constructor)
4. [CliOptions.Parse](#clioptionsparse)
5. [CliOptions.RequireValue](#clioptionsrequirevalue)
6. [CliOptions.PrintHelp](#clioptionsprinthelp)
7. [ScanRunner.Run](#scanrunnerrun)
8. [ScanRunner.BuildFindings](#scanrunnerbuildfindings)
9. [ScanRunner.BuildEvidence](#scanrunnerbuildevidence)
10. [ScanRunner.ParseOptionalThreatDate](#scanrunnerparseoptionalthreatdate)
11. [ScanRunner.WriteJsonReport](#scanrunnerwritejsonreport)
12. [WindowsAuditor.TryGetOperatingSystemSnapshot](#windowsauditortrygetoperatingsystemsnapshot)
13. [WindowsAuditor.EnumerateInstalledHotfixes](#windowsauditorenumerateinstalledhotfixes)
14. [WindowsAuditor.ScanInstalledSoftware](#windowsauditorscaninstalledsoftware)
15. [WindowsAuditor.AuditOSHardening](#windowsauditorauditoshardening)
16. [WindowsAuditor.CheckGuestAccount](#windowsauditorcheckguestaccount)
17. [WindowsAuditor.HiveName](#windowsauditorhivename)
18. [VulnerabilityData.GetKnownThreats](#vulnerabilitydatagetknownthreats)
19. [VulnerabilityData.ResolvePath](#vulnerabilitydataresolvepath)
20. [RiskScoring.Compute](#riskscoringcompute)
21. [RiskScoring.CvssContribution](#riskscoringcvsscontribution)
22. [WMIDetector.Scan](#wmidetectorscan)

[Appendix A — Types and properties (no methods)](#appendix-a--types-and-properties-no-methods)

---

## Call flow (high level)

```mermaid
flowchart TD
  ProgramMain[Program.Main]
  CliParse[CliOptions.Parse]
  ScanRun[ScanRunner.Run]
  GetThreats[VulnerabilityData.GetKnownThreats]
  ScanApps[WindowsAuditor.ScanInstalledSoftware]
  GetOsSnap[WindowsAuditor.TryGetOperatingSystemSnapshot]
  GetHotfixes[WindowsAuditor.EnumerateInstalledHotfixes]
  AuditDrift[WindowsAuditor.AuditOSHardening]
  BuildFind[ScanRunner.BuildFindings]
  RiskCompute[RiskScoring.Compute]
  WriteJson[ScanRunner.WriteJsonReport]
  ProgramMain --> CliParse
  ProgramMain --> ScanRun
  ScanRun --> GetThreats
  ScanRun --> ScanApps
  ScanRun --> GetOsSnap
  ScanRun --> GetHotfixes
  ScanRun --> AuditDrift
  ScanRun --> BuildFind
  BuildFind --> RiskCompute
  ScanRun --> WriteJson
```

`WMIDetector.Scan` is not on this chart: nothing in the current entrypoint invokes it.

---

## Program.Main

- **Signature:** `private static int Main(string[] args)`
- **Defined in:** [WinScanner/Program.cs](../WinScanner/Program.cs) (lines 15–51)
- **Purpose:** Application entrypoint. Parses CLI options, handles help and version, dispatches the `scan` command, and maps failures to process exit codes.
- **Calls / called by:** Called by the runtime only. Calls `CliOptions.Parse`, `CliOptions.PrintHelp`, `ScanRunner.Run`, `UsageError`; catches `CliUsageException` and general `Exception`.
- **Side effects:** Writes to `Console.Out` / `Console.Error`. If `WINSCANNER_DEBUG` is set to `1`, prints full exception details on unexpected errors. Returns `0` (success), `1` (unexpected error), or `2` (usage error via `UsageError`).

---

## Program.UsageError

- **Signature:** `private static int UsageError(string message)`
- **Defined in:** [WinScanner/Program.cs](../WinScanner/Program.cs) (lines 54–59)
- **Purpose:** Prints a usage error message and the full CLI help, then returns exit code `2`.
- **Calls / called by:** Called from `Main` for unknown commands and from `Main` when `CliUsageException` is caught. Calls `CliOptions.PrintHelp`.
- **Side effects:** Writes to `Console.Error`, then help text to the same writer.

---

## CliUsageException constructor

- **Signature:** `public CliUsageException(string message) : base(message)`
- **Defined in:** [WinScanner/Program.cs](../WinScanner/Program.cs) (lines 63–65)
- **Purpose:** Typed exception for invalid CLI usage so `Main` can print a clean message and exit with code `2` without treating it as an internal failure.
- **Calls / called by:** Thrown from `CliOptions.Parse` (and `RequireValue` indirectly). Caught in `Main`.
- **Side effects:** None beyond base `Exception` construction.

---

## CliOptions.Parse

- **Signature:** `public static CliOptions Parse(string[] args)`
- **Defined in:** [WinScanner/Program.cs](../WinScanner/Program.cs) (lines 79–126)
- **Purpose:** Builds a `CliOptions` instance from raw argv: optional leading command token, flags (`-h`, `--output`, `--vulns`, etc.), validates `--format` is `json`, rejects `--verbose` with `--quiet`.
- **Calls / called by:** Called from `Main`. Calls `RequireValue` for flags that take arguments.
- **Side effects:** None directly; throws `CliUsageException` on invalid input.

---

## CliOptions.RequireValue

- **Signature:** `private static string RequireValue(string[] args, int index, string flag)`
- **Defined in:** [WinScanner/Program.cs](../WinScanner/Program.cs) (lines 128–132)
- **Purpose:** Ensures a flag has a following argument; returns that argument or throws `CliUsageException` if missing.
- **Calls / called by:** Called from `CliOptions.Parse` only.
- **Side effects:** Throws `CliUsageException` when the value is absent.

---

## CliOptions.PrintHelp

- **Signature:** `public static void PrintHelp(TextWriter writer)`
- **Defined in:** [WinScanner/Program.cs](../WinScanner/Program.cs) (lines 134–161)
- **Purpose:** Writes usage text (commands, options, exit codes, examples) to the given writer.
- **Calls / called by:** Called from `Main` for `--help` and from `UsageError`.
- **Side effects:** Writes multiple lines to `writer` (stdout or stderr).

---

## ScanRunner.Run

- **Signature:** `public static int Run(CliOptions opts)`
- **Defined in:** [WinScanner/Program.cs](../WinScanner/Program.cs) (lines 164–233)
- **Purpose:** Orchestrates one scan: records start time, loads threats, enumerates apps and OS checks, reads **WMI OS snapshot** (caption/build/arch/last boot) and **installed hotfixes** (with optional error string), builds findings, prints a banner and findings unless `--quiet`, optionally writes JSON via `WriteJsonReport`, returns `0`.
- **Calls / called by:** Called from `Main` for the `scan` command. Calls `VulnerabilityData.GetKnownThreats`, `WindowsAuditor.ScanInstalledSoftware`, `AuditOSHardening`, `TryGetOperatingSystemSnapshot`, `EnumerateInstalledHotfixes`, `BuildFindings`, `WriteJsonReport`.
- **Side effects:** Console output (banner, verbose lines, colored finding lines). May create/write a report file when `--output` is set.

---

## ScanRunner.BuildFindings

- **Signature:** `private static List<Finding> BuildFindings(List<InstalledApp> foundApps, List<Threat> threats)`
- **Defined in:** [WinScanner/Program.cs](../WinScanner/Program.cs) (lines 235–283)
- **Purpose:** For each installed app and each threat, if the app display name contains the threat name (case-insensitive substring), appends a `Finding` with evidence, threat metadata, and composite risk from `RiskScoring.Compute`. Does **not** compare semantic versions today—matching is name-only.
- **Calls / called by:** Called from `ScanRunner.Run`. Calls `RiskScoring.Compute`, `ParseOptionalThreatDate`, `BuildEvidence`.
- **Side effects:** None (pure in-memory list).

---

## ScanRunner.BuildEvidence

- **Signature:** `private static string BuildEvidence(InstalledApp app, Threat threat)`
- **Defined in:** [WinScanner/Program.cs](../WinScanner/Program.cs) (lines 284–296)
- **Purpose:** Builds a single human-readable evidence string (registry path, display name/version, optional publisher and install location, matched threat name) for JSON and auditing.
- **Calls / called by:** Called from `BuildFindings` for each match.
- **Side effects:** None.

---

## ScanRunner.ParseOptionalThreatDate

- **Signature:** `private static DateTime? ParseOptionalThreatDate(string? value)`
- **Defined in:** [WinScanner/Program.cs](../WinScanner/Program.cs) (lines 297–306)
- **Purpose:** Parses optional ISO-style dates from the threat JSON into `DateTime?` for `Finding.WeaknessDiscoveredDate`, preferring invariant culture and UTC where possible.
- **Calls / called by:** Called from `BuildFindings`.
- **Side effects:** None.

---

## ScanRunner.WriteJsonReport

- **Signature:** `private static void WriteJsonReport(string path, DateTime scanStart, DateTime scanEnd, DateTime? lastBootUtc, WindowsOsSnapshot? osSnapshot, List<InstalledHotfix> installedHotfixes, string? hotfixWmiError, List<InstalledApp> foundApps, List<Threat> threats, List<Finding> findings, List<ConfigurationDriftCheck> driftChecks, CliOptions opts)`
- **Defined in:** [WinScanner/Program.cs](../WinScanner/Program.cs) (lines 307–396)
- **Purpose:** Serializes the full scan report (schema version, scanner info, metadata including host, WMI OS fields, boot time, uptime, hotfix count / error, inventory summary, invocation flags, full `installedApps` inventory, **`installedHotfixes`** array, `findings`, `configurationDrift`) to JSON with camelCase names and indented formatting. Creates parent directories if needed.
- **Calls / called by:** Called from `ScanRunner.Run` when `OutputPath` is set.
- **Side effects:** Writes one text file to disk (`File.WriteAllText`). May create directories.

---

## WindowsAuditor.TryGetOperatingSystemSnapshot

- **Signature:** `public WindowsOsSnapshot? TryGetOperatingSystemSnapshot()`
- **Defined in:** [WinScanner/WindowsAuditor.cs](../WinScanner/WindowsAuditor.cs) (lines 19–48)
- **Purpose:** One WMI query on `Win32_OperatingSystem` for **Caption**, **Version**, **BuildNumber**, **OSArchitecture**, and **LastBootUpTime** (converted to UTC). Returns one `WindowsOsSnapshot` or `null` on failure.
- **Calls / called by:** Called from `ScanRunner.Run`.
- **Side effects:** WMI read only; catches all exceptions and returns `null` on error.

---

## WindowsAuditor.EnumerateInstalledHotfixes

- **Signature:** `public (List<InstalledHotfix> Items, string? Error) EnumerateInstalledHotfixes()`
- **Defined in:** [WinScanner/WindowsAuditor.cs](../WinScanner/WindowsAuditor.cs) (lines 51–81)
- **Purpose:** Reads `Win32_QuickFixEngineering` for **HotFixID**, **InstalledOn**, **Description**; dedupes by hotfix id (case-insensitive); returns sorted list. On exception returns empty list and `Error` message (scan continues).
- **Calls / called by:** Called from `ScanRunner.Run`.
- **Side effects:** WMI read only.

---

## WindowsAuditor.ScanInstalledSoftware

- **Signature:** `public List<InstalledApp> ScanInstalledSoftware()`
- **Defined in:** [WinScanner/WindowsAuditor.cs](../WinScanner/WindowsAuditor.cs) (lines 83–120)
- **Purpose:** Enumerates uninstall registry hives (64-bit HKLM, WOW6432Node HKLM, HKCU uninstall keys), skips empty names, KB-prefixed keys, and `SystemComponent=1` entries, and builds `InstalledApp` rows with publisher, paths, install date string, and a readable `RegistryPath` via `HiveName`.
- **Calls / called by:** Called from `ScanRunner.Run`. Calls `HiveName`.
- **Side effects:** Read-only registry access.

---

## WindowsAuditor.AuditOSHardening

- **Signature:** `public List<ConfigurationDriftCheck> AuditOSHardening(bool writeConsole = true)`
- **Defined in:** [WinScanner/WindowsAuditor.cs](../WinScanner/WindowsAuditor.cs) (lines 122–128)
- **Purpose:** Runs OS configuration checks; today only the Guest account check. Returns a list for JSON embedding.
- **Calls / called by:** Called from `ScanRunner.Run`. Calls `CheckGuestAccount`.
- **Side effects:** Indirect: `CheckGuestAccount` may print to console when `writeConsole` is true.

---

## WindowsAuditor.CheckGuestAccount

- **Signature:** `private static ConfigurationDriftCheck CheckGuestAccount(DateTime ts, bool writeConsole)`
- **Defined in:** [WinScanner/WindowsAuditor.cs](../WinScanner/WindowsAuditor.cs) (lines 130–205)
- **Purpose:** Runs `net.exe user Guest`, parses stdout for an `Account active` line, sets `Status` to `PASS`, `FAIL`, or `UNKNOWN` (e.g. non-English Windows where the line text differs), fills evidence and remediation text on the `ConfigurationDriftCheck`.
- **Calls / called by:** Called from `AuditOSHardening` only.
- **Side effects:** Spawns `net.exe` (child process), reads stdout; may write colored lines to console or errors to stderr when `writeConsole` is true.

---

## WindowsAuditor.HiveName

- **Signature:** `private static string HiveName(RegistryHive hive)`
- **Defined in:** [WinScanner/WindowsAuditor.cs](../WinScanner/WindowsAuditor.cs) (lines 207–214)
- **Purpose:** Maps `RegistryHive` enum values to short strings (`HKLM`, `HKCU`, etc.) for evidence paths.
- **Calls / called by:** Called from `ScanInstalledSoftware` when building `RegistryPath`.
- **Side effects:** None.

---

## VulnerabilityData.GetKnownThreats

- **Signature:** `public static List<Threat> GetKnownThreats(string? path = null)`
- **Defined in:** [WinScanner/VulnerabilityData.cs](../WinScanner/VulnerabilityData.cs) (lines 11–29)
- **Purpose:** Resolves the threat JSON path, reads the file, deserializes to `List<Threat>`, and returns an empty list on missing file or parse errors (with stderr messages).
- **Calls / called by:** Called from `ScanRunner.Run`. Calls `ResolvePath`.
- **Side effects:** Reads disk; may write warnings to `Console.Error`.

---

## VulnerabilityData.ResolvePath

- **Signature:** `private static string ResolvePath(string? path)`
- **Defined in:** [WinScanner/VulnerabilityData.cs](../WinScanner/VulnerabilityData.cs) (lines 32–40)
- **Purpose:** If `path` is non-empty, returns it as-is; otherwise prefers `vulns.json` next to the executable (`AppContext.BaseDirectory`), then falls back to current directory.
- **Calls / called by:** Called from `GetKnownThreats` only.
- **Side effects:** None.

---

## RiskScoring.Compute

- **Signature:** `public static (double Score, RiskScoreBreakdown Breakdown) Compute(double? cvssScore, string? severityLabel, bool knownExploited, bool cisaKev, bool publicExploitAvailable)`
- **Defined in:** [WinScanner/RiskScoring.cs](../WinScanner/RiskScoring.cs) (lines 13–39)
- **Purpose:** Builds a composite **0–100** score from CVSS (or severity fallback via `CvssContribution`), plus fixed weights for CISA KEV (+20), known exploited (+15), and public exploit (+10), then caps at 100. Populates `RiskScoreBreakdown` including `FormulaVersion` (constant **`1.0`**, field `RiskScoring.FormulaVersion`) and rounded component fields for reporting.
- **Calls / called by:** Called from `ScanRunner.BuildFindings`. Calls `CvssContribution`.
- **Side effects:** None (pure computation).

---

## RiskScoring.CvssContribution

- **Signature:** `private static double CvssContribution(double? cvssScore, string? severityLabel)`
- **Defined in:** [WinScanner/RiskScoring.cs](../WinScanner/RiskScoring.cs) (lines 43–56)
- **Purpose:** If `cvssScore` is between 0 and 10 inclusive, returns that value scaled to roughly 0–55 of the composite. Otherwise maps `severityLabel` text (`CRITICAL`, `HIGH`, `MEDIUM`/`MODERATE`, `LOW`, default) to fixed contribution values.
- **Calls / called by:** Called only from `RiskScoring.Compute`.
- **Side effects:** None.

---

## WMIDetector.Scan

- **Signature:** `public List<Finding> Scan()`
- **Defined in:** [WinScanner/Detectors/WMIDetector.cs](../WinScanner/Detectors/WMIDetector.cs) (lines 12–24)
- **Purpose:** Legacy placeholder class implementing `IDetector`. The **main scan** uses `WindowsAuditor.EnumerateInstalledHotfixes` for hotfix inventory instead. This `Scan` still does not enumerate into findings.
- **Calls / called by:** Implements `IDetector.Scan`. **Not referenced** from `Program` or `ScanRunner` today, so it never runs in a normal CLI scan unless wired in later.
- **Side effects:** On WMI errors only, writes one line to `Console.Out`.

---

## Appendix A — Types and properties (no methods)

These types live in [WinScanner/Models.cs](../WinScanner/Models.cs). They are serialized into JSON as part of the report.

### `InstalledApp`

| Property | Meaning |
| -------- | ------- |
| `Name` | Display name from uninstall registry. |
| `Version` | Display version string (or `"Unknown"`). |
| `Publisher` | Publisher/vendor string when present. |
| `InstallLocation` | Install directory hint from registry. |
| `UninstallString` | Raw uninstall command from registry. |
| `InstallDate` | Vendor/registry install date string (format varies). |
| `RegistryPath` | Human-readable path to the uninstall subkey. |

### `Threat`

| Property | Meaning |
| -------- | ------- |
| `Name` | Substring used to match against installed app display names. |
| `MaxVulnerableVersion` | Advisory upper bound for messaging (not enforced by version compare in code today). |
| `CVE` | CVE identifier string. |
| `Severity` | Severity label (e.g. CRITICAL); feeds rating and risk fallback. |
| `Remediation` | Free-text remediation copied into findings. |
| `CvssScore` | Optional CVSS base 0–10 for scoring. |
| `WeaknessDiscoveredDate` | Optional string parsed into findings. |
| `KnownExploited` | Boosts composite risk when true. |
| `PublicExploitAvailable` | Boosts composite risk when true. |
| `CisaKev` | CISA KEV flag; boosts composite risk and `CisaKevListed` on findings. |
| `PatchAvailable` | Copied through to findings. |

### `Finding`

| Property | Meaning |
| -------- | ------- |
| `Vendor` | From app publisher. |
| `Product` | Installed display name. |
| `InstalledVersion` | Installed version string. |
| `VulnerableVersion` | Human-readable bound from threat when set. |
| `LatestAvailableVersion` | Reserved; currently null. |
| `CveId` | CVE from threat. |
| `WeaknessDiscoveredDate` | Parsed optional date. |
| `CvssScore` | Numeric CVSS from threat. |
| `CvssRating` | Severity label from threat. |
| `KnownExploited`, `PublicExploitAvailable`, `PatchAvailable` | Copied from threat. |
| `RemediationAction` | From threat remediation. |
| `DetectionMethod` | Fixed string describing match logic today. |
| `ConfidenceScore` | Static placeholder (50). |
| `EvidenceCollected` | Built by `BuildEvidence`. |
| `ScanTimestampUtc` | UTC timestamp when the finding row was created. |
| `RiskScore` | Composite 0–100 score. |
| `RiskScoreBreakdown` | Per-component breakdown from `RiskScoring.Compute`. |
| `CisaKevListed` | Mirrors threat `CisaKev`. |

### `RiskScoreBreakdown`

| Property | Meaning |
| -------- | ------- |
| `FormulaVersion` | Scoring formula version (e.g. `1.0`). |
| `CvssComponent` | Portion from CVSS / severity. |
| `CisaKevComponent` | Portion from CISA KEV flag. |
| `KnownExploitedComponent` | Portion from known-exploited flag. |
| `PublicExploitComponent` | Portion from public exploit flag. |
| `RawSum` | Sum before cap. |
| `CappedScore` | Final score after applying 100 cap. |

### `WindowsOsSnapshot`

| Property | Meaning |
| -------- | ------- |
| `Caption` | WMI OS caption (e.g. “Microsoft Windows 10 Pro”). |
| `Version` | WMI kernel/OS version string. |
| `BuildNumber` | OS build number string. |
| `OsArchitecture` | e.g. 64-bit. |
| `LastBootUtc` | Last boot time in UTC when WMI provides it. |

### `InstalledHotfix`

| Property | Meaning |
| -------- | ------- |
| `HotFixId` | KB / hotfix id from WMI. |
| `InstalledOn` | Vendor date string from WMI when present. |
| `Description` | Hotfix description from WMI when present. |

### `ConfigurationDriftCheck`

| Property | Meaning |
| -------- | ------- |
| `CheckId` | Stable identifier for the check. |
| `Title` | Human-readable title. |
| `Severity` | Advisory severity for the check. |
| `Status` | `PASS`, `FAIL`, or `UNKNOWN`. |
| `DetectionMethod` | How the check was performed. |
| `EvidenceCollected` | Short evidence string. |
| `RemediationAction` | Suggested fix text. |
| `ScanTimestampUtc` | When the check ran. |

### `IDetector` ([WinScanner/Detectors/IDetector.cs](../WinScanner/Detectors/IDetector.cs))

| Member | Kind | Meaning |
| ------ | ---- | ------- |
| `Name` | Property | Stable detector label for logging or reporting. |
| `Scan` | Method | Contract: return zero or more `Finding` objects from that detector. |

`WMIDetector` implements this interface: `Name` returns `"WMI_QuickFixEngineering"`; `Scan` is documented [above](#wmidetectorscan).
