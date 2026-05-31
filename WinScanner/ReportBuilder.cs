using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using WinScanner.Models;

namespace WinScanner
{
    internal static class ReportBuilder
    {
        public const double CriticalRiskThreshold = 75d;

        public static ExecutiveSummary BuildExecutiveSummary(
            List<Finding> findings,
            List<ConfigurationDriftCheck> drift,
            OsPatchPosture patchPosture,
            List<UnsupportedSoftwareItem> unsupported)
        {
            int critical = findings.Count(f =>
                (f.RiskScore ?? 0) >= CriticalRiskThreshold ||
                string.Equals(f.CvssRating, "CRITICAL", StringComparison.OrdinalIgnoreCase) ||
                f.CisaKevListed);

            int high = findings.Count(f => (f.RiskScore ?? 0) >= 50 && (f.RiskScore ?? 0) < CriticalRiskThreshold);

            int driftFail = drift.Count(d => string.Equals(d.Status, "FAIL", StringComparison.OrdinalIgnoreCase));

            string overall = "LOW";
            if (critical > 0 || driftFail > 0 || patchPosture.MissingHotfixCount > 0)
                overall = "HIGH";
            else if (high > 0 || findings.Count > 0 || unsupported.Count > 0)
                overall = "MEDIUM";

            return new ExecutiveSummary
            {
                TotalFindings = findings.Count,
                CriticalFindings = critical,
                HighRiskFindings = high,
                ConfigurationDriftFailures = driftFail,
                MissingHotfixCount = patchPosture.MissingHotfixCount,
                UnsupportedSoftwareCount = unsupported.Count,
                OverallRisk = overall,
                Narrative = $"Scan found {findings.Count} vulnerability match(es), {patchPosture.MissingHotfixCount} missing baseline hotfix(es), {unsupported.Count} unsupported/EOL product(s), and {driftFail} failed configuration check(s).",
            };
        }

        public static List<Finding> SelectCriticalFindings(List<Finding> findings) =>
            findings
                .Where(f =>
                    (f.RiskScore ?? 0) >= CriticalRiskThreshold ||
                    string.Equals(f.CvssRating, "CRITICAL", StringComparison.OrdinalIgnoreCase) ||
                    f.CisaKevListed)
                .OrderByDescending(f => f.RiskScore ?? 0)
                .ToList();

        public static void WriteJsonReport(
            string path,
            ScanReportContext ctx)
        {
            var executive = BuildExecutiveSummary(ctx.Findings, ctx.DriftChecks, ctx.PatchPosture, ctx.UnsupportedSoftware);
            var critical = SelectCriticalFindings(ctx.Findings);

            long? uptimeSeconds = ctx.LastBootUtc.HasValue
                ? (long)Math.Max(0, (ctx.ScanEnd - ctx.LastBootUtc.Value).TotalSeconds)
                : null;

            int productsWithFindings = ctx.Findings
                .Select(f => f.Product)
                .Where(p => !string.IsNullOrWhiteSpace(p))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count();

            var report = new
            {
                schemaVersion = Program.SchemaVersion,
                scanner = new { name = "WinScanner", version = Program.Version },
                executiveSummary = executive,
                metadata = new
                {
                    host = Environment.MachineName,
                    user = Environment.UserName,
                    osPlatform = Environment.OSVersion.Platform.ToString(),
                    osVersion = Environment.OSVersion.VersionString,
                    is64BitOs = Environment.Is64BitOperatingSystem,
                    osCaption = ctx.OsSnapshot?.Caption,
                    osBuildNumber = ctx.OsSnapshot?.BuildNumber,
                    osVersionWmi = ctx.OsSnapshot?.Version,
                    osArchitecture = ctx.OsSnapshot?.OsArchitecture,
                    lastBootTimeUtc = ctx.LastBootUtc?.ToString("o"),
                    uptimeSecondsAtScanEnd = uptimeSeconds,
                    scanStartUtc = ctx.ScanStart.ToString("o"),
                    scanEndUtc = ctx.ScanEnd.ToString("o"),
                    durationMs = (long)(ctx.ScanEnd - ctx.ScanStart).TotalMilliseconds,
                    threatsLoaded = ctx.Threats.Count,
                    installedAppsDiscovered = ctx.InstalledApps.Count,
                    findingsCount = ctx.Findings.Count,
                    criticalFindingsCount = critical.Count,
                    configurationDriftCount = ctx.DriftChecks.Count,
                    installedHotfixesCount = ctx.InstalledHotfixes.Count,
                    wmiHotfixesError = ctx.HotfixWmiError,
                    processesEnumerated = ctx.RunningProcesses.Count,
                    servicesEnumerated = ctx.Services.Count,
                    appxPackagesEnumerated = ctx.AppxPackages.Count,
                    scheduledTasksEnumerated = ctx.ScheduledTasks.Count,
                    inventoryNote = "inventory.installedApps merges registry uninstall and AppX packages; findings match local threat data with optional KB evidence.",
                    inventorySummary = new
                    {
                        totalInstalledApplications = ctx.InstalledApps.Count,
                        distinctProductsWithFindings = productsWithFindings,
                    },
                    invocation = new
                    {
                        verbose = ctx.Options.Verbose,
                        quiet = ctx.Options.Quiet,
                        format = ctx.Options.Format,
                        vulnsPath = ctx.Options.VulnsPath,
                    },
                },
                inventory = new { installedApps = ctx.InstalledApps },
                detectionSources = new
                {
                    runningProcesses = ctx.RunningProcesses,
                    services = ctx.Services,
                    appxPackages = ctx.AppxPackages,
                    scheduledTasks = ctx.ScheduledTasks,
                },
                installedHotfixes = ctx.InstalledHotfixes,
                osPatchPosture = ctx.PatchPosture,
                findings = ctx.Findings,
                criticalFindings = critical,
                unsupportedSoftware = ctx.UnsupportedSoftware,
                configurationDrift = ctx.DriftChecks,
            };

            var jsonOpts = new JsonSerializerOptions
            {
                WriteIndented = true,
                PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
            };

            string json = JsonSerializer.Serialize(report, jsonOpts);
            string? dir = Path.GetDirectoryName(Path.GetFullPath(path));
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                Directory.CreateDirectory(dir);
            File.WriteAllText(path, json);
        }
    }

    internal sealed class ScanReportContext
    {
        public DateTime ScanStart { get; init; }
        public DateTime ScanEnd { get; init; }
        public DateTime? LastBootUtc { get; init; }
        public WindowsOsSnapshot? OsSnapshot { get; init; }
        public List<InstalledHotfix> InstalledHotfixes { get; init; } = new();
        public string? HotfixWmiError { get; init; }
        public List<InstalledApp> InstalledApps { get; init; } = new();
        public List<Threat> Threats { get; init; } = new();
        public List<Finding> Findings { get; init; } = new();
        public List<ConfigurationDriftCheck> DriftChecks { get; init; } = new();
        public List<RunningProcess> RunningProcesses { get; init; } = new();
        public List<WindowsService> Services { get; init; } = new();
        public List<AppxPackage> AppxPackages { get; init; } = new();
        public List<ScheduledTaskRow> ScheduledTasks { get; init; } = new();
        public OsPatchPosture PatchPosture { get; init; } = new();
        public List<UnsupportedSoftwareItem> UnsupportedSoftware { get; init; } = new();
        public CliOptions Options { get; init; } = null!;
    }
}
