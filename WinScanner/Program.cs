using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using WinScanner.Models;

namespace WinScanner
{
    internal static class Program
    {
        public const string Version = "0.7.0";
        public const string SchemaVersion = "0.6";
        private static int Main(string[] args) => MainAsync(args).GetAwaiter().GetResult();

        private static async Task<int> MainAsync(string[] args)
        {
            try
            {
                var opts = CliOptions.Parse(args);

                if (opts.ShowHelp)
                {
                    CliOptions.PrintHelp(Console.Out);
                    return 0;
                }

                if (opts.ShowVersion)
                {
                    Console.Out.WriteLine($"WinScanner {Version}");
                    return 0;
                }

                if (string.IsNullOrWhiteSpace(opts.OutputPath))
                    return UsageError("Output file is required. Example: WinScanner -o report.json");

                if (!string.Equals(opts.Command, "scan", StringComparison.OrdinalIgnoreCase))
                    return UsageError($"Unknown command: '{opts.Command}'");

                if (!opts.Quiet)
                {
                    Console.WriteLine("========================================");
                    Console.WriteLine($"   WinScanner {Version}");
                    Console.WriteLine("========================================");
                }

                bool useInternet = RunModePrompt.ResolveUseInternet(opts);
                if (!opts.Quiet)
                    Console.WriteLine(useInternet
                        ? "[i] Mode: with internet (update threats, then scan)"
                        : "[i] Mode: without internet (local scan only)");

                if (useInternet)
                {
                    string vulnsPath = VulnerabilityData.ResolveThreatsPath(opts.VulnsPath);
                    bool ok = await ThreatRefresh.RefreshFromInternetAsync(vulnsPath, opts.Quiet).ConfigureAwait(false);
                    if (!ok)
                    {
                        Console.Error.WriteLine("[!] Continuing with existing local threat file...");
                    }
                }

                return ScanRunner.Run(opts);
            }
            catch (CliUsageException ex)
            {
                return UsageError(ex.Message);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[!] Unexpected error: {ex.Message}");
                if (Environment.GetEnvironmentVariable("WINSCANNER_DEBUG") == "1")
                {
                    Console.Error.WriteLine(ex);
                }
                return 1;
            }
        }
        private static int UsageError(string message)
        {
            Console.Error.WriteLine($"[!] {message}");
            Console.Error.WriteLine();
            CliOptions.PrintHelp(Console.Error);
            return 2;
        }
    }
    internal sealed class CliUsageException : Exception
    {
        public CliUsageException(string message) : base(message) { }
    }

    internal sealed class CliOptions
    {
        public string Command { get; private set; } = "scan";
        public string? OutputPath { get; private set; }
        public string Format { get; private set; } = "json";
        public string? VulnsPath { get; private set; }
        public bool Verbose { get; private set; }
        public bool Quiet { get; private set; }
        public bool ShowHelp { get; private set; }
        public bool ShowVersion { get; private set; }
        public bool? UseInternet { get; private set; }

        public static CliOptions Parse(string[] args)
        {
            var opt = new CliOptions();
            int i = 0;
            if (args.Length > 0 && !args[0].StartsWith("-", StringComparison.Ordinal))
            {
                opt.Command = args[0];
                i = 1;
            }
            for (; i < args.Length; i++)
            {
                string a = args[i];
                switch (a)
                {
                    case "-h":
                    case "--help":
                        opt.ShowHelp = true;
                        break;
                    case "--version":
                        opt.ShowVersion = true;
                        break;
                    case "-v":
                    case "--verbose":
                        opt.Verbose = true;
                        break;
                    case "--quiet":
                        opt.Quiet = true;
                        break;
                    case "-o":
                    case "--output":
                        opt.OutputPath = RequireValue(args, ++i, a);
                        break;
                    case "--format":
                        opt.Format = RequireValue(args, ++i, a).ToLowerInvariant();
                        if (opt.Format != "json")
                            throw new CliUsageException($"Unsupported format '{opt.Format}'. Only 'json' is supported.");
                        break;
                    case "--vulns":
                        opt.VulnsPath = RequireValue(args, ++i, a);
                        break;
                    case "--online":
                    case "--internet":
                        opt.UseInternet = true;
                        break;
                    case "--offline":
                        opt.UseInternet = false;
                        break;
                    default:
                        throw new CliUsageException($"Unknown argument: '{a}'");
                }
            }

            if (opt.Verbose && opt.Quiet)
                throw new CliUsageException("--verbose and --quiet are mutually exclusive.");
            return opt;
        }
        private static string RequireValue(string[] args, int index, string flag)
        {
            if (index >= args.Length)
                throw new CliUsageException($"Missing value for '{flag}'.");
            return args[index];
        }
        public static void PrintHelp(TextWriter writer)
        {
            writer.WriteLine("WinScanner - Windows vulnerability scanner");
            writer.WriteLine();
            writer.WriteLine("USAGE:");
            writer.WriteLine("  WinScanner -o report.json");
            writer.WriteLine();
            writer.WriteLine("You will be asked: with internet (update threats) or without (offline).");
            writer.WriteLine();
            writer.WriteLine("OPTIONS:");
            writer.WriteLine("  -o, --output PATH   JSON report path (required)");
            writer.WriteLine("      --online        Skip prompt; update threats from internet then scan");
            writer.WriteLine("      --offline       Skip prompt; offline scan only");
            writer.WriteLine("      --vulns PATH    Threat database JSON (default: vulns.json beside exe)");
            writer.WriteLine("  -v, --verbose       More logging");
            writer.WriteLine("      --quiet         Minimal output");
            writer.WriteLine("  -h, --help          Help");
            writer.WriteLine("      --version       Version");
            writer.WriteLine();
            writer.WriteLine("EXAMPLES:");
            writer.WriteLine("  WinScanner -o report.json");
            writer.WriteLine("  WinScanner -o report.json --offline");
            writer.WriteLine("  WinScanner -o report.json --online");
        }
    }
    internal static class ScanRunner
    {
        public static int Run(CliOptions opts)
        {
            DateTime scanStart = DateTime.UtcNow;

            List<Threat> threats = VulnerabilityData.GetKnownThreats(opts.VulnsPath);
            var auditor = new WindowsAuditor();
            List<InstalledApp> registryApps;
            try
            {
                registryApps = auditor.ScanInstalledSoftware();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[!] Failed to enumerate installed software: {ex.Message}");
                registryApps = new List<InstalledApp>();
            }
            List<AppxPackage> appxPackages = auditor.ScanAppxPackages();
            List<InstalledApp> foundApps = InventoryMerger.MergeRegistryAndAppx(registryApps, appxPackages);

            List<ConfigurationDriftCheck> driftChecks;
            try
            {
                driftChecks = auditor.AuditOSHardening(writeConsole: !opts.Quiet);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[!] OS hardening audit failed: {ex.Message}");
                driftChecks = new List<ConfigurationDriftCheck>();
            }
            WindowsOsSnapshot? osSnapshot = auditor.TryGetOperatingSystemSnapshot();
            DateTime? lastBootUtc = osSnapshot?.LastBootUtc;
            (List<InstalledHotfix> installedHotfixes, string? hotfixWmiError) = auditor.EnumerateInstalledHotfixes();
            (List<RunningProcess> processes, _) = auditor.EnumerateRunningProcesses();
            (List<WindowsService> services, _) = auditor.EnumerateServices();
            (List<ScheduledTaskRow> tasks, _) = auditor.EnumerateScheduledTasks();
            OsPatchPosture patchPosture = OsPatchAnalyzer.Analyze(osSnapshot?.BuildNumber, installedHotfixes);
            List<UnsupportedSoftwareItem> unsupported = EolCatalog.FindUnsupported(foundApps);

            if (opts.Verbose)
            {
                Console.WriteLine($"[i] Loaded {threats.Count} known threats");
                Console.WriteLine($"[i] Discovered {foundApps.Count} installed applications (registry + AppX)");
                Console.WriteLine($"[i] Processes: {processes.Count}, services: {services.Count}, tasks: {tasks.Count}");
                Console.WriteLine($"[i] Ran {driftChecks.Count} configuration drift checks");
                Console.WriteLine($"[i] Enumerated {installedHotfixes.Count} installed hotfixes (WMI)");
                Console.WriteLine($"[i] Missing baseline hotfixes: {patchPosture.MissingHotfixCount}");
                if (!string.IsNullOrEmpty(hotfixWmiError))
                    Console.Error.WriteLine($"[!] Hotfix WMI note: {hotfixWmiError}");
            }
            var findings = BuildFindings(foundApps, threats, installedHotfixes, scanStart);
            if (!opts.Quiet)
            {
                Console.WriteLine();
                Console.WriteLine($"[+] Scanned {foundApps.Count} installed applications");
                Console.WriteLine($"[+] Findings: {findings.Count}");
                foreach (var f in findings)
                {
                    var prev = Console.ForegroundColor;
                    Console.ForegroundColor = ConsoleColor.Red;
                    string rs = f.RiskScore is null ? "n/a" : $"{f.RiskScore:0.#}";
                    Console.WriteLine($"[!] {f.Product} {f.InstalledVersion} -> {f.CveId} ({f.CvssRating}) risk={rs} [confidence={f.ConfidenceScore}]");
                    Console.ForegroundColor = prev;
                }
            }
            DateTime scanEnd = DateTime.UtcNow;
            if (!string.IsNullOrEmpty(opts.OutputPath))
            {
                ReportBuilder.WriteJsonReport(opts.OutputPath!, new ScanReportContext
                {
                    ScanStart = scanStart,
                    ScanEnd = scanEnd,
                    LastBootUtc = lastBootUtc,
                    OsSnapshot = osSnapshot,
                    InstalledHotfixes = installedHotfixes,
                    HotfixWmiError = hotfixWmiError,
                    InstalledApps = foundApps,
                    Threats = threats,
                    Findings = findings,
                    DriftChecks = driftChecks,
                    RunningProcesses = processes,
                    Services = services,
                    AppxPackages = appxPackages,
                    ScheduledTasks = tasks,
                    PatchPosture = patchPosture,
                    UnsupportedSoftware = unsupported,
                    Options = opts,
                });
                if (!opts.Quiet)
                    Console.WriteLine($"[+] JSON report written: {opts.OutputPath}");
            }
            return 0;
        }

        private static List<Finding> BuildFindings(
            List<InstalledApp> foundApps,
            List<Threat> threats,
            List<InstalledHotfix> installedHotfixes,
            DateTime scanStartUtc)
        {
            var findings = new List<Finding>();
            var now = DateTime.UtcNow;
            var installedKb = new HashSet<string>(
                installedHotfixes.Select(h => h.HotFixId ?? "").Where(id => !string.IsNullOrEmpty(id)),
                StringComparer.OrdinalIgnoreCase);

            foreach (var app in foundApps)
            {
                if (string.IsNullOrEmpty(app.Name))
                    continue;
                foreach (var threat in threats)
                {
                    if (!ThreatMatcher.MatchesProduct(app, threat))
                        continue;

                    VersionCompareResult versionResult = VersionCompare.Evaluate(app.Version, threat.MaxVulnerableVersion);
                    if (!versionResult.EmitFinding)
                        continue;

                    DateTime? weaknessDate = ParseOptionalThreatDate(threat.WeaknessDiscoveredDate);
                    var (riskScore, riskBreakdown) = RiskScoring.Compute(
                        threat.CvssScore,
                        threat.Severity,
                        threat.KnownExploited,
                        threat.CisaKev,
                        threat.PublicExploitAvailable,
                        weaknessDate,
                        scanStartUtc);

                    List<string> missingKb = ThreatMatcher.ComputeMissingKbIds(threat, installedKb);
                    int confidence = ThreatMatcher.BoostConfidence(versionResult.ConfidenceScore, missingKb, app.ExecutablePath);

                    string detectionMethod = BuildDetectionMethod(app, versionResult.Status, missingKb.Count > 0);

                    findings.Add(new Finding
                    {
                        Vendor = app.Publisher,
                        Product = app.Name,
                        InstalledVersion = app.Version,
                        VulnerableVersion = string.IsNullOrEmpty(threat.MaxVulnerableVersion)
                            ? null
                            : $"<= {threat.MaxVulnerableVersion}",
                        LatestAvailableVersion = threat.LatestAvailableVersion,
                        CveId = threat.CVE,
                        WeaknessDiscoveredDate = weaknessDate,
                        CvssScore = threat.CvssScore,
                        CvssRating = threat.Severity,
                        KnownExploited = threat.KnownExploited,
                        PublicExploitAvailable = threat.PublicExploitAvailable,
                        PatchAvailable = threat.PatchAvailable,
                        ExploitMaturity = threat.ExploitMaturity ?? InferExploitMaturity(threat),
                        RansomwareCampaignKnown = threat.RansomwareCampaignKnown,
                        RemediationAction = threat.Remediation,
                        DetectionMethod = detectionMethod,
                        ConfidenceScore = confidence,
                        VersionCompareStatus = versionResult.Status,
                        MissingKbIds = missingKb.Count > 0 ? missingKb : null,
                        EvidenceCollected = BuildEvidence(app, threat, missingKb),
                        ScanTimestampUtc = now,
                        RiskScore = riskScore,
                        RiskScoreBreakdown = riskBreakdown,
                        CisaKevListed = threat.CisaKev,
                    });
                }
            }
            return findings;
        }

        private static string InferExploitMaturity(Threat threat)
        {
            if (threat.KnownExploited || threat.CisaKev) return "HIGH";
            if (threat.PublicExploitAvailable) return "FUNCTIONAL";
            return "UNPROVEN";
        }

        private static string BuildDetectionMethod(InstalledApp app, string versionStatus, bool kbGap)
        {
            string src = app.Source ?? "Registry";
            string ver = versionStatus == VersionCompare.NoThreatBound ? "NameMatch" : "NameAndVersion";
            return kbGap ? $"{src}_{ver}_KbGap" : $"{src}_{ver}";
        }

        private static string BuildEvidence(InstalledApp app, Threat threat, List<string> missingKb)
        {
            var parts = new List<string>
            {
                $"source='{app.Source}'",
                $"registryPath='{app.RegistryPath}'",
                $"displayName='{app.Name}'",
                $"displayVersion='{app.Version}'",
            };
            if (!string.IsNullOrEmpty(app.Publisher)) parts.Add($"publisher='{app.Publisher}'");
            if (!string.IsNullOrEmpty(app.InstallLocation)) parts.Add($"installLocation='{app.InstallLocation}'");
            if (!string.IsNullOrEmpty(app.ExecutablePath)) parts.Add($"executablePath='{app.ExecutablePath}'");
            if (!string.IsNullOrWhiteSpace(threat.Cpe23Uri)) parts.Add($"cpe23Uri='{threat.Cpe23Uri}'");
            parts.Add($"matchedThreatName='{threat.Name}'");
            if (missingKb.Count > 0)
                parts.Add($"missingKbIds=[{string.Join(",", missingKb)}]");
            return string.Join("; ", parts);
        }
        private static DateTime? ParseOptionalThreatDate(string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return null;
            if (DateTime.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTime asUtc))
                return asUtc;
            if (DateTime.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime any))
                return DateTime.SpecifyKind(any, DateTimeKind.Utc);
            return null;
        }
    }
}
