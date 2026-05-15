using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using WinScanner.Models;

namespace WinScanner
{
    internal static class Program
    {
        public const string Version = "0.4.0";
        public const string SchemaVersion = "0.4";
        private static int Main(string[] args)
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

                return opts.Command switch
                {
                    "scan" => ScanRunner.Run(opts),
                    _ => UsageError($"Unknown command: '{opts.Command}'"),
                };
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
            writer.WriteLine("WinScanner - local-only Windows vulnerability scanner");
            writer.WriteLine();
            writer.WriteLine("USAGE:");
            writer.WriteLine("  WinScanner [COMMAND] [OPTIONS]");
            writer.WriteLine();
            writer.WriteLine("COMMANDS:");
            writer.WriteLine("  scan                Run a local scan (default when no command given)");
            writer.WriteLine();
            writer.WriteLine("OPTIONS:");
            writer.WriteLine("  -o, --output PATH   Write the scan report to PATH (JSON)");
            writer.WriteLine("      --format FMT    Output format: json (default, only value supported today)");
            writer.WriteLine("      --vulns PATH    Override path to the threats database JSON");
            writer.WriteLine("  -v, --verbose       Verbose console logging");
            writer.WriteLine("      --quiet         Suppress banner / informational lines on stdout");
            writer.WriteLine("  -h, --help          Show this help and exit");
            writer.WriteLine("      --version       Show version and exit");
            writer.WriteLine();
            writer.WriteLine("EXIT CODES:");
            writer.WriteLine("  0   Scan completed successfully");
            writer.WriteLine("  1   Unexpected error");
            writer.WriteLine("  2   Invalid command-line usage");
            writer.WriteLine();
            writer.WriteLine("EXAMPLES:");
            writer.WriteLine("  WinScanner scan");
            writer.WriteLine("  WinScanner scan --output report.json");
            writer.WriteLine("  WinScanner scan -o ./scan.json --verbose");
        }
    }
    internal static class ScanRunner
    {
        public static int Run(CliOptions opts)
        {
            DateTime scanStart = DateTime.UtcNow;

            if (!opts.Quiet)
            {
                Console.WriteLine("========================================");
                Console.WriteLine($"   WinScanner {Program.Version}");
                Console.WriteLine($"   Local-only read-only scan");
                Console.WriteLine("========================================");
            }
            List<Threat> threats = VulnerabilityData.GetKnownThreats(opts.VulnsPath);
            var auditor = new WindowsAuditor();
            List<InstalledApp> foundApps;
            try
            {
                foundApps = auditor.ScanInstalledSoftware();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[!] Failed to enumerate installed software: {ex.Message}");
                foundApps = new List<InstalledApp>();
            }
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

            if (opts.Verbose)
            {
                Console.WriteLine($"[i] Loaded {threats.Count} known threats");
                Console.WriteLine($"[i] Discovered {foundApps.Count} installed applications");
                Console.WriteLine($"[i] Ran {driftChecks.Count} configuration drift checks");
                Console.WriteLine($"[i] Enumerated {installedHotfixes.Count} installed hotfixes (WMI)");
                if (!string.IsNullOrEmpty(hotfixWmiError))
                    Console.Error.WriteLine($"[!] Hotfix WMI note: {hotfixWmiError}");
            }
            var findings = BuildFindings(foundApps, threats);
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
                WriteJsonReport(opts.OutputPath!, scanStart, scanEnd, lastBootUtc, osSnapshot, installedHotfixes, hotfixWmiError, foundApps, threats, findings, driftChecks, opts);
                if (!opts.Quiet)
                    Console.WriteLine($"[+] JSON report written: {opts.OutputPath}");
            }
            return 0;
        }

        private static List<Finding> BuildFindings(List<InstalledApp> foundApps, List<Threat> threats)
        {
            var findings = new List<Finding>();
            var now = DateTime.UtcNow;
            foreach (var app in foundApps)
            {
                if (string.IsNullOrEmpty(app.Name))
                    continue;
                foreach (var threat in threats)
                {
                    if (string.IsNullOrEmpty(threat.Name))
                        continue;
                    if (app.Name.IndexOf(threat.Name, StringComparison.OrdinalIgnoreCase) < 0)
                        continue;
                    var (riskScore, riskBreakdown) = RiskScoring.Compute(
                        threat.CvssScore,
                        threat.Severity,
                        threat.KnownExploited,
                        threat.CisaKev,
                        threat.PublicExploitAvailable);
                    findings.Add(new Finding
                    {
                        Vendor = app.Publisher,
                        Product = app.Name,
                        InstalledVersion = app.Version,
                        VulnerableVersion = string.IsNullOrEmpty(threat.MaxVulnerableVersion)
                            ? null
                            : $"<= {threat.MaxVulnerableVersion}",
                        LatestAvailableVersion = null,
                        CveId = threat.CVE,
                        WeaknessDiscoveredDate = ParseOptionalThreatDate(threat.WeaknessDiscoveredDate),
                        CvssScore = threat.CvssScore,
                        CvssRating = threat.Severity,
                        KnownExploited = threat.KnownExploited,
                        PublicExploitAvailable = threat.PublicExploitAvailable,
                        PatchAvailable = threat.PatchAvailable,
                        RemediationAction = threat.Remediation,
                        DetectionMethod = "Registry_Uninstall_NameSubstring",
                        ConfidenceScore = 50,
                        EvidenceCollected = BuildEvidence(app, threat),
                        ScanTimestampUtc = now,
                        RiskScore = riskScore,
                        RiskScoreBreakdown = riskBreakdown,
                        CisaKevListed = threat.CisaKev,
                    });
                }
            }
            return findings;
        }
        private static string BuildEvidence(InstalledApp app, Threat threat)
        {
            var parts = new List<string>
            {
                $"registryPath='{app.RegistryPath}'",
                $"displayName='{app.Name}'",
                $"displayVersion='{app.Version}'",
            };
            if (!string.IsNullOrEmpty(app.Publisher)) parts.Add($"publisher='{app.Publisher}'");
            if (!string.IsNullOrEmpty(app.InstallLocation)) parts.Add($"installLocation='{app.InstallLocation}'");
            parts.Add($"matchedThreatName='{threat.Name}'");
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
        private static void WriteJsonReport(
            string path,
            DateTime scanStart,
            DateTime scanEnd,
            DateTime? lastBootUtc,
            WindowsOsSnapshot? osSnapshot,
            List<InstalledHotfix> installedHotfixes,
            string? hotfixWmiError,
            List<InstalledApp> foundApps,
            List<Threat> threats,
            List<Finding> findings,
            List<ConfigurationDriftCheck> driftChecks,
            CliOptions opts)
        {
            long? uptimeSeconds = lastBootUtc.HasValue
                ? (long)Math.Max(0, (scanEnd - lastBootUtc.Value).TotalSeconds)
                : null;

            int productsWithFindings = findings
                .Select(f => f.Product)
                .Where(p => !string.IsNullOrWhiteSpace(p))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count();
            var report = new
            {
                schemaVersion = Program.SchemaVersion,
                scanner = new
                {
                    name = "WinScanner",
                    version = Program.Version,
                },
                metadata = new
                {
                    host = Environment.MachineName,
                    user = Environment.UserName,
                    osPlatform = Environment.OSVersion.Platform.ToString(),
                    osVersion = Environment.OSVersion.VersionString,
                    is64BitOs = Environment.Is64BitOperatingSystem,
                    osCaption = osSnapshot?.Caption,
                    osBuildNumber = osSnapshot?.BuildNumber,
                    osVersionWmi = osSnapshot?.Version,
                    osArchitecture = osSnapshot?.OsArchitecture,
                    lastBootTimeUtc = lastBootUtc?.ToString("o"),
                    uptimeSecondsAtScanEnd = uptimeSeconds,
                    scanStartUtc = scanStart.ToString("o"),
                    scanEndUtc = scanEnd.ToString("o"),
                    durationMs = (long)(scanEnd - scanStart).TotalMilliseconds,
                    threatsLoaded = threats.Count,
                    installedAppsDiscovered = foundApps.Count,
                    findingsCount = findings.Count,
                    configurationDriftCount = driftChecks.Count,
                    installedHotfixesCount = installedHotfixes.Count,
                    wmiHotfixesError = hotfixWmiError,
                    inventoryNote = "inventory.installedApps lists every enumerated application for asset inventory; findings only include software matched to the local threat database.",
                    inventorySummary = new
                    {
                        totalInstalledApplications = foundApps.Count,
                        distinctProductsWithFindings = productsWithFindings,
                    },
                    invocation = new
                    {
                        verbose = opts.Verbose,
                        quiet = opts.Quiet,
                        format = opts.Format,
                        vulnsPath = opts.VulnsPath,
                    },
                },
                inventory = new
                {
                    installedApps = foundApps,
                },
                installedHotfixes,
                findings,
                configurationDrift = driftChecks,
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
}
