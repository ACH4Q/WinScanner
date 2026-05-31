using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using Microsoft.Win32;
using WinScanner.Models;

namespace WinScanner
{
    public class WindowsAuditor
    {
        private const int MaxProcesses = 400;
        private const int MaxServices = 300;
        private const int MaxScheduledTasks = 150;

        private static readonly (RegistryHive Hive, string Path)[] UninstallRoots = new[]
        {
            (RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (RegistryHive.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (RegistryHive.CurrentUser,  @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        };
        public WindowsOsSnapshot? TryGetOperatingSystemSnapshot()
        {
            try
            {
                const string q = "SELECT Caption, Version, BuildNumber, OSArchitecture, LastBootUpTime FROM Win32_OperatingSystem";
                using var searcher = new ManagementObjectSearcher(q);
                foreach (ManagementObject mo in searcher.Get())
                {
                    using (mo)
                    {
                        var snap = new WindowsOsSnapshot
                        {
                            Caption = mo["Caption"]?.ToString(),
                            Version = mo["Version"]?.ToString(),
                            BuildNumber = mo["BuildNumber"]?.ToString(),
                            OsArchitecture = mo["OSArchitecture"]?.ToString(),
                        };
                        if (mo["LastBootUpTime"] is string wmiBoot)
                            snap.LastBootUtc = ManagementDateTimeConverter.ToDateTime(wmiBoot).ToUniversalTime();
                        return snap;
                    }
                }
            }
            catch
            {
            }

            return null;
        }

        public (List<InstalledHotfix> Items, string? Error) EnumerateInstalledHotfixes()
        {
            var byId = new Dictionary<string, InstalledHotfix>(StringComparer.OrdinalIgnoreCase);
            try
            {
                const string q = "SELECT HotFixID, InstalledOn, Description FROM Win32_QuickFixEngineering";
                using var searcher = new ManagementObjectSearcher(q);
                foreach (ManagementObject mo in searcher.Get())
                {
                    using (mo)
                    {
                        string? id = mo["HotFixID"]?.ToString()?.Trim();
                        if (string.IsNullOrEmpty(id))
                            continue;
                        byId[id] = new InstalledHotfix
                        {
                            HotFixId = id,
                            InstalledOn = mo["InstalledOn"]?.ToString(),
                            Description = mo["Description"]?.ToString(),
                        };
                    }
                }

                List<InstalledHotfix> list = byId.Values.OrderBy(h => h.HotFixId, StringComparer.OrdinalIgnoreCase).ToList();
                return (list, null);
            }
            catch (Exception ex)
            {
                return (new List<InstalledHotfix>(), ex.Message);
            }
        }

        public List<InstalledApp> ScanInstalledSoftware()
        {
            var foundApps = new List<InstalledApp>();

            foreach (var (hive, path) in UninstallRoots)
            {
                using var root = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
                using var key = root.OpenSubKey(path);
                if (key == null)
                    continue;
                foreach (string subkeyName in key.GetSubKeyNames())
                {
                    using var subkey = key.OpenSubKey(subkeyName);
                    if (subkey == null)
                        continue;
                    string? name = subkey.GetValue("DisplayName") as string;
                    if (string.IsNullOrWhiteSpace(name))
                        continue;
                    if (subkeyName.StartsWith("KB", StringComparison.OrdinalIgnoreCase))
                        continue;

                    string? systemComponent = subkey.GetValue("SystemComponent")?.ToString();
                    if (systemComponent == "1")
                        continue;
                    foundApps.Add(new InstalledApp
                    {
                        Name = name,
                        Version = subkey.GetValue("DisplayVersion") as string ?? "Unknown",
                        Publisher = subkey.GetValue("Publisher") as string,
                        InstallLocation = subkey.GetValue("InstallLocation") as string,
                        ExecutablePath = ParseDisplayIconPath(subkey.GetValue("DisplayIcon") as string),
                        UninstallString = subkey.GetValue("UninstallString") as string,
                        InstallDate = subkey.GetValue("InstallDate") as string,
                        RegistryPath = $"{HiveName(hive)}\\{path}\\{subkeyName}",
                        Source = "Registry_Uninstall",
                        ConfidenceScore = 60,
                    });
                }
            }
            return foundApps;
        }

        public List<AppxPackage> ScanAppxPackages()
        {
            var packages = new List<AppxPackage>();
            const string repoPath = @"SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
            try
            {
                using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
                using var key = root.OpenSubKey(repoPath);
                if (key == null)
                    return packages;
                foreach (string sub in key.GetSubKeyNames())
                {
                    using var pkgKey = key.OpenSubKey(sub);
                    if (pkgKey == null)
                        continue;
                    int underscore = sub.IndexOf('_');
                    string displayName = underscore > 0 ? sub[..underscore] : sub;
                    packages.Add(new AppxPackage
                    {
                        Name = displayName,
                        PackageFullName = sub,
                        Version = ExtractAppxVersion(sub),
                        Publisher = "AppX",
                        InstallLocation = pkgKey.GetValue("PackageRootFolder") as string,
                        Source = "Registry_AppxRepository",
                    });
                }
            }
            catch
            {
            }
            return packages;
        }

        public (List<RunningProcess> Items, string? Error) EnumerateRunningProcesses()
        {
            var list = new List<RunningProcess>();
            try
            {
                const string q = "SELECT Name, ProcessId, ExecutablePath, CommandLine FROM Win32_Process";
                using var searcher = new ManagementObjectSearcher(q);
                foreach (ManagementObject mo in searcher.Get())
                {
                    using (mo)
                    {
                        list.Add(new RunningProcess
                        {
                            Name = mo["Name"]?.ToString(),
                            ProcessId = Convert.ToInt32(mo["ProcessId"] ?? 0),
                            ExecutablePath = mo["ExecutablePath"]?.ToString(),
                            CommandLine = Truncate(mo["CommandLine"]?.ToString(), 500),
                        });
                        if (list.Count >= MaxProcesses)
                            break;
                    }
                }
                return (list, null);
            }
            catch (Exception ex)
            {
                return (list, ex.Message);
            }
        }

        public (List<WindowsService> Items, string? Error) EnumerateServices()
        {
            var list = new List<WindowsService>();
            try
            {
                const string q = "SELECT Name, DisplayName, State, StartMode, PathName FROM Win32_Service";
                using var searcher = new ManagementObjectSearcher(q);
                foreach (ManagementObject mo in searcher.Get())
                {
                    using (mo)
                    {
                        list.Add(new WindowsService
                        {
                            Name = mo["Name"]?.ToString(),
                            DisplayName = mo["DisplayName"]?.ToString(),
                            State = mo["State"]?.ToString(),
                            StartMode = mo["StartMode"]?.ToString(),
                            PathName = Truncate(mo["PathName"]?.ToString(), 500),
                        });
                        if (list.Count >= MaxServices)
                            break;
                    }
                }
                return (list, null);
            }
            catch (Exception ex)
            {
                return (list, ex.Message);
            }
        }

        public (List<ScheduledTaskRow> Items, string? Error) EnumerateScheduledTasks()
        {
            var list = new List<ScheduledTaskRow>();
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = "schtasks.exe",
                    Arguments = "/Query /FO CSV /NH",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                };
                using var proc = Process.Start(psi);
                if (proc == null)
                    return (list, "Could not start schtasks.exe");
                string output = proc.StandardOutput.ReadToEnd();
                proc.WaitForExit(5000);
                foreach (string line in output.Split('\n'))
                {
                    if (string.IsNullOrWhiteSpace(line))
                        continue;
                    string[] parts = ParseCsvLine(line);
                    if (parts.Length < 2)
                        continue;
                    list.Add(new ScheduledTaskRow
                    {
                        TaskName = parts[0].Trim('"'),
                        Status = parts.Length > 1 ? parts[1].Trim('"') : null,
                        NextRunTime = parts.Length > 2 ? parts[2].Trim('"') : null,
                    });
                    if (list.Count >= MaxScheduledTasks)
                        break;
                }
                return (list, null);
            }
            catch (Exception ex)
            {
                return (list, ex.Message);
            }
        }

        public List<ConfigurationDriftCheck> AuditOSHardening(bool writeConsole = true)
        {
            var checks = new List<ConfigurationDriftCheck>();
            var now = DateTime.UtcNow;
            checks.Add(CheckGuestAccount(now, writeConsole));
            return checks;
        }

        private static ConfigurationDriftCheck CheckGuestAccount(DateTime ts, bool writeConsole)
        {
            var check = new ConfigurationDriftCheck
            {
                CheckId = "GUEST_ACCOUNT_ENABLED",
                Title = "Built-in Guest account should be disabled",
                Severity = "MEDIUM",
                DetectionMethod = "Process_NetUser_Guest",
                RemediationAction = "Disable the Guest account: 'net user Guest /active:no' (run elevated).",
                ScanTimestampUtc = ts,
            };

            try
            {
                var proc = new System.Diagnostics.Process();
                proc.StartInfo.FileName = "net.exe";
                proc.StartInfo.Arguments = "user Guest";
                proc.StartInfo.RedirectStandardOutput = true;
                proc.StartInfo.RedirectStandardError = true;
                proc.StartInfo.UseShellExecute = false;
                proc.StartInfo.CreateNoWindow = true;
                proc.Start();
                string output = proc.StandardOutput.ReadToEnd();
                proc.WaitForExit();

                string? activeLine = FindGuestActiveLine(output);
                if (activeLine == null)
                {
                    check.Status = "UNKNOWN";
                    check.EvidenceCollected = "net user Guest output did not contain a recognized 'account active' line.";
                }
                else if (IsAffirmative(activeLine))
                {
                    check.Status = "FAIL";
                    check.EvidenceCollected = $"net user Guest line: \"{activeLine.Trim()}\"";
                }
                else if (IsNegative(activeLine))
                {
                    check.Status = "PASS";
                    check.EvidenceCollected = $"net user Guest line: \"{activeLine.Trim()}\"";
                }
                else
                {
                    check.Status = "UNKNOWN";
                    check.EvidenceCollected = $"Could not interpret account active line: \"{activeLine.Trim()}\"";
                }

                if (writeConsole)
                {
                    var prev = Console.ForegroundColor;
                    Console.ForegroundColor = check.Status == "FAIL" ? ConsoleColor.Red
                                            : check.Status == "PASS" ? ConsoleColor.Green
                                            : ConsoleColor.Yellow;
                    Console.WriteLine($"[{check.Status}] {check.Title}");
                    Console.ForegroundColor = prev;
                }
            }
            catch (Exception ex)
            {
                check.Status = "UNKNOWN";
                check.EvidenceCollected = $"Could not query Guest account: {ex.Message} (try running elevated).";
                if (writeConsole)
                    Console.Error.WriteLine($"[-] Guest account check failed: {ex.Message}");
            }

            return check;
        }

        private static string? FindGuestActiveLine(string output)
        {
            string[] markers =
            {
                "account active", "konto aktiv", "compte actif", "cuenta activa",
                "account actief", "account attivo", "conta ativa", "konto aktywne",
            };
            foreach (var line in output.Split('\n'))
            {
                string trimmed = line.Trim();
                foreach (string marker in markers)
                {
                    if (trimmed.IndexOf(marker, StringComparison.OrdinalIgnoreCase) >= 0)
                        return trimmed;
                }
            }
            return null;
        }

        private static bool IsAffirmative(string line)
        {
            string[] yes = { "yes", "ja", "oui", "sí", "si", "tak", "da" };
            return yes.Any(y => line.IndexOf(y, StringComparison.OrdinalIgnoreCase) >= 0);
        }

        private static bool IsNegative(string line)
        {
            string[] no = { "no", "nein", "non", "nee", "nie" };
            return no.Any(n => line.IndexOf(n, StringComparison.OrdinalIgnoreCase) >= 0);
        }

        private static string? ParseDisplayIconPath(string? displayIcon)
        {
            if (string.IsNullOrWhiteSpace(displayIcon))
                return null;
            string path = displayIcon.Trim().Trim('"');
            int comma = path.IndexOf(',');
            if (comma > 0)
                path = path[..comma];
            if (path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(path))
                return path;
            return path;
        }

        private static string? ExtractAppxVersion(string packageFullName)
        {
            int verStart = packageFullName.LastIndexOf('_');
            if (verStart < 0 || verStart >= packageFullName.Length - 1)
                return null;
            string tail = packageFullName[(verStart + 1)..];
            int arch = tail.IndexOf('_');
            return arch > 0 ? tail[..arch] : tail;
        }

        private static string? Truncate(string? value, int max) =>
            string.IsNullOrEmpty(value) || value.Length <= max ? value : value[..max] + "…";

        private static string[] ParseCsvLine(string line)
        {
            var parts = new List<string>();
            bool inQuotes = false;
            var current = new System.Text.StringBuilder();
            foreach (char c in line)
            {
                if (c == '"')
                {
                    inQuotes = !inQuotes;
                    continue;
                }
                if (c == ',' && !inQuotes)
                {
                    parts.Add(current.ToString());
                    current.Clear();
                    continue;
                }
                current.Append(c);
            }
            parts.Add(current.ToString());
            return parts.ToArray();
        }

        private static string HiveName(RegistryHive hive) => hive switch
        {
            RegistryHive.LocalMachine => "HKLM",
            RegistryHive.CurrentUser => "HKCU",
            RegistryHive.ClassesRoot => "HKCR",
            RegistryHive.Users => "HKU",
            _ => hive.ToString(),
        };
    }
}
