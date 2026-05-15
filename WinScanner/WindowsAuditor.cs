using System;
using System.Collections.Generic;
using System.Linq;
using System.Management;
using Microsoft.Win32;
using WinScanner.Models;

namespace WinScanner
{
    public class WindowsAuditor
    {
        private static readonly (RegistryHive Hive, string Path)[] UninstallRoots = new[]
        {
            (RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (RegistryHive.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (RegistryHive.CurrentUser,  @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        };
        /// <summary>Single WMI query for OS caption/build/architecture and last boot (UTC).</summary>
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
                // WMI disabled, non-Windows host, or access denied.
            }

            return null;
        }

        /// <summary>Installed hotfixes from Win32_QuickFixEngineering; deduped by HotFixID (case-insensitive).</summary>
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
                        UninstallString = subkey.GetValue("UninstallString") as string,
                        InstallDate = subkey.GetValue("InstallDate") as string,
                        RegistryPath = $"{HiveName(hive)}\\{path}\\{subkeyName}",
                    });
                }
            }
            return foundApps;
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

                string? activeLine = null;
                foreach (var line in output.Split('\n'))
                {
                    if (line.IndexOf("Account active", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        activeLine = line.Trim();
                        break;
                    }
                }

                if (activeLine == null)
                {
                    check.Status = "UNKNOWN";
                    check.EvidenceCollected = "net user Guest output did not contain an 'Account active' line (non-English locale or unexpected output).";
                }
                else if (activeLine.IndexOf("Yes", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    check.Status = "FAIL";
                    check.EvidenceCollected = $"net user Guest line: \"{activeLine}\"";
                }
                else if (activeLine.IndexOf("No", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    check.Status = "PASS";
                    check.EvidenceCollected = $"net user Guest line: \"{activeLine}\"";
                }
                else
                {
                    check.Status = "UNKNOWN";
                    check.EvidenceCollected = $"Could not interpret 'Account active' line: \"{activeLine}\"";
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
