using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using WinScanner.Models;

namespace WinScanner
{
    public static class EolCatalog
    {
        public static List<UnsupportedSoftwareItem> FindUnsupported(
            IEnumerable<InstalledApp> apps,
            string? catalogPath = null)
        {
            var rules = LoadRules(catalogPath);
            var results = new List<UnsupportedSoftwareItem>();
            if (rules.Count == 0)
                return results;

            foreach (var app in apps)
            {
                if (string.IsNullOrWhiteSpace(app.Name))
                    continue;
                foreach (var rule in rules)
                {
                    if (string.IsNullOrWhiteSpace(rule.NamePattern))
                        continue;
                    if (app.Name.IndexOf(rule.NamePattern, StringComparison.OrdinalIgnoreCase) < 0)
                        continue;

                    if (!string.IsNullOrWhiteSpace(rule.MaxVersion) &&
                        VersionCompare.TryParseVersion(app.Version, out Version? installed) &&
                        VersionCompare.TryParseVersion(rule.MaxVersion, out Version? maxVer) &&
                        installed!.CompareTo(maxVer!) > 0)
                    {
                        continue;
                    }

                    results.Add(new UnsupportedSoftwareItem
                    {
                        Product = app.Name,
                        InstalledVersion = app.Version,
                        Status = rule.Status ?? "UNSUPPORTED",
                        RemediationAction = rule.Remediation,
                        EvidenceCollected = $"source={app.Source}; registryPath='{app.RegistryPath}'",
                    });
                    break;
                }
            }

            return results;
        }

        private static List<EolProductRule> LoadRules(string? path)
        {
            string resolved = ResolvePath(path);
            if (!File.Exists(resolved))
                return new List<EolProductRule>();
            try
            {
                string json = File.ReadAllText(resolved);
                return JsonSerializer.Deserialize<List<EolProductRule>>(json, new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true,
                }) ?? new List<EolProductRule>();
            }
            catch
            {
                return new List<EolProductRule>();
            }
        }

        private static string ResolvePath(string? path)
        {
            if (!string.IsNullOrWhiteSpace(path))
                return path;
            string besideExe = Path.Combine(AppContext.BaseDirectory, "eol-products.json");
            if (File.Exists(besideExe))
                return besideExe;
            return Path.Combine(Directory.GetCurrentDirectory(), "data", "eol-products.json");
        }
    }
}
