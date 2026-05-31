using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using WinScanner.Models;

namespace WinScanner
{
    public static class ThreatRefresh
    {
        private const string DefaultKevUri =
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

        public static async Task<bool> RefreshFromInternetAsync(string vulnsPath, bool quiet)
        {
            if (!quiet)
                Console.WriteLine("[i] Updating threat data from the internet (CISA KEV)...");

            try
            {
                using var client = new HttpClient { Timeout = TimeSpan.FromMinutes(5) };
                string json = await client.GetStringAsync(DefaultKevUri).ConfigureAwait(false);

                var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
                KevDocument? doc = JsonSerializer.Deserialize<KevDocument>(json, options);
                if (doc?.Vulnerabilities == null || doc.Vulnerabilities.Count == 0)
                {
                    Console.Error.WriteLine("[!] KEV feed returned no vulnerabilities.");
                    return false;
                }

                var existing = LoadThreats(vulnsPath, options);
                var byCve = new Dictionary<string, Threat>(StringComparer.OrdinalIgnoreCase);
                foreach (var t in existing)
                {
                    if (!string.IsNullOrWhiteSpace(t.CVE))
                        byCve[t.CVE.Trim().ToUpperInvariant()] = t;
                }

                int merged = 0, added = 0;
                foreach (var row in doc.Vulnerabilities)
                {
                    Threat kev = MapKevRow(row);
                    if (string.IsNullOrWhiteSpace(kev.CVE))
                        continue;
                    string key = kev.CVE.Trim().ToUpperInvariant();
                    if (byCve.TryGetValue(key, out Threat? old))
                    {
                        byCve[key] = MergeThreat(old, kev);
                        merged++;
                    }
                    else
                    {
                        byCve[key] = kev;
                        added++;
                    }
                }

                string dir = Path.GetDirectoryName(Path.GetFullPath(vulnsPath)) ?? ".";
                Directory.CreateDirectory(dir);
                var writeOpts = new JsonSerializerOptions { WriteIndented = true };
                File.WriteAllText(vulnsPath, JsonSerializer.Serialize(byCve.Values.ToList(), writeOpts));

                if (!quiet)
                    Console.WriteLine($"[+] Threat file updated: {byCve.Count} rows (KEV merged: {merged}, new: {added})");
                return true;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[!] Internet update failed: {ex.Message}");
                return false;
            }
        }

        private static List<Threat> LoadThreats(string path, JsonSerializerOptions options)
        {
            if (!File.Exists(path))
                return new List<Threat>();
            try
            {
                string text = File.ReadAllText(path);
                return JsonSerializer.Deserialize<List<Threat>>(text, options) ?? new List<Threat>();
            }
            catch
            {
                return new List<Threat>();
            }
        }

        private static Threat MapKevRow(KevRow v)
        {
            string name = (v.Product ?? "").Trim();
            if (string.IsNullOrEmpty(name))
                name = (v.VendorProject ?? "").Trim();
            if (string.IsNullOrEmpty(name))
            {
                string vn = v.VulnerabilityName ?? "";
                name = vn.Length > 120 ? vn[..120] : vn;
                if (string.IsNullOrEmpty(name))
                    name = "KEV";
            }

            bool ransomware = string.Equals(v.KnownRansomwareCampaignUse, "Known", StringComparison.OrdinalIgnoreCase);
            string rem = v.RequiredAction ?? "";
            if (!string.IsNullOrWhiteSpace(v.ShortDescription))
            {
                string shortPart = v.ShortDescription.Length > 200 ? v.ShortDescription[..200] : v.ShortDescription;
                rem = string.IsNullOrEmpty(rem) ? shortPart : $"{rem} | {shortPart}";
                if (rem.Length > 500)
                    rem = rem[..500];
            }

            return new Threat
            {
                Name = name,
                CVE = v.CveId,
                Severity = ransomware ? "CRITICAL" : "HIGH",
                Remediation = rem,
                WeaknessDiscoveredDate = v.DateAdded,
                KnownExploited = true,
                PublicExploitAvailable = ransomware,
                CisaKev = true,
                PatchAvailable = false,
            };
        }

        private static Threat MergeThreat(Threat existing, Threat kev)
        {
            string name = (existing.Name?.Length ?? 0) >= (kev.Name?.Length ?? 0) ? existing.Name : kev.Name;
            return new Threat
            {
                Name = name,
                AlternateNames = existing.AlternateNames,
                Cpe23Uri = existing.Cpe23Uri,
                MaxVulnerableVersion = existing.MaxVulnerableVersion,
                LatestAvailableVersion = existing.LatestAvailableVersion,
                FixedKbIds = existing.FixedKbIds,
                CVE = existing.CVE,
                Severity = string.IsNullOrWhiteSpace(existing.Severity) ? kev.Severity : existing.Severity,
                Remediation = string.IsNullOrWhiteSpace(existing.Remediation) ? kev.Remediation : existing.Remediation,
                CvssScore = existing.CvssScore,
                WeaknessDiscoveredDate = string.IsNullOrWhiteSpace(existing.WeaknessDiscoveredDate)
                    ? kev.WeaknessDiscoveredDate
                    : existing.WeaknessDiscoveredDate,
                KnownExploited = true,
                PublicExploitAvailable = existing.PublicExploitAvailable || kev.PublicExploitAvailable,
                CisaKev = true,
                PatchAvailable = existing.PatchAvailable,
                ExploitMaturity = existing.ExploitMaturity,
                RansomwareCampaignKnown = existing.RansomwareCampaignKnown || kev.RansomwareCampaignKnown,
            };
        }

        private sealed class KevDocument
        {
            public List<KevRow> Vulnerabilities { get; set; } = new();
        }

        private sealed class KevRow
        {
            public string? CveId { get; set; }
            public string? Product { get; set; }
            public string? VendorProject { get; set; }
            public string? VulnerabilityName { get; set; }
            public string? DateAdded { get; set; }
            public string? RequiredAction { get; set; }
            public string? ShortDescription { get; set; }
            public string? KnownRansomwareCampaignUse { get; set; }
        }
    }
}
