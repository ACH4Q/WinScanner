using System;
using System.Collections.Generic;
using System.Linq;
using WinScanner.Models;

namespace WinScanner
{
    public static class ThreatMatcher
    {
        public static bool MatchesProduct(InstalledApp app, Threat threat)
        {
            if (string.IsNullOrWhiteSpace(app.Name))
                return false;

            if (ContainsIgnoreCase(app.Name, threat.Name))
                return true;

            if (threat.AlternateNames != null)
            {
                foreach (string alt in threat.AlternateNames)
                {
                    if (!string.IsNullOrWhiteSpace(alt) && ContainsIgnoreCase(app.Name, alt))
                        return true;
                }
            }

            if (!string.IsNullOrWhiteSpace(threat.Cpe23Uri) && TryCpeProductMatch(app.Name, threat.Cpe23Uri))
                return true;

            return false;
        }

        private static bool TryCpeProductMatch(string displayName, string cpe23Uri)
        {
            string[] parts = cpe23Uri.Split(':');
            if (parts.Length < 6)
                return false;
            string product = parts[4];
            string vendor = parts.Length > 3 ? parts[3] : "";
            if (!string.IsNullOrWhiteSpace(product) && ContainsIgnoreCase(displayName, product))
                return true;
            if (!string.IsNullOrWhiteSpace(vendor) && ContainsIgnoreCase(displayName, vendor))
                return true;
            return false;
        }

        private static bool ContainsIgnoreCase(string haystack, string? needle)
        {
            if (string.IsNullOrWhiteSpace(needle))
                return false;
            return haystack.IndexOf(needle.Trim(), StringComparison.OrdinalIgnoreCase) >= 0;
        }

        public static List<string> ComputeMissingKbIds(Threat threat, HashSet<string> installedHotfixIds)
        {
            var missing = new List<string>();
            if (threat.FixedKbIds == null || threat.FixedKbIds.Count == 0)
                return missing;

            foreach (string kb in threat.FixedKbIds)
            {
                if (string.IsNullOrWhiteSpace(kb))
                    continue;
                string norm = kb.Trim();
                if (!installedHotfixIds.Contains(norm))
                    missing.Add(norm);
            }
            return missing;
        }

        public static int BoostConfidence(int baseScore, List<string> missingKbIds, string? executablePath)
        {
            int score = baseScore;
            if (!string.IsNullOrWhiteSpace(executablePath))
                score += 5;
            if (missingKbIds.Count > 0)
                score += 10;
            return Math.Min(95, score);
        }
    }
}
