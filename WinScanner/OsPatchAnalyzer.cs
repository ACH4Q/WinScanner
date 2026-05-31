using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using WinScanner.Models;

namespace WinScanner
{
    public static class OsPatchAnalyzer
    {
        public static OsPatchPosture Analyze(
            string? osBuildNumber,
            List<InstalledHotfix> installed,
            string? baselinePath = null)
        {
            var posture = new OsPatchPosture
            {
                OsBuildNumber = osBuildNumber,
                InstalledHotfixCount = installed.Count,
                MissingHotfixes = new List<MissingHotfix>(),
            };

            PatchBaselineFile? baseline = LoadBaseline(baselinePath);
            if (baseline?.Entries == null || baseline.Entries.Count == 0 || string.IsNullOrWhiteSpace(osBuildNumber))
            {
                posture.Note = "No patch baseline matched; ship data/patch-baseline.json and refresh from MSRC for missing-KB detection.";
                return posture;
            }

            PatchBaselineEntry? entry = baseline.Entries
                .Where(e => !string.IsNullOrWhiteSpace(e.OsBuildPrefix) &&
                            osBuildNumber.StartsWith(e.OsBuildPrefix!, StringComparison.Ordinal))
                .OrderByDescending(e => e.OsBuildPrefix!.Length)
                .FirstOrDefault();

            if (entry?.RequiredHotfixIds == null || entry.RequiredHotfixIds.Count == 0)
            {
                posture.Note = $"No baseline entry for build {osBuildNumber}.";
                return posture;
            }

            var installedIds = new HashSet<string>(
                installed.Select(h => h.HotFixId ?? "").Where(id => !string.IsNullOrEmpty(id)),
                StringComparer.OrdinalIgnoreCase);

            posture.BaselineId = entry.BaselineId ?? entry.OsBuildPrefix;
            posture.RequiredHotfixCount = entry.RequiredHotfixIds.Count;

            foreach (string required in entry.RequiredHotfixIds)
            {
                if (string.IsNullOrWhiteSpace(required))
                    continue;
                if (!installedIds.Contains(required.Trim()))
                {
                    posture.MissingHotfixes.Add(new MissingHotfix
                    {
                        HotFixId = required.Trim(),
                        Reason = "Not present in Win32_QuickFixEngineering inventory",
                    });
                }
            }

            posture.MissingHotfixCount = posture.MissingHotfixes.Count;
            posture.Note = entry.Description;
            return posture;
        }

        private static PatchBaselineFile? LoadBaseline(string? path)
        {
            string resolved = ResolveBaselinePath(path);
            if (!File.Exists(resolved))
                return null;
            try
            {
                string json = File.ReadAllText(resolved);
                return JsonSerializer.Deserialize<PatchBaselineFile>(json, new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true,
                });
            }
            catch
            {
                return null;
            }
        }

        private static string ResolveBaselinePath(string? path)
        {
            if (!string.IsNullOrWhiteSpace(path))
                return path;
            string besideExe = Path.Combine(AppContext.BaseDirectory, "patch-baseline.json");
            if (File.Exists(besideExe))
                return besideExe;
            return Path.Combine(Directory.GetCurrentDirectory(), "data", "patch-baseline.json");
        }
    }
}
