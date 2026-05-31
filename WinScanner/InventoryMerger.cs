using System;
using System.Collections.Generic;
using System.Linq;
using WinScanner.Models;

namespace WinScanner
{
    public static class InventoryMerger
    {
        public static List<InstalledApp> MergeRegistryAndAppx(List<InstalledApp> registry, List<AppxPackage> appx)
        {
            var byKey = new Dictionary<string, InstalledApp>(StringComparer.OrdinalIgnoreCase);

            foreach (var app in registry)
            {
                string key = Key(app.Name, app.Publisher);
                if (!byKey.ContainsKey(key))
                    byKey[key] = app;
            }

            foreach (var pkg in appx)
            {
                string key = Key(pkg.Name, pkg.Publisher);
                if (byKey.ContainsKey(key))
                    continue;
                byKey[key] = new InstalledApp
                {
                    Name = pkg.Name,
                    Version = pkg.Version ?? "Unknown",
                    Publisher = pkg.Publisher,
                    InstallLocation = pkg.InstallLocation,
                    Source = pkg.Source ?? "AppX",
                    RegistryPath = pkg.PackageFullName,
                    ConfidenceScore = 55,
                };
            }

            return byKey.Values.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList();
        }

        private static string Key(string? name, string? publisher) =>
            $"{name?.Trim()}|{publisher?.Trim()}";
    }
}
