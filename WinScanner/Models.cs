using System;

namespace WinScanner.Models
{
    public class InstalledApp
    {
        public string? Name { get; set; }
        public string? Version { get; set; }
        public string? Publisher { get; set; }
        public string? InstallLocation { get; set; }
        public string? UninstallString { get; set; }
        public string? InstallDate { get; set; }
        public string? RegistryPath { get; set; }
    }

    public class Threat
    {
        public string? Name { get; set; }
        public string? MaxVulnerableVersion { get; set; }
        public string? CVE { get; set; }
        public string? Severity { get; set; }
        public string? Remediation { get; set; }
    }

    public class Finding
    {
        public string? Vendor { get; set; }
        public string? Product { get; set; }
        public string? InstalledVersion { get; set; }
        public string? VulnerableVersion { get; set; }
        public string? LatestAvailableVersion { get; set; }
        public string? CveId { get; set; }
        public DateTime? WeaknessDiscoveredDate { get; set; }
        public double? CvssScore { get; set; }
        public string? CvssRating { get; set; }
        public bool KnownExploited { get; set; }
        public bool PublicExploitAvailable { get; set; }
        public bool PatchAvailable { get; set; }
        public string? RemediationAction { get; set; }
        public string? DetectionMethod { get; set; }
        public int ConfidenceScore { get; set; }
        public string? EvidenceCollected { get; set; }
        public DateTime ScanTimestampUtc { get; set; }
    }

    public class ConfigurationDriftCheck
    {
        public string? CheckId { get; set; }
        public string? Title { get; set; }
        public string? Severity { get; set; }
        public string? Status { get; set; }
        public string? DetectionMethod { get; set; }
        public string? EvidenceCollected { get; set; }
        public string? RemediationAction { get; set; }
        public DateTime ScanTimestampUtc { get; set; }
    }
}
