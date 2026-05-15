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
        public double? CvssScore { get; set; }
        public string? WeaknessDiscoveredDate { get; set; }
        public bool KnownExploited { get; set; }
        public bool PublicExploitAvailable { get; set; }
        public bool CisaKev { get; set; }
        public bool PatchAvailable { get; set; }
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
        public double? RiskScore { get; set; }
        public RiskScoreBreakdown? RiskScoreBreakdown { get; set; }
        public bool CisaKevListed { get; set; }
    }

    public class RiskScoreBreakdown
    {
        public string? FormulaVersion { get; set; }
        public double CvssComponent { get; set; }
        public double CisaKevComponent { get; set; }
        public double KnownExploitedComponent { get; set; }
        public double PublicExploitComponent { get; set; }
        public double RawSum { get; set; }
        public double CappedScore { get; set; }
    }

    /// <summary>WMI Win32_OperatingSystem fields (read-only snapshot).</summary>
    public class WindowsOsSnapshot
    {
        public string? Caption { get; set; }
        public string? Version { get; set; }
        public string? BuildNumber { get; set; }
        public string? OsArchitecture { get; set; }
        public DateTime? LastBootUtc { get; set; }
    }

    /// <summary>One installed Windows update from Win32_QuickFixEngineering.</summary>
    public class InstalledHotfix
    {
        public string? HotFixId { get; set; }
        public string? InstalledOn { get; set; }
        public string? Description { get; set; }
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
