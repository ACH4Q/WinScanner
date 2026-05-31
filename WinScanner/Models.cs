using System;
using System.Collections.Generic;

namespace WinScanner.Models
{
    public class InstalledApp
    {
        public string? Name { get; set; }
        public string? Version { get; set; }
        public string? Publisher { get; set; }
        public string? InstallLocation { get; set; }
        public string? ExecutablePath { get; set; }
        public string? UninstallString { get; set; }
        public string? InstallDate { get; set; }
        public string? RegistryPath { get; set; }
        public string? Source { get; set; }
        public int ConfidenceScore { get; set; }
    }

    public class Threat
    {
        public string? Name { get; set; }
        public List<string>? AlternateNames { get; set; }
        public string? Cpe23Uri { get; set; }
        public string? MaxVulnerableVersion { get; set; }
        public string? LatestAvailableVersion { get; set; }
        public List<string>? FixedKbIds { get; set; }
        public string? CVE { get; set; }
        public string? Severity { get; set; }
        public string? Remediation { get; set; }
        public double? CvssScore { get; set; }
        public string? WeaknessDiscoveredDate { get; set; }
        public bool KnownExploited { get; set; }
        public bool PublicExploitAvailable { get; set; }
        public bool CisaKev { get; set; }
        public bool PatchAvailable { get; set; }
        public string? ExploitMaturity { get; set; }
        public bool RansomwareCampaignKnown { get; set; }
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
        public string? ExploitMaturity { get; set; }
        public bool RansomwareCampaignKnown { get; set; }
        public string? RemediationAction { get; set; }
        public string? DetectionMethod { get; set; }
        public int ConfidenceScore { get; set; }
        public string? EvidenceCollected { get; set; }
        public List<string>? MissingKbIds { get; set; }
        public DateTime ScanTimestampUtc { get; set; }
        public double? RiskScore { get; set; }
        public RiskScoreBreakdown? RiskScoreBreakdown { get; set; }
        public bool CisaKevListed { get; set; }
        public string? VersionCompareStatus { get; set; }
    }

    public class RiskScoreBreakdown
    {
        public string? FormulaVersion { get; set; }
        public double CvssComponent { get; set; }
        public double CisaKevComponent { get; set; }
        public double KnownExploitedComponent { get; set; }
        public double PublicExploitComponent { get; set; }
        public double AgeComponent { get; set; }
        public double RawSum { get; set; }
        public double CappedScore { get; set; }
    }

    public class WindowsOsSnapshot
    {
        public string? Caption { get; set; }
        public string? Version { get; set; }
        public string? BuildNumber { get; set; }
        public string? OsArchitecture { get; set; }
        public DateTime? LastBootUtc { get; set; }
    }

    public class InstalledHotfix
    {
        public string? HotFixId { get; set; }
        public string? InstalledOn { get; set; }
        public string? Description { get; set; }
    }

    public class MissingHotfix
    {
        public string? HotFixId { get; set; }
        public string? Reason { get; set; }
    }

    public class OsPatchPosture
    {
        public string? BaselineId { get; set; }
        public string? OsBuildNumber { get; set; }
        public int InstalledHotfixCount { get; set; }
        public int RequiredHotfixCount { get; set; }
        public int MissingHotfixCount { get; set; }
        public List<MissingHotfix> MissingHotfixes { get; set; } = new();
        public string? Note { get; set; }
    }

    public class RunningProcess
    {
        public string? Name { get; set; }
        public int ProcessId { get; set; }
        public string? ExecutablePath { get; set; }
        public string? CommandLine { get; set; }
    }

    public class WindowsService
    {
        public string? Name { get; set; }
        public string? DisplayName { get; set; }
        public string? State { get; set; }
        public string? StartMode { get; set; }
        public string? PathName { get; set; }
    }

    public class AppxPackage
    {
        public string? Name { get; set; }
        public string? PackageFullName { get; set; }
        public string? Version { get; set; }
        public string? Publisher { get; set; }
        public string? InstallLocation { get; set; }
        public string? Source { get; set; }
    }

    public class ScheduledTaskRow
    {
        public string? TaskName { get; set; }
        public string? Status { get; set; }
        public string? NextRunTime { get; set; }
    }

    public class UnsupportedSoftwareItem
    {
        public string? Product { get; set; }
        public string? InstalledVersion { get; set; }
        public string? Status { get; set; }
        public string? RemediationAction { get; set; }
        public string? EvidenceCollected { get; set; }
    }

    public class ExecutiveSummary
    {
        public int TotalFindings { get; set; }
        public int CriticalFindings { get; set; }
        public int HighRiskFindings { get; set; }
        public int ConfigurationDriftFailures { get; set; }
        public int MissingHotfixCount { get; set; }
        public int UnsupportedSoftwareCount { get; set; }
        public string? OverallRisk { get; set; }
        public string? Narrative { get; set; }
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

    public class PatchBaselineEntry
    {
        public string? BaselineId { get; set; }
        public string? OsBuildPrefix { get; set; }
        public List<string>? RequiredHotfixIds { get; set; }
        public string? Description { get; set; }
    }

    public class PatchBaselineFile
    {
        public List<PatchBaselineEntry>? Entries { get; set; }
    }

    public class EolProductRule
    {
        public string? NamePattern { get; set; }
        public string? MaxVersion { get; set; }
        public string? Status { get; set; }
        public string? Remediation { get; set; }
    }
}
