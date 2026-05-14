using System;

namespace WinScanner.Models
{
    public class InstalledApp
    {
        public string Name
        {
            get;
            set;
        }
        public string Version
        {
            get;
            set;
        }
        public string InstallLocation
        {
            get;
            set;
        }
    }
    public class Threat
    {
        public string Name
        {
            get;
            set;
        }
        public string MaxVulnerableVersion
        {
            get;
            set;
        }
        public string CVE
        {
            get;
            set;
        }
        public string Severity
        {
            get;
            set;
        }
        public string Remediation
        {
            get;
            set;
        }
    }
    public class Finding
    {
        public string Vendor
        {
            get;
            set;
        }
        public string Product
        {
            get; 
            set;
        }
        public string InstalledVersion
        {
            get;
            set;
        }
        public string VulnerableVersion
        {
            get;
            set;
        }
        public string LatestAvailableVersion
        {
            get;
            set;
        }
        public string CVE_ID
        {
            get;
            set;
        }
        public DateTime? WeaknessDiscoveredDate
        {
            get;
            set;
        }
        public double? CVSS_Score
        {
            get;
            set;
        }
        public string CVSS_Rating
        {
            get;
            set;
        }
        public bool KnownExploitedStatus
        {
            get;
            set;
        }
        public bool PublicExploitAvailability
        {
            get;
            set;
        }
        public bool PatchAvailability
        {
            get;
            set;
        }
        public string RemediationAction
        {
            get;
            set;
        }
        public string DetectionMethod
        {
            get;
            set;
        }
        public int ConfidenceScore
        {
            get;
            set;
        } 
        public string EvidenceCollected
        {
            get;
            set;
        }
        public DateTime ScanTimestamp
        {
            get;
            set;
        }

    }
}