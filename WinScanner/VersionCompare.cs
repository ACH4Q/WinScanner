using System;
using System.Text.RegularExpressions;

namespace WinScanner
{
    public readonly struct VersionCompareResult
    {
        public VersionCompareResult(string status, bool emitFinding, int confidenceScore)
        {
            Status = status;
            EmitFinding = emitFinding;
            ConfidenceScore = confidenceScore;
        }

        public string Status { get; }
        public bool EmitFinding { get; }
        public int ConfidenceScore { get; }
    }

    public static class VersionCompare
    {
        public const string ComparedOk = "ComparedOk";
        public const string SuppressedAboveBound = "SuppressedAboveBound";
        public const string SkippedNotComparable = "SkippedNotComparable";
        public const string NoThreatBound = "NoThreatBound";

        private static readonly Regex LeadingNumeric = new(
            @"^(?<v>\d+(?:\.\d+)*)",
            RegexOptions.Compiled | RegexOptions.CultureInvariant);

        public static VersionCompareResult Evaluate(string? installedVersion, string? maxVulnerableVersion)
        {
            if (string.IsNullOrWhiteSpace(maxVulnerableVersion))
                return new VersionCompareResult(NoThreatBound, emitFinding: true, confidenceScore: 50);

            if (!TryParseVersion(installedVersion, out Version? installed) ||
                !TryParseVersion(maxVulnerableVersion, out Version? maxBound))
            {
                return new VersionCompareResult(SkippedNotComparable, emitFinding: true, confidenceScore: 50);
            }

            int cmp = installed!.CompareTo(maxBound!);
            if (cmp > 0)
                return new VersionCompareResult(SuppressedAboveBound, emitFinding: false, confidenceScore: 70);

            return new VersionCompareResult(ComparedOk, emitFinding: true, confidenceScore: 70);
        }

        internal static bool TryParseVersion(string? raw, out Version? version)
        {
            version = null;
            if (string.IsNullOrWhiteSpace(raw))
                return false;

            string trimmed = raw.Trim();
            if (Version.TryParse(trimmed, out Version? direct))
            {
                version = Normalize(direct);
                return true;
            }

            Match m = LeadingNumeric.Match(trimmed);
            if (!m.Success)
                return false;

            if (!Version.TryParse(m.Groups["v"].Value, out Version? prefix))
                return false;

            version = Normalize(prefix);
            return true;
        }

        private static Version Normalize(Version v)
        {
            if (v.Revision >= 0)
                return v;
            return new Version(v.Major, v.Minor, v.Build >= 0 ? v.Build : 0, 0);
        }
    }
}
