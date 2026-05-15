using System;
using WinScanner.Models;

namespace WinScanner
{
    public static class RiskScoring
    {
        public const string FormulaVersion = "1.0";
        public static (double Score, RiskScoreBreakdown Breakdown) Compute(
            double? cvssScore,
            string? severityLabel,
            bool knownExploited,
            bool cisaKev,
            bool publicExploitAvailable)
        {
            double cvssPart = CvssContribution(cvssScore, severityLabel);
            double cisaPart = cisaKev ? 20d : 0d;
            double exploitedPart = knownExploited ? 15d : 0d;
            double publicExploitPart = publicExploitAvailable ? 10d : 0d;
            double raw = cvssPart + cisaPart + exploitedPart + publicExploitPart;
            double capped = Math.Min(100d, raw);
            var breakdown = new RiskScoreBreakdown
            {
                FormulaVersion = FormulaVersion,
                CvssComponent = Math.Round(cvssPart, 2),
                CisaKevComponent = Math.Round(cisaPart, 2),
                KnownExploitedComponent = Math.Round(exploitedPart, 2),
                PublicExploitComponent = Math.Round(publicExploitPart, 2),
                RawSum = Math.Round(raw, 2),
                CappedScore = Math.Round(capped, 2),
            };
            return (breakdown.CappedScore, breakdown);
        }
        private static double CvssContribution(double? cvssScore, string? severityLabel)
        {
            if (cvssScore is >= 0 and <= 10)
                return cvssScore.Value / 10d * 55d;
            string? s = severityLabel?.Trim().ToUpperInvariant();
            return s switch
            {
                "CRITICAL" => 50d,
                "HIGH" => 40d,
                "MEDIUM" or "MODERATE" => 28d,
                "LOW" => 15d,
                _ => 22d,
            };
        }
    }
}
