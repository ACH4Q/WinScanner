using WinScanner;
using WinScanner.Models;
using Xunit;

namespace WinScanner.Tests;

public class ThreatMatcherTests
{
    [Fact]
    public void Matches_alternate_name()
    {
        var app = new InstalledApp { Name = "Google Chrome 124" };
        var threat = new Threat { Name = "NotInTitle", AlternateNames = new List<string> { "Chrome" } };
        Assert.True(ThreatMatcher.MatchesProduct(app, threat));
    }

    [Fact]
    public void Matches_cpe_product_token()
    {
        var app = new InstalledApp { Name = "winrar 6.20" };
        var threat = new Threat
        {
            Name = "zzz",
            Cpe23Uri = "cpe:2.3:a:rarlab:winrar:6.20:*:*:*:*:*:*:*",
        };
        Assert.True(ThreatMatcher.MatchesProduct(app, threat));
    }
}
