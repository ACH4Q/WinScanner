using WinScanner;
using Xunit;

namespace WinScanner.Tests;

public class VersionCompareTests
{
    [Fact]
    public void Suppresses_when_installed_above_max()
    {
        var r = VersionCompare.Evaluate("6.23.0", "6.22");
        Assert.Equal(VersionCompare.SuppressedAboveBound, r.Status);
        Assert.False(r.EmitFinding);
    }

    [Fact]
    public void Emits_when_installed_at_or_below_max()
    {
        var r = VersionCompare.Evaluate("6.22.0", "6.22");
        Assert.Equal(VersionCompare.ComparedOk, r.Status);
        Assert.True(r.EmitFinding);
    }

    [Fact]
    public void Parses_prefix_from_display_version()
    {
        var r = VersionCompare.Evaluate("6.20.0 (64-bit)", "6.22");
        Assert.Equal(VersionCompare.ComparedOk, r.Status);
        Assert.True(r.EmitFinding);
    }
}
