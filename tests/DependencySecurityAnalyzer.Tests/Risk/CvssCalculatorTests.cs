using DependencySecurityAnalyzer.Web.Services.Risk;

namespace DependencySecurityAnalyzer.Tests.Risk;

/// <summary>
/// Phase 4: CVSS base score calculated from the vector.
/// Expected scores are the published base scores of well-known vectors (NVD / FIRST calculators),
/// e.g. 9.8 for the most common "network, no privileges, full impact" vector.
/// </summary>
public class CvssCalculatorTests
{
    [Theory]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0)] // e.g. Log4Shell
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1)]  // typical reflected XSS
    [InlineData("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8)]
    [InlineData("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2)]  // lodash CVE-2021-23337
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 4.3)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3)]
    [InlineData("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 8.8)]  // scope changed: PR:L = 0.68
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9)]
    [InlineData("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6)]  // lowest non-zero factors
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0)]  // no impact => 0.0
    public void V31_Vectors_GiveOfficialBaseScore(string vector, double expected)
    {
        var result = CvssCalculator.Calculate(vector);

        Assert.Equal(expected, result.Score);
        Assert.Equal("3.1", result.Version);
        Assert.Null(result.Problem);
    }

    [Theory]
    [InlineData("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5)] // Heartbleed CVE-2014-0160
    [InlineData("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)]
    [InlineData("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1)]
    public void V30_Vectors_GiveOfficialBaseScore(string vector, double expected)
    {
        var result = CvssCalculator.Calculate(vector);

        Assert.Equal(expected, result.Score);
        Assert.Equal("3.0", result.Version);
    }

    [Theory]
    [InlineData("AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5)]
    [InlineData("AV:N/AC:L/Au:N/C:P/I:N/A:N", 5.0)]   // Heartbleed (v2)
    [InlineData("AV:N/AC:M/Au:N/C:C/I:C/A:C", 9.3)]   // Log4Shell (v2)
    [InlineData("AV:N/AC:L/Au:N/C:C/I:C/A:C", 10.0)]
    [InlineData("AV:N/AC:M/Au:N/C:N/I:P/A:N", 4.3)]   // typical XSS (v2)
    [InlineData("AV:L/AC:L/Au:N/C:C/I:C/A:C", 7.2)]
    [InlineData("AV:N/AC:L/Au:N/C:N/I:N/A:N", 0.0)]
    [InlineData("(AV:N/AC:L/Au:N/C:P/I:P/A:P)", 7.5)] // NVD sometimes wraps v2 vectors in parentheses
    public void V2_Vectors_GiveOfficialBaseScore(string vector, double expected)
    {
        var result = CvssCalculator.Calculate(vector);

        Assert.Equal(expected, result.Score);
        Assert.Equal("2.0", result.Version);
    }

    [Theory]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:R/CR:H/MAV:L", 9.8)]
    [InlineData("AV:N/AC:L/Au:N/C:P/I:P/A:P/E:F/RL:OF/RC:C", 7.5)]
    public void TemporalAndEnvironmentalMetrics_AreAcceptedButIgnored(string vector, double expectedBase)
    {
        Assert.Equal(expectedBase, CvssCalculator.Calculate(vector).Score);
    }

    [Fact]
    public void V4Vector_HasNoScore_ButVersionIsReported()
    {
        var result = CvssCalculator.Calculate("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N");

        Assert.Null(result.Score);
        Assert.Equal("4.0", result.Version);
        Assert.Contains("v4", result.Problem);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not a vector")]
    [InlineData("CVSS:3.1/AV:N")]                                                // base metrics missing
    [InlineData("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")]                 // invalid value
    [InlineData("CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")]            // repeated metric
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/FOO:1")]           // unknown metric
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/")]                // empty part
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H")]                 // invalid scope
    [InlineData("cvss:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")]                 // prefix is case-sensitive
    [InlineData("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P")]                          // not a real prefix
    [InlineData("AV:N/AC:L/Au:N/C:P/I:P")]                                       // v2 metric missing
    [InlineData("AV:N/AC:L/Au:X/C:P/I:P/A:P")]                                   // v2 invalid value
    public void InvalidOrMissingVector_HasNoScore(string? vector)
    {
        var result = CvssCalculator.Calculate(vector);

        Assert.Null(result.Score);
        Assert.False(result.HasScore);
        Assert.False(string.IsNullOrWhiteSpace(result.Problem));
    }

    [Fact]
    public void RoundUp_V31_IgnoresFloatingPointNoise_ButV30_DoesNot()
    {
        // The reason CVSS 3.1 changed the rounding function (specification, Appendix A).
        Assert.Equal(4.0, CvssCalculator.RoundUpV31(4.000000000000001));
        Assert.Equal(4.1, CvssCalculator.RoundUpV30(4.000000000000001));

        Assert.Equal(4.1, CvssCalculator.RoundUpV31(4.02));
        Assert.Equal(4.0, CvssCalculator.RoundUpV31(4.00));
    }
}
