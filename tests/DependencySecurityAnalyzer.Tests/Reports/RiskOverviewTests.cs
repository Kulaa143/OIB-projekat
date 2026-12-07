using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services.Risk;
using Microsoft.Extensions.Options;

namespace DependencySecurityAnalyzer.Tests.Reports;

/// <summary>
/// Redesign (dashboard): RiskOverview only counts existing findings. It must use the Phase 4 rules
/// (CVSS category, CVSS × exposure factor, depth), leave rejected findings out and never invent a score.
/// </summary>
public class RiskOverviewTests
{
    private const string Critical98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"; // 9.8
    private const string Medium53 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N";  // 5.3

    private static readonly RiskScoringService Risk = new(Options.Create(new RiskScoringOptions()));

    private static AnalysisHistoryRow Run(ScanState state = ScanState.Completed, bool hasDependencyData = true, int id = 1) => new()
    {
        RunId = id,
        ProjectName = "demo",
        HasDependencyData = hasDependencyData,
        ScanState = state,
        Checks = new CheckStatusCounts(0, 0, 0, 0, 0, 0)
    };

    private static FindingReportRow Row(int componentId, int? depth, string? vector,
        VerificationStatus verification = VerificationStatus.Unverified, bool hasDependencyData = true)
    {
        var component = new Component { Id = componentId, BomRef = "c" + componentId, Name = "lib" + componentId, Version = "1.0.0", Depth = depth };
        return new FindingReportRow
        {
            Finding = new Finding { VerificationStatus = verification },
            Component = component,
            Vulnerability = new Vulnerability { OsvId = "GHSA-" + componentId, CvssVector = vector },
            Risk = Risk.Assess(vector, component, hasDependencyData),
            ConfirmedByLatestCheck = true
        };
    }

    // Phase 6: a finding for a specific OSV record (with optional CVE aliases) on a specific component.
    private static FindingReportRow RecordRow(int componentId, string name, int? depth, string osvId, string? vector,
        string[]? cves = null, VerificationStatus verification = VerificationStatus.Unverified)
    {
        var component = new Component { Id = componentId, BomRef = "c" + componentId, Name = name, Version = "1.0.0", Depth = depth };
        return new FindingReportRow
        {
            Finding = new Finding { VerificationStatus = verification },
            Component = component,
            Vulnerability = new Vulnerability { OsvId = osvId, CvssVector = vector, Aliases = (cves ?? Array.Empty<string>()).ToList() },
            Risk = Risk.Assess(vector, component, hasDependencyData: true),
            ConfirmedByLatestCheck = true
        };
    }

    private static int Count(IReadOnlyList<BucketCount> distribution, SeverityBucket bucket) =>
        distribution.Single(c => c.Bucket == bucket).Count;

    private static int Cell(RiskOverview overview, DepthGroup group, SeverityBucket bucket) =>
        overview.DepthMatrix.Single(r => r.Group == group).Cells.Single(c => c.Bucket == bucket).Count;

    [Fact]
    public void CvssSeverity_And_EstimatedRisk_AreCountedSeparately()
    {
        // A critical CVSS deep in the graph is "Critical" by CVSS but only "Medium" by estimated risk (9.8 × 0.70 = 6.9).
        var overview = RiskOverview.From(Run(), new[] { Row(1, 3, Critical98) });

        Assert.Equal(1, Count(overview.CvssDistribution, SeverityBucket.Critical));
        Assert.Equal(1, Count(overview.RiskDistribution, SeverityBucket.Medium));
        Assert.Equal(0, Count(overview.RiskDistribution, SeverityBucket.Critical));
    }

    [Fact]
    public void DirectDependency_KeepsTheCvssCategory()
    {
        var overview = RiskOverview.From(Run(), new[] { Row(1, 1, Critical98), Row(2, 2, Medium53) });

        Assert.Equal(1, Count(overview.RiskDistribution, SeverityBucket.Critical)); // 9.8 × 1.00
        Assert.Equal(1, Count(overview.RiskDistribution, SeverityBucket.Medium));   // 5.3 × 0.85 = 4.5
        Assert.Equal(1, Cell(overview, DepthGroup.Direct, SeverityBucket.Critical));
        Assert.Equal(1, Cell(overview, DepthGroup.Depth2, SeverityBucket.Medium));
    }

    [Fact]
    public void MissingCvss_IsNoScore_NeverAnInventedNumber()
    {
        var overview = RiskOverview.From(Run(), new[] { Row(1, 1, vector: null) });

        Assert.Equal(1, Count(overview.CvssDistribution, SeverityBucket.NoScore));
        Assert.Equal(1, Count(overview.RiskDistribution, SeverityBucket.NoScore));
        Assert.All(new[] { SeverityBucket.Critical, SeverityBucket.High, SeverityBucket.Medium, SeverityBucket.Low, SeverityBucket.None },
            b => Assert.Equal(0, Count(overview.RiskDistribution, b)));
    }

    [Fact]
    public void UnknownDepth_KeepsCvss_ButHasNoRisk()
    {
        var overview = RiskOverview.From(Run(), new[] { Row(1, depth: null, Critical98) });

        Assert.Equal(1, Count(overview.CvssDistribution, SeverityBucket.Critical));
        Assert.Equal(1, Count(overview.RiskDistribution, SeverityBucket.NoScore));
        Assert.Equal(1, Cell(overview, DepthGroup.Unknown, SeverityBucket.Critical));
        Assert.False(overview.HasDepthData);
    }

    [Fact]
    public void WithoutDependencyData_EveryFindingHasUnknownDepth()
    {
        var overview = RiskOverview.From(Run(hasDependencyData: false),
            new[] { Row(1, 1, Critical98, hasDependencyData: false), Row(2, 2, Medium53, hasDependencyData: false) });

        Assert.Equal(2, overview.DepthMatrix.Single(r => r.Group == DepthGroup.Unknown).Total);
        Assert.False(overview.HasDepthData);
        Assert.Equal(2, Count(overview.RiskDistribution, SeverityBucket.NoScore));
    }

    [Fact]
    public void RejectedFindings_AreLeftOut_AndCountedSeparately()
    {
        var overview = RiskOverview.From(Run(), new[]
        {
            Row(1, 1, Critical98, VerificationStatus.Rejected),
            Row(2, 1, Medium53, VerificationStatus.Verified),
            Row(2, 1, Critical98)
        });

        Assert.Equal(2, overview.ActiveFindingCount);
        Assert.Equal(1, overview.RejectedFindingCount);
        Assert.Equal(1, overview.AffectedComponentCount); // component 1 has only a rejected finding
        Assert.Equal(1, overview.UnverifiedFindingCount);
        Assert.Equal(2, overview.CvssDistribution.Sum(c => c.Count));
        Assert.Equal(2, overview.DepthMatrix.Sum(r => r.Total));
    }

    [Fact]
    public void NoFindings_GivesEmptyDistributions()
    {
        var overview = RiskOverview.From(Run(), Array.Empty<FindingReportRow>());

        Assert.Equal(0, overview.ActiveFindingCount);
        Assert.All(overview.CvssDistribution, c => Assert.Equal(0, c.Count));
        Assert.False(overview.HasDepthData);
    }

    [Theory]
    [InlineData(null, SeverityBucket.NoScore)]
    [InlineData(0.0, SeverityBucket.None)]
    [InlineData(0.1, SeverityBucket.Low)]
    [InlineData(4.0, SeverityBucket.Medium)]
    [InlineData(7.0, SeverityBucket.High)]
    [InlineData(9.0, SeverityBucket.Critical)]
    public void ToBucket_UsesTheRiskCategoryBoundaries(double? score, SeverityBucket expected)
    {
        Assert.Equal(expected, RiskOverview.ToBucket(score));
    }

    [Theory]
    [InlineData(1, DepthGroup.Direct)]
    [InlineData(2, DepthGroup.Depth2)]
    [InlineData(3, DepthGroup.Depth3Plus)]
    [InlineData(7, DepthGroup.Depth3Plus)]
    [InlineData(null, DepthGroup.Unknown)]
    [InlineData(0, DepthGroup.Unknown)] // the root is not a dependency
    public void ToDepthGroup_MapsDepths(int? depth, DepthGroup expected)
    {
        Assert.Equal(expected, RiskOverview.ToDepthGroup(depth));
    }

    // ----- Phase 6: "components with the most vulnerabilities" chart -----

    [Fact]
    public void TopComponents_CountsTwoOsvRecordsOfTheSameCveOnce()
    {
        // GHSA and PYSEC describe the same CVE: one vulnerability, two findings (records are kept separately).
        var overview = RiskOverview.From(Run(), new[]
        {
            RecordRow(1, "jinja2", 1, "GHSA-aaaa", Medium53, new[] { "CVE-2024-10001" }),
            RecordRow(1, "jinja2", 1, "PYSEC-2024-1", Medium53, new[] { "CVE-2024-10001" }),
            RecordRow(1, "jinja2", 1, "GHSA-bbbb", Critical98, new[] { "CVE-2024-10002" })
        });

        var top = Assert.Single(overview.TopComponents);
        Assert.Equal(2, top.VulnerabilityCount);
        Assert.Equal(3, top.FindingCount);
        Assert.Equal(SeverityBucket.Critical, top.MaxRisk);
    }

    [Fact]
    public void TopComponents_LeavesRejectedFindingsOut()
    {
        var overview = RiskOverview.From(Run(), new[]
        {
            RecordRow(1, "only-rejected", 1, "GHSA-1", Critical98, verification: VerificationStatus.Rejected),
            RecordRow(2, "lodash", 1, "GHSA-2", Medium53, verification: VerificationStatus.Verified),
            RecordRow(2, "lodash", 1, "GHSA-3", Critical98, verification: VerificationStatus.Rejected)
        });

        var top = Assert.Single(overview.TopComponents);
        Assert.Equal("lodash", top.Name);
        Assert.Equal(1, top.VulnerabilityCount);
        Assert.Equal(SeverityBucket.Medium, top.MaxRisk); // the rejected critical finding does not raise the risk
    }

    [Fact]
    public void TopComponents_WithoutAnyRiskScore_IsNoScore_NotLow()
    {
        var overview = RiskOverview.From(Run(), new[]
        {
            RecordRow(1, "unscored", 1, "GHSA-1", vector: null),
            RecordRow(2, "unknown-depth", depth: null, "GHSA-2", Critical98)
        });

        Assert.All(overview.TopComponents, c => Assert.Equal(SeverityBucket.NoScore, c.MaxRisk));
    }

    [Fact]
    public void TopComponents_OrderedByCount_ThenRisk_ThenName_AndLimited()
    {
        var rows = new List<FindingReportRow>();
        for (var i = 1; i <= 12; i++)
        {
            rows.Add(RecordRow(i, "pkg" + i.ToString("00"), 1, "GHSA-" + i, Medium53));
        }
        rows.Add(RecordRow(5, "pkg05", 1, "GHSA-extra", Medium53));        // pkg05: 2 vulnerabilities
        rows.Add(RecordRow(9, "pkg09", 1, "GHSA-crit", Critical98));        // pkg09: 2 vulnerabilities, critical

        var top = RiskOverview.From(Run(), rows).TopComponents;

        Assert.Equal(RiskOverview.TopComponentLimit, top.Count);
        Assert.Equal(new[] { "pkg09", "pkg05", "pkg01", "pkg02" }, top.Take(4).Select(c => c.Name));
    }

    [Fact]
    public void TopComponents_IsEmpty_WhenThereAreNoActiveFindings()
    {
        var overview = RiskOverview.From(Run(), new[] { RecordRow(1, "a", 1, "GHSA-1", Critical98, verification: VerificationStatus.Rejected) });

        Assert.Empty(overview.TopComponents);
    }

    [Fact]
    public void Distributions_CountEveryFindingOnce()
    {
        // Each chart counts the same active findings: totals must agree, nothing is counted twice.
        var overview = RiskOverview.From(Run(), new[]
        {
            RecordRow(1, "a", 1, "GHSA-1", Critical98, new[] { "CVE-2024-20001" }),
            RecordRow(1, "a", 1, "PYSEC-1", Critical98, new[] { "CVE-2024-20001" }),
            RecordRow(2, "b", 2, "GHSA-2", Medium53),
            RecordRow(3, "c", null, "GHSA-3", vector: null)
        });

        Assert.Equal(4, overview.ActiveFindingCount);
        Assert.Equal(4, overview.RiskDistribution.Sum(c => c.Count));
        Assert.Equal(4, overview.CvssDistribution.Sum(c => c.Count));
        Assert.Equal(4, overview.DepthMatrix.Sum(r => r.Total));
        Assert.Equal(4, overview.TopComponents.Sum(c => c.FindingCount));
    }

    [Fact]
    public void PickRun_SkipsImportsWithoutAUsableCheck()
    {
        var rows = new[]
        {
            Run(ScanState.NotScanned, id: 5),
            Run(ScanState.Failed, id: 4),
            Run(ScanState.NothingQueryable, id: 3),
            Run(ScanState.Incomplete, id: 2),
            Run(ScanState.Completed, id: 1)
        };

        Assert.Equal(2, RiskOverview.PickRun(rows)!.RunId);
    }

    [Fact]
    public void PickRun_ReturnsNull_WhenNoImportWasChecked()
    {
        Assert.Null(RiskOverview.PickRun(new[] { Run(ScanState.NotScanned), Run(ScanState.Failed) }));
        Assert.Null(RiskOverview.PickRun(Array.Empty<AnalysisHistoryRow>()));
    }
}
