using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services;

namespace DependencySecurityAnalyzer.Tests.Services;

public class DashboardServiceTests
{
    [Fact]
    public async Task EmptyDatabase_ReturnsZeros()
    {
        using var database = new TestDatabase();
        using var db = database.CreateContext();
        var service = new DashboardService(db);

        var summary = await service.GetSummaryAsync();

        Assert.Equal(0, summary.ProjectCount);
        Assert.Equal(0, summary.AnalysisRunCount);
        Assert.Equal(0, summary.ComponentCount);
        Assert.Equal(0, summary.VulnerabilityCount);
        Assert.Equal(0, summary.FindingCount);
        Assert.Equal(0, summary.UnverifiedFindingCount);
        Assert.Empty(summary.RecentAnalyses);
    }

    [Fact]
    public async Task Counts_MatchDatabase_AndRootIsNotCountedAsComponent()
    {
        using var database = new TestDatabase();
        using (var db = database.CreateContext())
        {
            var vulnerability = new Vulnerability { OsvId = "TEST-0001" };
            var a = new Component { BomRef = "a", Name = "a" };
            var b = new Component { BomRef = "b", Name = "b" };
            a.Findings.Add(new Finding { Vulnerability = vulnerability });
            b.Findings.Add(new Finding { Vulnerability = vulnerability, VerificationStatus = VerificationStatus.Verified });

            db.Projects.Add(new Project
            {
                Name = "P",
                AnalysisRuns =
                {
                    new AnalysisRun
                    {
                        Components = { new Component { BomRef = "root", Name = "root", IsRoot = true }, a, b }
                    }
                }
            });
            db.SaveChanges();
        }

        using var readDb = database.CreateContext();
        var summary = await new DashboardService(readDb).GetSummaryAsync();

        Assert.Equal(1, summary.ProjectCount);
        Assert.Equal(1, summary.AnalysisRunCount);
        Assert.Equal(2, summary.ComponentCount);
        Assert.Equal(1, summary.VulnerabilityCount);
        Assert.Equal(2, summary.FindingCount);
        Assert.Equal(1, summary.UnverifiedFindingCount);
        Assert.Equal(2, Assert.Single(summary.RecentAnalyses).ComponentCount); // root excluded here too
    }

    [Fact]
    public async Task RecentAnalyses_AreNewestFirst_AndLimited()
    {
        using var database = new TestDatabase();
        using (var db = database.CreateContext())
        {
            var project = new Project { Name = "P" };
            for (var i = 1; i <= 4; i++)
            {
                project.AnalysisRuns.Add(new AnalysisRun
                {
                    SbomFileName = $"sbom-{i}.json",
                    StartedAt = new DateTime(2026, 12, i, 0, 0, 0, DateTimeKind.Utc)
                });
            }
            db.Projects.Add(project);
            db.SaveChanges();
        }

        using var readDb = database.CreateContext();
        var summary = await new DashboardService(readDb).GetSummaryAsync(recentCount: 2);

        Assert.Equal(2, summary.RecentAnalyses.Count);
        Assert.Equal("sbom-4.json", summary.RecentAnalyses[0].SbomFileName);
        Assert.Equal("sbom-3.json", summary.RecentAnalyses[1].SbomFileName);
        Assert.Equal("P", summary.RecentAnalyses[0].ProjectName);
    }

    [Fact]
    public async Task NegativeRecentCount_Throws()
    {
        using var database = new TestDatabase();
        using var db = database.CreateContext();

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
            () => new DashboardService(db).GetSummaryAsync(recentCount: -1));
    }
}
