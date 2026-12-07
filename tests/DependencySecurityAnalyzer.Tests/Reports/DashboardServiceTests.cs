using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services;

namespace DependencySecurityAnalyzer.Tests.Reports;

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
    }
}
