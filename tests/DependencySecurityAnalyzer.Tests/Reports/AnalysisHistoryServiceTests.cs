using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services.History;
using Microsoft.EntityFrameworkCore;

namespace DependencySecurityAnalyzer.Tests.Reports;

/// <summary>Phase 5A: the "Istorija analiza" page (counts, OSV check state, older imports, read-only).</summary>
public class AnalysisHistoryServiceTests
{
    private static readonly DateTime Scanned = new(2026, 12, 6, 12, 0, 0, DateTimeKind.Utc);

    // ----- DetermineScanState (pure) -----

    [Theory]
    // notChecked, noKnown, found, failed, notQueryable, incomplete
    [InlineData(false, 5, 0, 0, 0, 0, 0, ScanState.NotScanned)]     // only imported (also every import before Day 4)
    [InlineData(false, 0, 0, 0, 0, 0, 0, ScanState.NotScanned)]     // empty SBOM, never checked
    [InlineData(false, 3, 2, 0, 0, 0, 0, ScanState.Incomplete)]     // interrupted: results without a completion time
    [InlineData(true, 0, 3, 2, 0, 1, 0, ScanState.Completed)]       // not queryable components do not make it incomplete
    [InlineData(true, 0, 0, 0, 4, 0, 0, ScanState.Failed)]          // every queried component failed
    [InlineData(true, 0, 0, 0, 4, 2, 0, ScanState.Failed)]
    [InlineData(true, 0, 3, 0, 1, 0, 0, ScanState.Incomplete)]      // some failed, some answered
    [InlineData(true, 0, 3, 1, 0, 0, 1, ScanState.Incomplete)]      // OSV result pages over the limit
    [InlineData(true, 0, 0, 0, 0, 0, 2, ScanState.Incomplete)]
    [InlineData(true, 2, 3, 0, 0, 0, 0, ScanState.Incomplete)]      // components added... still not checked
    [InlineData(true, 0, 0, 0, 0, 3, 0, ScanState.NothingQueryable)] // e.g. only OS packages
    public void DetermineScanState_Rules(bool scanned, int notChecked, int noKnown, int found, int failed, int notQueryable, int incomplete,
        ScanState expected)
    {
        var counts = new CheckStatusCounts(notChecked, noKnown, found, failed, notQueryable, incomplete);
        Assert.Equal(expected, AnalysisHistoryService.DetermineScanState(scanned ? Scanned : null, counts));
    }

    // ----- GetAsync (real SQLite in memory) -----

    private sealed record Seed(int OldRunId, int ScannedRunId, int FailedRunId, int OtherProjectId);

    private static async Task<Seed> SeedAsync(TestDatabase database)
    {
        await using var db = database.CreateContext();
        var project = new Project { Name = "Shop" };

        // Import made "before Day 3/4": no dependency data, never checked.
        var old = new AnalysisRun
        {
            Project = project, Status = AnalysisStatus.Imported, HasDependencyData = false, SbomFileName = "old.json",
            StartedAt = new DateTime(2026, 12, 1, 8, 0, 0, DateTimeKind.Utc)
        };
        old.Components.Add(new Component { BomRef = "a", Name = "a" });
        old.Components.Add(new Component { BomRef = "b", Name = "b" });

        // Scanned import: root -> lib -> sub; lib has two OSV records, sub shares one of them.
        var shared = new Vulnerability { OsvId = "GHSA-1" };
        var other = new Vulnerability { OsvId = "PYSEC-1" };
        var scanned = new AnalysisRun
        {
            Project = project, Status = AnalysisStatus.Imported, HasDependencyData = true, SbomFileName = "new.json", SbomSpecVersion = "1.6",
            StartedAt = new DateTime(2026, 12, 5, 8, 0, 0, DateTimeKind.Utc), VulnerabilityScanCompletedAt = Scanned
        };
        var root = new Component { BomRef = "root", Name = "app", IsRoot = true };
        var lib = new Component { BomRef = "lib", Name = "lib", VulnerabilityCheckStatus = VulnerabilityCheckStatus.VulnerabilitiesFound };
        var sub = new Component { BomRef = "sub", Name = "sub", VulnerabilityCheckStatus = VulnerabilityCheckStatus.VulnerabilitiesFound };
        var os = new Component { BomRef = "os", Name = "openssl", VulnerabilityCheckStatus = VulnerabilityCheckStatus.NotQueryable };
        scanned.Components.AddRange(new[] { root, lib, sub, os });
        root.DependsOn.Add(new Dependency { ChildComponent = lib });
        lib.DependsOn.Add(new Dependency { ChildComponent = sub });
        lib.Findings.Add(new Finding { Vulnerability = shared });
        lib.Findings.Add(new Finding { Vulnerability = other });
        sub.Findings.Add(new Finding { Vulnerability = shared });

        // Another project: the check failed for every component.
        var failedProject = new Project { Name = "Api" };
        var failed = new AnalysisRun
        {
            Project = failedProject, Status = AnalysisStatus.Imported, HasDependencyData = true,
            StartedAt = new DateTime(2026, 12, 6, 8, 0, 0, DateTimeKind.Utc), VulnerabilityScanCompletedAt = Scanned
        };
        failed.Components.Add(new Component { BomRef = "x", Name = "x", VulnerabilityCheckStatus = VulnerabilityCheckStatus.Failed });

        db.AnalysisRuns.AddRange(old, scanned, failed);
        await db.SaveChangesAsync();
        return new Seed(old.Id, scanned.Id, failed.Id, failedProject.Id);
    }

    [Fact]
    public async Task GetAsync_ListsAllImportsNewestFirst_WithCountsAndState()
    {
        using var database = new TestDatabase();
        var seed = await SeedAsync(database);
        await using var db = database.CreateContext();

        var model = await new AnalysisHistoryService(db).GetAsync(new AnalysisHistoryFilter());

        Assert.Equal(3, model.TotalRuns);
        Assert.Equal(new[] { seed.FailedRunId, seed.ScannedRunId, seed.OldRunId }, model.Rows.Select(r => r.RunId));

        var scanned = model.Rows.Single(r => r.RunId == seed.ScannedRunId);
        Assert.Equal(3, scanned.ComponentCount);   // without the root
        Assert.Equal(2, scanned.DependencyCount);
        Assert.Equal(2, scanned.OsvRecordCount);   // GHSA-1 and PYSEC-1
        Assert.Equal(3, scanned.FindingCount);
        Assert.Equal(ScanState.Completed, scanned.ScanState);
        Assert.Equal(1, scanned.Checks.NotQueryable);
        Assert.Equal("1.6", scanned.SbomSpecVersion);

        Assert.Equal(ScanState.Failed, model.Rows.Single(r => r.RunId == seed.FailedRunId).ScanState);
    }

    [Fact]
    public async Task GetAsync_OlderImport_WithoutNewData_IsShownAsUnknownNotZero()
    {
        using var database = new TestDatabase();
        var seed = await SeedAsync(database);
        await using var db = database.CreateContext();

        var old = (await new AnalysisHistoryService(db).GetAsync(new AnalysisHistoryFilter())).Rows.Single(r => r.RunId == seed.OldRunId);

        Assert.False(old.HasDependencyData); // the view shows "nepoznato" instead of 0
        Assert.Equal(ScanState.NotScanned, old.ScanState);
        Assert.Null(old.ScanCompletedAt);
        Assert.Equal(2, old.ComponentCount);
        Assert.Null(old.SbomSpecVersion);
    }

    [Fact]
    public async Task GetAsync_ProjectFilterAndPaging_Work()
    {
        using var database = new TestDatabase();
        var seed = await SeedAsync(database);
        await using var db = database.CreateContext();
        var service = new AnalysisHistoryService(db);

        var filtered = await service.GetAsync(new AnalysisHistoryFilter { ProjectId = seed.OtherProjectId });
        Assert.Equal(new[] { seed.FailedRunId }, filtered.Rows.Select(r => r.RunId));
        Assert.Equal(3, filtered.TotalRuns);
        Assert.Equal(2, filtered.Projects.Count);

        var unknownProject = await service.GetAsync(new AnalysisHistoryFilter { ProjectId = 999 });
        Assert.Empty(unknownProject.Rows);

        var badPage = await service.GetAsync(new AnalysisHistoryFilter { Page = -5 });
        Assert.Equal(1, badPage.Paging.Page);
    }

    [Fact]
    public async Task GetAsync_ManyImports_ArePaginated()
    {
        using var database = new TestDatabase();
        await using (var db = database.CreateContext())
        {
            var project = new Project { Name = "Many" };
            for (var i = 0; i < AnalysisHistoryService.PageSize + 3; i++)
            {
                db.AnalysisRuns.Add(new AnalysisRun { Project = project, Status = AnalysisStatus.Imported, StartedAt = new DateTime(2026, 12, 1).AddMinutes(i) });
            }

            await db.SaveChangesAsync();
        }

        await using var read = database.CreateContext();
        var page2 = await new AnalysisHistoryService(read).GetAsync(new AnalysisHistoryFilter { Page = 2 });

        Assert.Equal(2, page2.Paging.TotalPages);
        Assert.Equal(3, page2.Rows.Count);
    }

    [Fact]
    public async Task GetAsync_IsReadOnly()
    {
        using var database = new TestDatabase();
        await SeedAsync(database);
        await using var db = database.CreateContext();
        var before = await db.Findings.CountAsync();

        await new AnalysisHistoryService(db).GetAsync(new AnalysisHistoryFilter());

        Assert.False(db.ChangeTracker.HasChanges());
        Assert.Equal(before, await db.Findings.CountAsync());
        Assert.Equal(3, await db.AnalysisRuns.CountAsync());
    }
}
