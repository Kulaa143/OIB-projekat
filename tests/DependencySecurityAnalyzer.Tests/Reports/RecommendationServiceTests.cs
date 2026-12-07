using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Models.Graph;
using DependencySecurityAnalyzer.Web.Services.Graph;
using DependencySecurityAnalyzer.Web.Services.Recommendations;
using DependencySecurityAnalyzer.Web.Services.Risk;
using DependencySecurityAnalyzer.Web.Services.Vulnerabilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace DependencySecurityAnalyzer.Tests.Reports;

/// <summary>Phase 5A: recommendations (OSV-based vs heuristic, never an invented version, priority by risk).</summary>
public class RecommendationServiceTests
{
    private const string Critical98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"; // 9.8
    private const string Medium53 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N";  // 5.3

    private static readonly RiskScoringService Risk = new(Options.Create(new RiskScoringOptions()));

    // ----- Build (pure, no database) -----

    private static Component ComponentAt(int? depth) => new() { Id = 7, BomRef = "c", Name = "lib", Version = "1.0.0", Depth = depth };

    private static FindingReportRow Row(Component component, string? vector, string? fixedVersion = null,
        VerificationStatus verification = VerificationStatus.Unverified, string osvId = "GHSA-1", bool confirmed = true) => new()
    {
        Finding = new Finding { FixedVersion = fixedVersion, VerificationStatus = verification },
        Component = component,
        Vulnerability = new Vulnerability { OsvId = osvId, CvssVector = vector },
        Risk = Risk.Assess(vector, component, hasDependencyData: true),
        ConfirmedByLatestCheck = confirmed
    };

    private static GraphNodeView Node(int? depth, params string[] path) =>
        new() { Id = 7, Name = "lib", Depth = depth, ShortestPath = path, ParentCount = 1 };

    private static IEnumerable<RecommendationKind> Kinds(ComponentRecommendation r) => r.Actions.Select(a => a.Kind);

    [Fact]
    public void FixedVersionFromOsv_GivesOsvUpgrade_WithoutClaimingItIsSafe()
    {
        var c = ComponentAt(1);
        var result = RecommendationService.Build(c, Node(1, "app", "lib@1.0.0"), true, new[] { Row(c, Critical98, "1.2.3") })!;

        var upgrade = Assert.Single(result.Actions, a => a.Kind == RecommendationKind.Upgrade);
        Assert.Equal(RecommendationSource.Osv, upgrade.Source);
        Assert.Contains("ne tvrdi", upgrade.Text);
        Assert.DoesNotContain(result.Actions, a => a.Kind == RecommendationKind.ConsiderReplacement);
        Assert.Equal("1.2.3", result.Findings.Single().Finding.FixedVersion); // shown exactly as OSV gave it
    }

    [Fact]
    public void NoFixedVersion_NoUpgrade_OnlyHeuristicReplacementSuggestion()
    {
        var c = ComponentAt(1);
        var result = RecommendationService.Build(c, Node(1, "app", "lib@1.0.0"), true, new[] { Row(c, Critical98) })!;

        Assert.DoesNotContain(result.Actions, a => a.Kind == RecommendationKind.Upgrade);
        var replace = Assert.Single(result.Actions, a => a.Kind == RecommendationKind.ConsiderReplacement);
        Assert.Equal(RecommendationSource.Heuristic, replace.Source);
        Assert.All(result.Actions, a => Assert.Equal(RecommendationSource.Heuristic, a.Source));
    }

    [Fact]
    public void PartialFix_SaysUpdateMayNotFixEverything()
    {
        var c = ComponentAt(1);
        var result = RecommendationService.Build(c, Node(1, "app", "lib@1.0.0"), true,
            new[] { Row(c, Critical98, "1.2.3", osvId: "A"), Row(c, Medium53, osvId: "B") })!;

        Assert.Contains("1 od 2", result.Actions.Single(a => a.Kind == RecommendationKind.Upgrade).Text);
    }

    [Fact]
    public void SeveralFixedVersions_MentionBranches()
    {
        var c = ComponentAt(1);
        var result = RecommendationService.Build(c, Node(1, "app", "lib@1.0.0"), true, new[] { Row(c, Critical98, "1.2.3, 2.0.1") })!;

        Assert.Contains("grane", result.Actions.Single(a => a.Kind == RecommendationKind.Upgrade).Text);
    }

    [Fact]
    public void TransitiveDependency_SuggestsDirectDependencyOnPath()
    {
        var c = ComponentAt(3);
        var result = RecommendationService.Build(c, Node(3, "app", "express@4", "body-parser@1", "lib@1.0.0"), true,
            new[] { Row(c, Critical98, "1.2.3") })!;

        var parent = Assert.Single(result.Actions, a => a.Kind == RecommendationKind.ReviewParentDependency);
        Assert.Equal(RecommendationSource.Heuristic, parent.Source);
        Assert.Contains("express@4", parent.Title);
    }

    [Fact]
    public void DirectDependency_HasNoParentSuggestion()
    {
        var c = ComponentAt(1);
        var result = RecommendationService.Build(c, Node(1, "app", "lib@1.0.0"), true, new[] { Row(c, Critical98, "1.2.3") })!;

        Assert.DoesNotContain(RecommendationKind.ReviewParentDependency, Kinds(result));
    }

    [Fact]
    public void UnknownDepth_SuggestsPathReview_AndManualAssessment()
    {
        var c = ComponentAt(null);
        var result = RecommendationService.Build(c, Node(null), true, new[] { Row(c, Critical98) })!;

        Assert.Contains(RecommendationKind.ReviewDependencyPath, Kinds(result));
        Assert.Contains(RecommendationKind.AssessUnscored, Kinds(result)); // no exposure -> no risk score
        Assert.Null(result.MaxRisk);
    }

    [Fact]
    public void UnverifiedHighRisk_SuggestsManualVerification_VerifiedDoesNot()
    {
        var c = ComponentAt(1);
        var unverified = RecommendationService.Build(c, Node(1, "app", "lib@1.0.0"), true, new[] { Row(c, Critical98) })!;
        var verified = RecommendationService.Build(c, Node(1, "app", "lib@1.0.0"), true,
            new[] { Row(c, Critical98, verification: VerificationStatus.Verified) })!;

        Assert.Contains(RecommendationKind.VerifyManually, Kinds(unverified));
        Assert.DoesNotContain(RecommendationKind.VerifyManually, Kinds(verified));
    }

    [Fact]
    public void EarlierFinding_SuggestsRecheck()
    {
        var c = ComponentAt(1);
        var result = RecommendationService.Build(c, Node(1, "app", "lib@1.0.0"), true, new[] { Row(c, Medium53, confirmed: false) })!;

        Assert.Contains(RecommendationKind.RecheckEarlierFinding, Kinds(result));
    }

    [Fact]
    public void RejectedFindings_AreExcluded_AndOnlyRejected_GivesNoRecommendation()
    {
        var c = ComponentAt(1);
        var mixed = RecommendationService.Build(c, Node(1, "app", "lib@1.0.0"), true, new[]
        {
            Row(c, Critical98, "9.9.9", VerificationStatus.Rejected, "A"),
            Row(c, Medium53, osvId: "B")
        })!;

        Assert.Equal(1, mixed.RejectedCount);
        Assert.Equal("B", mixed.Findings.Single().Vulnerability.OsvId);
        Assert.Equal(5.3, mixed.MaxRisk); // direct dependency: factor 1.00
        Assert.Null(RecommendationService.Build(c, Node(1), true, new[] { Row(c, Critical98, verification: VerificationStatus.Rejected) }));
    }

    // ----- GetAsync (real SQLite in memory) -----

    /// <summary>root -> a (direct, 9.8, fixed 2.0.0) ; root -> b -> c (c: depth 2, 5.3 -> 4.5) ; d: no path (no score).</summary>
    private static async Task<int> SeedAsync(TestDatabase database)
    {
        await using var db = database.CreateContext();
        var critical = new Vulnerability { OsvId = "GHSA-a", Aliases = new() { "CVE-2024-1" }, CvssVector = Critical98 };
        var medium = new Vulnerability { OsvId = "GHSA-c", CvssVector = Medium53 };
        var unknown = new Vulnerability { OsvId = "GHSA-d", CvssVector = Critical98 };

        var root = new Component { BomRef = "root", Name = "app", IsRoot = true };
        var a = new Component { BomRef = "a", Name = "a", Version = "1.0.0", Depth = 1, VulnerabilityCheckStatus = VulnerabilityCheckStatus.VulnerabilitiesFound };
        var b = new Component { BomRef = "b", Name = "b", Version = "1.0.0", Depth = 1, VulnerabilityCheckStatus = VulnerabilityCheckStatus.NoKnownVulnerabilities };
        var c = new Component { BomRef = "c", Name = "c", Version = "1.0.0", Depth = 2, VulnerabilityCheckStatus = VulnerabilityCheckStatus.VulnerabilitiesFound };
        var d = new Component { BomRef = "d", Name = "d", Version = "1.0.0", Depth = null, VulnerabilityCheckStatus = VulnerabilityCheckStatus.VulnerabilitiesFound };
        var e = new Component { BomRef = "e", Name = "e", Version = "1.0.0", Depth = 1, VulnerabilityCheckStatus = VulnerabilityCheckStatus.Failed };

        var run = new AnalysisRun
        {
            Project = new Project { Name = "P" }, Status = AnalysisStatus.Imported, HasDependencyData = true,
            VulnerabilityScanCompletedAt = new DateTime(2026, 12, 6, 10, 0, 0, DateTimeKind.Utc)
        };
        run.Components.AddRange(new[] { root, a, b, c, d, e });
        root.DependsOn.Add(new Dependency { ChildComponent = a });
        root.DependsOn.Add(new Dependency { ChildComponent = b });
        root.DependsOn.Add(new Dependency { ChildComponent = e });
        b.DependsOn.Add(new Dependency { ChildComponent = c });
        var x = new Component { BomRef = "x", Name = "x", Version = "1.0.0", Depth = null, VulnerabilityCheckStatus = VulnerabilityCheckStatus.NoKnownVulnerabilities };
        run.Components.Add(x);
        d.DependsOn.Add(new Dependency { ChildComponent = x }); // d and x are not reachable from the root

        a.Findings.Add(new Finding { Vulnerability = critical, FixedVersion = "2.0.0" });
        c.Findings.Add(new Finding { Vulnerability = medium });
        d.Findings.Add(new Finding { Vulnerability = unknown });

        db.AnalysisRuns.Add(run);
        await db.SaveChangesAsync();
        return run.Id;
    }

    private static RecommendationService CreateService(Web.Data.AppDbContext db)
    {
        var graph = new ComponentGraphService(db, new DependencyGraphAnalyzer());
        return new RecommendationService(db, graph, new VulnerabilityReportService(db, Risk, graph));
    }

    [Fact]
    public async Task GetAsync_SortsByRisk_UnscoredLast_AndCountsIncompleteChecks()
    {
        using var database = new TestDatabase();
        var runId = await SeedAsync(database);
        await using var db = database.CreateContext();

        var model = await CreateService(db).GetAsync(new RecommendationFilter { RunId = runId });

        Assert.Equal(new[] { "a", "c", "d" }, model.Items.Select(i => i.Name));
        Assert.Equal(9.8, model.Items[0].MaxRisk);
        Assert.Equal(4.5, model.Items[1].MaxRisk);
        Assert.Null(model.Items[2].MaxRisk);
        Assert.Equal(1, model.FailedComponents);
        Assert.Contains(RecommendationKind.ReviewParentDependency, Kinds(model.Items[1]));
        Assert.Contains("b@1.0.0", model.Items[1].Actions.Single(x => x.Kind == RecommendationKind.ReviewParentDependency).Title);
    }

    [Fact]
    public async Task GetAsync_FixFilter_Works()
    {
        using var database = new TestDatabase();
        var runId = await SeedAsync(database);
        await using var db = database.CreateContext();
        var service = CreateService(db);

        var withFix = await service.GetAsync(new RecommendationFilter { RunId = runId, Fix = RecommendationFixFilter.WithOsvFix });
        var withoutFix = await service.GetAsync(new RecommendationFilter { RunId = runId, Fix = RecommendationFixFilter.WithoutOsvFix });

        Assert.Equal(new[] { "a" }, withFix.Items.Select(i => i.Name));
        Assert.Equal(new[] { "c", "d" }, withoutFix.Items.Select(i => i.Name));
        Assert.Equal(3, withFix.TotalComponents);
    }

    [Fact]
    public async Task GetAsync_DoesNotChangeStoredData()
    {
        using var database = new TestDatabase();
        var runId = await SeedAsync(database);
        await using (var db = database.CreateContext())
        {
            await CreateService(db).GetAsync(new RecommendationFilter { RunId = runId });
            Assert.False(db.ChangeTracker.HasChanges());
        }

        await using var check = database.CreateContext();
        var finding = await check.Findings.Include(f => f.Vulnerability).SingleAsync(f => f.Vulnerability!.OsvId == "GHSA-a");
        Assert.Equal("2.0.0", finding.FixedVersion);
        Assert.Null(finding.RiskScore); // risk is computed for display, never stored
    }

    [Fact]
    public async Task GetAsync_UnknownRun_HasNoSelectedRun_AndEmptyDatabaseIsEmpty()
    {
        using var database = new TestDatabase();
        await using (var empty = database.CreateContext())
        {
            var model = await CreateService(empty).GetAsync(new RecommendationFilter());
            Assert.Null(model.SelectedRun);
            Assert.Empty(model.Items);
        }

        await SeedAsync(database);
        await using var db = database.CreateContext();
        Assert.Null((await CreateService(db).GetAsync(new RecommendationFilter { RunId = 999 })).SelectedRun);
    }
}
