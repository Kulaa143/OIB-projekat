using DependencySecurityAnalyzer.Web.Models;
using Microsoft.EntityFrameworkCore;

namespace DependencySecurityAnalyzer.Tests.Data;

public class AppDbContextTests
{
    /// <summary>Creates: project -> run -> root "my-app" -> "lodash" (vulnerable).</summary>
    private static (Project project, Vulnerability vulnerability) SeedSmallGraph(TestDatabase database)
    {
        using var db = database.CreateContext();

        var root = new Component { BomRef = "my-app", Name = "my-app", IsRoot = true, Depth = 0 };
        var lodash = new Component
        {
            BomRef = "pkg:npm/lodash@4.17.20",
            Name = "lodash",
            Version = "4.17.20",
            Ecosystem = "npm",
            Purl = "pkg:npm/lodash@4.17.20",
            Depth = 1
        };
        root.DependsOn.Add(new Dependency { ChildComponent = lodash });

        var vulnerability = new Vulnerability
        {
            OsvId = "TEST-0001",
            Aliases = new List<string> { "CVE-0000-0001" },
            Summary = "Test-only vulnerability record"
        };
        lodash.Findings.Add(new Finding { Vulnerability = vulnerability });

        var project = new Project
        {
            Name = "Sample",
            AnalysisRuns =
            {
                new AnalysisRun { SbomFileName = "sample.json", Components = { root, lodash } }
            }
        };

        db.Projects.Add(project);
        db.SaveChanges();
        return (project, vulnerability);
    }

    [Fact]
    public void SaveAndLoad_FullGraph_RelationshipsArePersisted()
    {
        using var database = new TestDatabase();
        SeedSmallGraph(database);

        using var db = database.CreateContext();
        var run = db.AnalysisRuns
            .Include(r => r.Components).ThenInclude(c => c.DependsOn).ThenInclude(d => d.ChildComponent)
            .Include(r => r.Components).ThenInclude(c => c.Findings).ThenInclude(f => f.Vulnerability)
            .Single();

        Assert.Equal(2, run.Components.Count);

        var root = run.Components.Single(c => c.IsRoot);
        var edge = Assert.Single(root.DependsOn);
        Assert.Equal("lodash", edge.ChildComponent!.Name);

        var finding = Assert.Single(run.Components.Single(c => c.Name == "lodash").Findings);
        Assert.Equal("TEST-0001", finding.Vulnerability!.OsvId);
        Assert.Equal(new[] { "CVE-0000-0001" }, finding.Vulnerability.Aliases);
    }

    [Fact]
    public void NewFinding_HasSafeDefaults()
    {
        var finding = new Finding();

        Assert.Equal(VerificationStatus.Unverified, finding.VerificationStatus);
        Assert.Equal(ExposureStatus.Unknown, finding.ExposureStatus);
        Assert.Null(finding.RiskScore);
        Assert.Null(finding.FixedVersion);
    }

    [Fact]
    public void Vulnerability_WithoutCvss_IsStoredAsNull()
    {
        using var database = new TestDatabase();
        using (var db = database.CreateContext())
        {
            db.Vulnerabilities.Add(new Vulnerability { OsvId = "TEST-NO-CVSS" });
            db.SaveChanges();
        }

        using var check = database.CreateContext();
        Assert.Null(check.Vulnerabilities.Single().CvssScore);
    }

    [Fact]
    public void DuplicateOsvId_IsRejected()
    {
        using var database = new TestDatabase();
        using var db = database.CreateContext();

        db.Vulnerabilities.Add(new Vulnerability { OsvId = "TEST-DUP" });
        db.Vulnerabilities.Add(new Vulnerability { OsvId = "TEST-DUP" });

        Assert.Throws<DbUpdateException>(() => db.SaveChanges());
    }

    [Fact]
    public void DuplicateBomRefInSameRun_IsRejected()
    {
        using var database = new TestDatabase();
        using var db = database.CreateContext();

        var run = new AnalysisRun
        {
            Project = new Project { Name = "P" },
            Components =
            {
                new Component { BomRef = "same", Name = "a" },
                new Component { BomRef = "same", Name = "b" }
            }
        };
        db.AnalysisRuns.Add(run);

        Assert.Throws<DbUpdateException>(() => db.SaveChanges());
    }

    [Fact]
    public void DeletingProject_RemovesItsData_ButKeepsOsvVulnerabilities()
    {
        using var database = new TestDatabase();
        var (project, _) = SeedSmallGraph(database);

        using (var db = database.CreateContext())
        {
            db.Projects.Remove(db.Projects.Single(p => p.Id == project.Id));
            db.SaveChanges();
        }

        using var check = database.CreateContext();
        Assert.Empty(check.AnalysisRuns);
        Assert.Empty(check.Components);
        Assert.Empty(check.Dependencies);
        Assert.Empty(check.Findings);
        Assert.Single(check.Vulnerabilities); // shared OSV data is preserved
    }

    [Fact]
    public void DeletingVulnerability_UsedByFinding_IsBlocked()
    {
        using var database = new TestDatabase();
        var (_, vulnerability) = SeedSmallGraph(database);

        using var db = database.CreateContext();
        db.Vulnerabilities.Remove(db.Vulnerabilities.Single(v => v.Id == vulnerability.Id));

        Assert.Throws<DbUpdateException>(() => db.SaveChanges());
    }

    [Fact]
    public void ManualVerification_DoesNotChangeVulnerabilityRecord()
    {
        using var database = new TestDatabase();
        SeedSmallGraph(database);

        using (var db = database.CreateContext())
        {
            var finding = db.Findings.Single();
            finding.VerificationStatus = VerificationStatus.Rejected;
            finding.VerificationNote = "Vulnerable function is not used.";
            finding.VerifiedAt = DateTime.UtcNow;
            db.SaveChanges();
        }

        using var check = database.CreateContext();
        var stored = check.Findings.Include(f => f.Vulnerability).Single();
        Assert.Equal(VerificationStatus.Rejected, stored.VerificationStatus);
        Assert.Equal("Test-only vulnerability record", stored.Vulnerability!.Summary);
    }
}
