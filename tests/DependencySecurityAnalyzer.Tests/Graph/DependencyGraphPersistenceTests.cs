using DependencySecurityAnalyzer.Web.Data;
using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services.Graph;
using DependencySecurityAnalyzer.Web.Services.Sbom;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace DependencySecurityAnalyzer.Tests.Graph;

/// <summary>
/// Integration tests: import an SBOM into a real (in-memory) SQLite database, then read the graph back
/// through ComponentGraphService, exactly like the Components page does.
/// </summary>
public class DependencyGraphPersistenceTests
{
    private static SbomImportService CreateImportService(AppDbContext db)
    {
        var options = Options.Create(new SbomUploadOptions());
        return new SbomImportService(db, new SbomFileValidator(options), new CycloneDxParser(options),
            new DependencyGraphAnalyzer(), NullLogger<SbomImportService>.Instance);
    }

    private static ComponentGraphService CreateGraphService(AppDbContext db) => new(db, new DependencyGraphAnalyzer());

    private static async Task<int> ImportSampleAsync(TestDatabase database, string sample, string project = "Graph Demo")
    {
        using var db = database.CreateContext();
        var result = await CreateImportService(db).ImportAsync(new SbomImportRequest
        {
            ProjectName = project,
            FileName = sample,
            Length = SampleFiles.LengthOf(sample),
            OpenReadStream = () => SampleFiles.Open(sample)
        });
        Assert.True(result.Success, string.Join("; ", result.Errors));
        return result.AnalysisRunId!.Value;
    }

    private static async Task<int> ImportJsonAsync(TestDatabase database, string json, string project = "Graph Demo")
    {
        using var db = database.CreateContext();
        var result = await CreateImportService(db).ImportAsync(new SbomImportRequest
        {
            ProjectName = project,
            FileName = "inline.json",
            Length = json.Length,
            OpenReadStream = () => SampleFiles.FromString(json)
        });
        Assert.True(result.Success, string.Join("; ", result.Errors));
        return result.AnalysisRunId!.Value;
    }

    // ----- Import saves the graph -----

    [Fact]
    public async Task ComplexSample_SavesValidEdgesDepthsAndCounts()
    {
        using var database = new TestDatabase();
        var runId = await ImportSampleAsync(database, "graph-complex.json");

        using var db = database.CreateContext();
        var run = await db.AnalysisRuns.Include(r => r.Components).SingleAsync(r => r.Id == runId);
        var depth = run.Components.ToDictionary(c => c.Name, c => c.Depth);

        Assert.Equal(12, run.Components.Count); // 11 + root
        Assert.Equal(11, await db.Dependencies.CountAsync());

        Assert.Equal(0, depth["graph-demo-app"]);
        Assert.Equal(1, depth["express"]);
        Assert.Equal(1, depth["lodash"]);          // direct AND transitive -> shortest = 1
        Assert.Equal(1, depth["Newtonsoft.Json"]);
        Assert.Equal(2, depth["body-parser"]);
        Assert.Equal(2, depth["qs"]);              // shortest of two paths (2 and 3)
        Assert.Equal(3, depth["debug"]);
        Assert.Equal(4, depth["ms"]);
        Assert.Null(depth["orphan-parent"]);
        Assert.Null(depth["orphan-child"]);
        Assert.Null(depth["left-pad"]);
        Assert.Null(depth["requests"]);

        Assert.True(run.HasDependencyData);
        Assert.Equal(1, run.MissingRefCount);
        Assert.Equal(1, run.MissingDependsOnCount);
        Assert.Equal(1, run.SelfReferenceCount);
        Assert.Equal(2, run.DuplicateDependencyCount);

        // No invented components for the unknown references.
        Assert.DoesNotContain(run.Components, c => c.Name is "ghost" or "phantom");
    }

    [Fact]
    public async Task ImportWarnings_AreStoredWithTheRun()
    {
        using var database = new TestDatabase();
        var runId = await ImportSampleAsync(database, "graph-complex.json");

        using var db = database.CreateContext();
        var warnings = (await db.AnalysisRuns.SingleAsync(r => r.Id == runId)).ImportWarnings;

        Assert.Contains(warnings, w => w.Contains("phantom"));
        Assert.Contains(warnings, w => w.Contains("ghost"));
        Assert.Contains(warnings, w => w.Contains("cikličnih veza"));
        Assert.Contains(warnings, w => w.Contains("(izolovane)"));
        Assert.Contains(warnings, w => w.Contains("(nedostupne)"));
    }

    [Fact]
    public async Task SbomWithoutDependencies_SavesNoEdges_AndAllDepthsUnknown()
    {
        using var database = new TestDatabase();
        var runId = await ImportSampleAsync(database, "missing-optional-fields.json");

        using var db = database.CreateContext();
        var run = await db.AnalysisRuns.Include(r => r.Components).SingleAsync(r => r.Id == runId);

        Assert.False(run.HasDependencyData);
        Assert.Empty(db.Dependencies);
        Assert.All(run.Components.Where(c => !c.IsRoot), c => Assert.Null(c.Depth));
    }

    [Fact]
    public async Task InvalidDependencies_SaveNothing()
    {
        using var database = new TestDatabase();
        using (var db = database.CreateContext())
        {
            var result = await CreateImportService(db).ImportAsync(new SbomImportRequest
            {
                ProjectName = "Broken",
                FileName = "invalid-dependencies.json",
                Length = SampleFiles.LengthOf("invalid-dependencies.json"),
                OpenReadStream = () => SampleFiles.Open("invalid-dependencies.json")
            });
            Assert.False(result.Success);
        }

        using var check = database.CreateContext();
        Assert.Empty(check.Projects);
        Assert.Empty(check.Components);
        Assert.Empty(check.Dependencies);
    }

    [Fact]
    public async Task FailureWhileSavingEdges_RollsBackComponentsAndRun()
    {
        // A test-only SQLite trigger makes every INSERT into Dependencies fail. Components and the run are
        // inserted BEFORE the edges in the same SaveChanges, so this proves the whole import is one transaction.
        using var database = new TestDatabase();
        using (var db = database.CreateContext())
        {
            db.Database.ExecuteSqlRaw(
                "CREATE TRIGGER fail_edges BEFORE INSERT ON Dependencies BEGIN SELECT RAISE(ABORT, 'test failure'); END;");

            var result = await CreateImportService(db).ImportAsync(new SbomImportRequest
            {
                ProjectName = "Rollback",
                FileName = "graph-complex.json",
                Length = SampleFiles.LengthOf("graph-complex.json"),
                OpenReadStream = () => SampleFiles.Open("graph-complex.json")
            });

            Assert.False(result.Success);
            Assert.Contains("nije moguće sačuvati", result.Errors.Single());
        }

        using var check = database.CreateContext();
        Assert.Empty(check.Projects);
        Assert.Empty(check.AnalysisRuns);
        Assert.Empty(check.Components);
        Assert.Empty(check.Dependencies);
    }

    // ----- Separate imports -----

    [Fact]
    public async Task TwoImportsOfSameProject_HaveSeparateComponentsAndEdges()
    {
        using var database = new TestDatabase();
        var first = await ImportSampleAsync(database, "graph-complex.json");
        var second = await ImportSampleAsync(database, "valid-cyclonedx-1.5.json");

        using var db = database.CreateContext();
        Assert.Equal(1, await db.Projects.CountAsync());

        // Every edge connects two components of the SAME run.
        var mixed = await db.Dependencies
            .Where(d => d.ParentComponent!.AnalysisRunId != d.ChildComponent!.AnalysisRunId)
            .CountAsync();
        Assert.Equal(0, mixed);

        var service = CreateGraphService(db);
        var graph1 = await service.GetGraphAsync(first);
        var graph2 = await service.GetGraphAsync(second);

        Assert.Equal(11, graph1!.Edges.Count);
        Assert.Equal(3, graph2!.Edges.Count);
        var idsOfRun2 = graph2.Nodes.Select(n => n.Id).ToHashSet();
        Assert.All(graph1.Edges, e => Assert.DoesNotContain(e.Source, idsOfRun2));
    }

    [Fact]
    public async Task SameSbomImportedTwice_EachRunHasItsOwnCopyOfTheGraph()
    {
        using var database = new TestDatabase();
        var first = await ImportSampleAsync(database, "graph-complex.json");
        var second = await ImportSampleAsync(database, "graph-complex.json");

        using var db = database.CreateContext();
        Assert.Equal(22, await db.Dependencies.CountAsync());

        var service = CreateGraphService(db);
        Assert.Equal(11, (await service.GetGraphAsync(first))!.Edges.Count);
        Assert.Equal(11, (await service.GetGraphAsync(second))!.Edges.Count);
    }

    // ----- Reloading from the database -----

    [Fact]
    public async Task ReloadedGraph_HasCorrectStatistics()
    {
        using var database = new TestDatabase();
        var runId = await ImportSampleAsync(database, "graph-complex.json");

        using var db = database.CreateContext();
        var graph = await CreateGraphService(db).GetGraphAsync(runId);
        var stats = graph!.Statistics;

        Assert.True(graph.HasDependencyData);
        Assert.True(graph.HasRoot);
        Assert.Equal(11, stats.TotalComponents);
        Assert.Equal(3, stats.Direct);
        Assert.Equal(4, stats.Transitive);
        Assert.Equal(2, stats.Unreachable);
        Assert.Equal(2, stats.Isolated);
        Assert.Equal(1, stats.Cycles);
        Assert.Equal(11, stats.Edges);
        Assert.Equal(4, stats.MaxDepth);
        Assert.Equal(1, stats.MissingRefs);
        Assert.Equal(1, stats.MissingDependsOn);
        Assert.Equal(1, stats.SelfReferences);
        Assert.Equal(2, stats.DuplicateDependencies);
    }

    [Fact]
    public async Task ReloadedDepths_MatchDepthsStoredAtImport()
    {
        using var database = new TestDatabase();
        var runId = await ImportSampleAsync(database, "graph-complex.json");

        using var db = database.CreateContext();
        var stored = await db.Components.Where(c => c.AnalysisRunId == runId).ToDictionaryAsync(c => c.Id, c => c.Depth);
        var graph = await CreateGraphService(db).GetGraphAsync(runId);

        Assert.All(graph!.Nodes, n => Assert.Equal(stored[n.Id], n.Depth));
    }

    [Fact]
    public async Task ReloadedGraph_NodeDetailsArePrepared()
    {
        using var database = new TestDatabase();
        var runId = await ImportSampleAsync(database, "graph-complex.json");

        using var db = database.CreateContext();
        var graph = await CreateGraphService(db).GetGraphAsync(runId);
        var node = graph!.Nodes.ToDictionary(n => n.Name);

        Assert.Equal("Root", node["graph-demo-app"].Position);
        Assert.Equal("Direct", node["lodash"].Position);
        Assert.Equal(2, node["lodash"].ParentCount);           // root and express
        Assert.Equal(2, node["qs"].ParentCount);               // express and body-parser
        Assert.Equal(3, node["express"].ChildCount);           // body-parser, qs, lodash (ghost ignored)
        Assert.Equal("Unreachable", node["orphan-child"].Position);
        Assert.Equal("Isolated", node["left-pad"].Position);
        Assert.Equal(new[] { "graph-demo-app@1.0.0", "express@4.17.1", "body-parser@1.19.0", "debug@2.6.9", "ms@2.0.0" },
            node["ms"].ShortestPath);
        Assert.True(node["ms"].InCycle);
        Assert.True(node["debug"].InCycle);
        Assert.False(node["express"].InCycle);
        Assert.Equal(new[] { "debug@2.6.9", "ms@2.0.0", "debug@2.6.9" }, graph.Cycles.Single());

        var cyclicEdges = graph.Edges.Where(e => e.InCycle).ToList();
        Assert.Equal(2, cyclicEdges.Count);
    }

    [Fact]
    public async Task OldRunWithoutDependencyData_IsShownAsUnknown()
    {
        // Simulates a run imported before Day 3: components only, HasDependencyData = false.
        using var database = new TestDatabase();
        int runId;
        using (var db = database.CreateContext())
        {
            var run = new AnalysisRun
            {
                Project = new Project { Name = "Old" },
                Status = AnalysisStatus.Imported,
                Components =
                {
                    new Component { BomRef = "app", Name = "app", IsRoot = true },
                    new Component { BomRef = "a", Name = "a" }
                }
            };
            db.AnalysisRuns.Add(run);
            await db.SaveChangesAsync();
            runId = run.Id;
        }

        using var check = database.CreateContext();
        var graph = await CreateGraphService(check).GetGraphAsync(runId);

        Assert.False(graph!.HasDependencyData);
        Assert.Empty(graph.Warnings);
        Assert.Equal(1, graph.Statistics.Isolated);
        Assert.Equal(0, graph.Statistics.Direct);
    }

    [Fact]
    public async Task UnknownRun_ReturnsNull()
    {
        using var database = new TestDatabase();
        using var db = database.CreateContext();

        Assert.Null(await CreateGraphService(db).GetGraphAsync(12345));
    }

    [Fact]
    public async Task RunList_IsNewestFirst()
    {
        using var database = new TestDatabase();
        var first = await ImportSampleAsync(database, "graph-complex.json", "Alpha");
        var second = await ImportSampleAsync(database, "valid-cyclonedx-1.5.json", "Beta");

        using var db = database.CreateContext();
        var runs = await CreateGraphService(db).GetAnalysisRunsAsync();

        Assert.Equal(new[] { second, first }, runs.Select(r => r.Id));
        Assert.Equal("Beta", runs[0].ProjectName);
    }

    [Fact]
    public async Task InlineSbom_SelfReferenceAndCycleOnly_IsImportedNotRejected()
    {
        using var database = new TestDatabase();
        var runId = await ImportJsonAsync(database, """
            {
              "bomFormat": "CycloneDX",
              "specVersion": "1.6",
              "metadata": { "component": { "bom-ref": "app", "name": "app" } },
              "components": [ { "bom-ref": "a", "name": "a" }, { "bom-ref": "b", "name": "b" } ],
              "dependencies": [
                { "ref": "app", "dependsOn": ["app", "a"] },
                { "ref": "a", "dependsOn": ["b"] },
                { "ref": "b", "dependsOn": ["a", "b"] }
              ]
            }
            """);

        using var db = database.CreateContext();
        var graph = await CreateGraphService(db).GetGraphAsync(runId);

        Assert.Equal(3, graph!.Edges.Count);       // app->a, a->b, b->a
        Assert.Equal(1, graph.Statistics.Cycles);
        Assert.Equal(2, graph.Statistics.SelfReferences);
    }
}
