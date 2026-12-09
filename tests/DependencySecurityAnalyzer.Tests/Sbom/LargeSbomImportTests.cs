using System.Text.Json;
using DependencySecurityAnalyzer.Web.Services.Graph;
using DependencySecurityAnalyzer.Web.Services.Sbom;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace DependencySecurityAnalyzer.Tests.Sbom;

/// <summary>
/// Phase 3: the largest SBOM the application accepts (10,000 components, the default MaxComponents)
/// is imported correctly. These tests check correctness only, not time: timing in unit tests depends on
/// the machine and would make the test suite unreliable. Measured times are in Documentation/Testiranje.md.
///
/// The SBOM is synthetic and generated in memory (the same shape as the Phase 3 measurement):
///   root -> components 0..19;  component i -> 20+3i, 21+3i, 22+3i (a tree);
///   every 10th component also -> i+1 (second parent);
///   every 1000th component also -> its own parent (20+3p+k -> p), which closes a real cycle p -> i -> p.
/// </summary>
public class LargeSbomImportTests
{
    private const int ComponentCount = 10_000;

    private static string Ref(int i) => $"pkg:npm/dsa-perf-synthetic-{i}@1.{i % 7}.{i % 13}";

    private static string GenerateSbom(int count)
    {
        var components = Enumerable.Range(0, count).Select(i => new Dictionary<string, object>
        {
            ["type"] = "library",
            ["bom-ref"] = Ref(i),
            ["name"] = $"dsa-perf-synthetic-{i}",
            ["version"] = $"1.{i % 7}.{i % 13}",
            ["purl"] = Ref(i)
        }).ToList();

        var dependencies = new List<object>
        {
            new { @ref = "perf-root", dependsOn = Enumerable.Range(0, Math.Min(20, count)).Select(Ref).ToList() }
        };
        for (var i = 0; i < count; i++)
        {
            var dependsOn = Enumerable.Range(20 + i * 3, 3).Where(c => c < count).Select(Ref).ToList();
            if (i % 10 == 0 && i + 1 < count) dependsOn.Add(Ref(i + 1));
            if (i % 1000 == 999) dependsOn.Add(Ref((i - 20) / 3)); // back to the parent: a cycle
            dependencies.Add(new { @ref = Ref(i), dependsOn });
        }

        return JsonSerializer.Serialize(new
        {
            bomFormat = "CycloneDX",
            specVersion = "1.6",
            version = 1,
            metadata = new { component = new Dictionary<string, object> { ["type"] = "application", ["bom-ref"] = "perf-root", ["name"] = "dsa-perf-synthetic-app", ["version"] = "1.0.0" } },
            components,
            dependencies
        });
    }

    [Fact]
    public async Task MaximumSizeSbom_IsImportedWithAllComponentsEdgesAndDepths()
    {
        var json = GenerateSbom(ComponentCount);
        using var database = new TestDatabase();

        int runId;
        using (var db = database.CreateContext())
        {
            var options = Options.Create(new SbomUploadOptions());
            var service = new SbomImportService(db, new SbomFileValidator(options), new CycloneDxParser(options),
                new DependencyGraphAnalyzer(), NullLogger<SbomImportService>.Instance);

            var result = await service.ImportAsync(new SbomImportRequest
            {
                ProjectName = "Large SBOM",
                FileName = "perf-10000.json",
                Length = json.Length,
                OpenReadStream = () => SampleFiles.FromString(json)
            });

            Assert.True(result.Success, string.Join("; ", result.Errors));
            Assert.Equal(ComponentCount, result.ComponentCount);
            runId = result.AnalysisRunId!.Value;
        }

        using var check = database.CreateContext();
        var run = await check.AnalysisRuns.Include(r => r.Components).SingleAsync(r => r.Id == runId);

        Assert.True(run.HasDependencyData);
        Assert.Equal(ComponentCount + 1, run.Components.Count); // + root
        // Every component has a declared path from the root, so every depth is known.
        Assert.All(run.Components.Where(c => !c.IsRoot), c => Assert.NotNull(c.Depth));
        Assert.Equal(20, run.Components.Count(c => c.Depth == 1));
        // 20 root edges + 9,980 tree edges + 1,000 second-parent edges + 10 back edges (cycles).
        Assert.Equal(20 + (ComponentCount - 20) + 1_000 + 10, await check.Dependencies.CountAsync());
    }

    [Fact]
    public async Task MaximumSizeSbom_GraphServiceReturnsAllNodesAndCycles()
    {
        var json = GenerateSbom(ComponentCount);
        using var database = new TestDatabase();

        int runId;
        using (var db = database.CreateContext())
        {
            var options = Options.Create(new SbomUploadOptions());
            var result = await new SbomImportService(db, new SbomFileValidator(options), new CycloneDxParser(options),
                new DependencyGraphAnalyzer(), NullLogger<SbomImportService>.Instance).ImportAsync(new SbomImportRequest
            {
                ProjectName = "Large SBOM",
                FileName = "perf-10000.json",
                Length = json.Length,
                OpenReadStream = () => SampleFiles.FromString(json)
            });
            runId = result.AnalysisRunId!.Value;
        }

        using var check = database.CreateContext();
        var graph = await new ComponentGraphService(check, new DependencyGraphAnalyzer()).GetGraphAsync(runId);

        Assert.NotNull(graph);
        Assert.Equal(ComponentCount + 1, graph!.Nodes.Count);
        Assert.Equal(20, graph.Statistics.Direct);
        Assert.Equal(ComponentCount - 20, graph.Statistics.Transitive);
        Assert.Equal(10, graph.Statistics.Cycles); // one per back edge
    }

    /// <summary>
    /// Phase 8 (audit finding S1): one long chain root -> 0 -> 1 -> ... -> 9,999. Before the fix, EF Core
    /// followed the navigations recursively while the run was added and the process died with a stack
    /// overflow (already at 1,500 components). The import must succeed and keep every edge and depth.
    /// </summary>
    [Fact]
    public async Task LongDependencyChain_IsImportedWithoutStackOverflow()
    {
        var components = Enumerable.Range(0, ComponentCount).Select(i => new Dictionary<string, object>
        {
            ["type"] = "library",
            ["bom-ref"] = $"c{i}",
            ["name"] = $"dsa-chain-{i}",
            ["version"] = "1.0.0"
        }).ToList();
        var dependencies = new List<object> { new { @ref = "chain-root", dependsOn = new[] { "c0" } } };
        for (var i = 0; i < ComponentCount - 1; i++)
        {
            dependencies.Add(new { @ref = $"c{i}", dependsOn = new[] { $"c{i + 1}" } });
        }

        var json = JsonSerializer.Serialize(new
        {
            bomFormat = "CycloneDX",
            specVersion = "1.6",
            version = 1,
            metadata = new { component = new Dictionary<string, object> { ["type"] = "application", ["bom-ref"] = "chain-root", ["name"] = "dsa-chain-app", ["version"] = "1.0.0" } },
            components,
            dependencies
        });
        using var database = new TestDatabase();

        int runId;
        using (var db = database.CreateContext())
        {
            var options = Options.Create(new SbomUploadOptions());
            var result = await new SbomImportService(db, new SbomFileValidator(options), new CycloneDxParser(options),
                new DependencyGraphAnalyzer(), NullLogger<SbomImportService>.Instance).ImportAsync(new SbomImportRequest
            {
                ProjectName = "Long chain",
                FileName = "chain-10000.json",
                Length = json.Length,
                OpenReadStream = () => SampleFiles.FromString(json)
            });

            Assert.True(result.Success, string.Join("; ", result.Errors));
            runId = result.AnalysisRunId!.Value;
        }

        using var check = database.CreateContext();
        var run = await check.AnalysisRuns.Include(r => r.Components).SingleAsync(r => r.Id == runId);
        Assert.Equal(ComponentCount + 1, run.Components.Count);
        Assert.Equal(ComponentCount, await check.Dependencies.CountAsync()); // root edge + 9,999 chain edges
        Assert.Equal(ComponentCount, run.Components.Single(c => c.BomRef == $"c{ComponentCount - 1}").Depth);
        Assert.Equal(1, run.Components.Single(c => c.BomRef == "c0").Depth);
    }
}
