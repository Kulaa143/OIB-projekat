using DependencySecurityAnalyzer.Web.Data;
using DependencySecurityAnalyzer.Web.Models.Sbom;
using DependencySecurityAnalyzer.Web.Services.Graph;
using DependencySecurityAnalyzer.Web.Services.Sbom;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace DependencySecurityAnalyzer.Tests.Sbom;

/// <summary>
/// Phase 1: CycloneDX 1.7 and real SBOMs produced by Syft (Anchore, Apache-2.0).
///
/// The two Syft samples are unmodified copies of Syft's own test fixtures (see Samples/third-party/syft).
/// Neither of them has a "dependencies" section, so they also confirm that the existing
/// "unknown depth" logic does not invent edges, depths or paths.
/// </summary>
public class SyftCycloneDxCompatibilityTests
{
    private const string GoModuleSample = "syft-go-module-1.7.json";
    private const string OsPackagesSample = "syft-os-packages-1.7.json";

    private static CycloneDxParser CreateParser() => new(Options.Create(new SbomUploadOptions()));

    private static SbomParseResult ParseSample(string fileName)
    {
        using var stream = SampleFiles.Open(fileName);
        return CreateParser().Parse(stream);
    }

    private static SbomParseResult ParseJson(string json)
    {
        using var stream = SampleFiles.FromString(json);
        return CreateParser().Parse(stream);
    }

    private static async Task<int> ImportSampleAsync(TestDatabase database, string sample)
    {
        using var db = database.CreateContext();
        var options = Options.Create(new SbomUploadOptions());
        var service = new SbomImportService(db, new SbomFileValidator(options), new CycloneDxParser(options),
            new DependencyGraphAnalyzer(), NullLogger<SbomImportService>.Instance);

        var result = await service.ImportAsync(new SbomImportRequest
        {
            ProjectName = "Syft Demo",
            FileName = sample,
            Length = SampleFiles.LengthOf(sample),
            OpenReadStream = () => SampleFiles.Open(sample)
        });

        Assert.True(result.Success, string.Join("; ", result.Errors));
        return result.AnalysisRunId!.Value;
    }

    // ----- Version boundaries -----

    [Theory]
    [InlineData("1.3")]
    [InlineData("1.8")]
    [InlineData("2.0")]
    public void VersionsOutsideSupportedRange_AreRejected(string version)
    {
        var result = ParseJson($$"""{ "bomFormat": "CycloneDX", "specVersion": "{{version}}", "components": [] }""");

        Assert.False(result.Success);
        Assert.Contains(result.Errors, e => e.Contains("1.4, 1.5, 1.6, 1.7"));
    }

    // ----- Syft Go module sample (CycloneDX 1.7) -----

    [Fact]
    public void SyftGoModule_IsAcceptedAsVersion17()
    {
        var result = ParseSample(GoModuleSample);

        Assert.True(result.Success, string.Join("; ", result.Errors));
        Assert.Equal("1.7", result.Sbom!.SpecVersion);
    }

    [Fact]
    public void SyftGoModule_ExtractsComponentPurlAndEcosystem()
    {
        var component = Assert.Single(ParseSample(GoModuleSample).Sbom!.Components);

        Assert.Equal("github.com/wagoodman/go-partybus", component.Name);
        Assert.Equal("v0.0.0-20230516145632-8ccac152c651", component.Version);
        Assert.Equal("library", component.Type);
        Assert.Equal("pkg:golang/github.com/wagoodman/go-partybus@v0.0.0-20230516145632-8ccac152c651", component.Purl);
        Assert.Equal("Go", component.Ecosystem);
        // Syft's bom-ref contains a "?package-id=" qualifier; it is kept as an opaque identifier.
        Assert.Equal("pkg:golang/github.com/wagoodman/go-partybus@v0.0.0-20230516145632-8ccac152c651?package-id=2ff71a67fb024c86", component.Key);
        Assert.True(component.HasOriginalBomRef);
    }

    [Fact]
    public void SyftGoModule_RootIsTheScannedFile()
    {
        var root = ParseSample(GoModuleSample).Sbom!.RootComponent;

        Assert.NotNull(root);
        Assert.Equal("go.mod", root!.Name);
        Assert.Equal("file", root.Type);
        Assert.Equal("a0ff99a6af10f11f", root.Key);
        // Syft puts a file digest into "version" (78 characters); it must fit and stay unchanged.
        Assert.Equal("sha256:sha256:dc333f342905248a52e424d8dfd061251d01867d01a4f9d7397144a775ff9ebd", root.Version);
    }

    // ----- Syft OS packages sample (CycloneDX 1.7) -----

    [Fact]
    public void SyftOsPackages_KeepsPurlButLeavesEcosystemUnknown()
    {
        var result = ParseSample(OsPackagesSample);

        Assert.True(result.Success, string.Join("; ", result.Errors));
        Assert.Equal(6, result.Sbom!.Components.Count);
        Assert.All(result.Sbom.Components, c => Assert.StartsWith("pkg:", c.Purl));
        // deb/rpm/apk/alpm have no mapping in EcosystemResolver: the ecosystem is not guessed.
        Assert.All(result.Sbom.Components, c => Assert.Null(c.Ecosystem));
        Assert.Contains(result.Sbom.Components, c => c.Name == "busybox" && c.Version == "1.35.0-r17");
    }

    // ----- No "dependencies" section: nothing may be invented -----

    [Theory]
    [InlineData(GoModuleSample)]
    [InlineData(OsPackagesSample)]
    public void SyftSamples_WithoutDependencySection_ProduceNoDependencies(string sample)
    {
        var result = ParseSample(sample);

        Assert.True(result.Success);
        Assert.False(result.Sbom!.HasDependencySection);
        Assert.Empty(result.Sbom.Dependencies);
        Assert.Contains(result.Warnings, w => w.Contains("nema sekciju \"dependencies\""));
    }

    [Theory]
    [InlineData(GoModuleSample, 1)]
    [InlineData(OsPackagesSample, 6)]
    public async Task SyftImport_SavesNoEdges_AndAllDepthsUnknown(string sample, int componentCount)
    {
        using var database = new TestDatabase();
        var runId = await ImportSampleAsync(database, sample);

        using var db = database.CreateContext();
        var run = await db.AnalysisRuns.Include(r => r.Components).SingleAsync(r => r.Id == runId);

        Assert.Equal("1.7", run.SbomSpecVersion);
        Assert.False(run.HasDependencyData);
        Assert.Empty(db.Dependencies);
        var nonRoot = run.Components.Where(c => !c.IsRoot).ToList();
        Assert.Equal(componentCount, nonRoot.Count);
        Assert.All(nonRoot, c => Assert.Null(c.Depth));
    }

    [Fact]
    public async Task SyftImport_GraphHasNoEdgesDepthsOrPaths()
    {
        using var database = new TestDatabase();
        var runId = await ImportSampleAsync(database, OsPackagesSample);

        using var db = database.CreateContext();
        var graph = await new ComponentGraphService(db, new DependencyGraphAnalyzer()).GetGraphAsync(runId);

        Assert.NotNull(graph);
        Assert.False(graph!.HasDependencyData);
        Assert.Empty(graph.Edges);
        Assert.Equal(0, graph.Statistics.Edges);
        Assert.Equal(0, graph.Statistics.Direct);
        Assert.Equal(0, graph.Statistics.Transitive);
        Assert.Equal(0, graph.Statistics.MaxDepth);

        var nonRoot = graph.Nodes.Where(n => !n.IsRoot).ToList();
        Assert.Equal(6, nonRoot.Count);
        Assert.All(nonRoot, n =>
        {
            Assert.Null(n.Depth);
            Assert.Equal(0, n.ParentCount);
            Assert.Equal(0, n.ChildCount);
            Assert.Empty(n.ShortestPath);
        });
    }
}
