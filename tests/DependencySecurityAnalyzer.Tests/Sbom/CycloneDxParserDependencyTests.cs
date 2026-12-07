using DependencySecurityAnalyzer.Web.Models.Sbom;
using DependencySecurityAnalyzer.Web.Services.Sbom;
using Microsoft.Extensions.Options;

namespace DependencySecurityAnalyzer.Tests.Sbom;

/// <summary>Tests for reading the CycloneDX "dependencies" section (Day 3).</summary>
public class CycloneDxParserDependencyTests
{
    private static SbomParseResult ParseJson(string json, int maxDependencies = 100_000)
    {
        var parser = new CycloneDxParser(Options.Create(new SbomUploadOptions { MaxDependencies = maxDependencies }));
        using var stream = SampleFiles.FromString(json);
        return parser.Parse(stream);
    }

    private static SbomParseResult ParseSample(string fileName)
    {
        var parser = new CycloneDxParser(Options.Create(new SbomUploadOptions()));
        using var stream = SampleFiles.Open(fileName);
        return parser.Parse(stream);
    }

    /// <summary>A minimal valid SBOM with root "app", component "a", and the given dependencies JSON.</summary>
    private static string Sbom(string dependenciesJson) => $$"""
        {
          "bomFormat": "CycloneDX",
          "specVersion": "1.5",
          "metadata": { "component": { "bom-ref": "app", "name": "app" } },
          "components": [ { "bom-ref": "a", "name": "a", "version": "1.0" } ]
          {{(dependenciesJson.Length == 0 ? "" : ", \"dependencies\": " + dependenciesJson)}}
        }
        """;

    [Fact]
    public void ValidSample_DependenciesAreRead()
    {
        var result = ParseSample("valid-cyclonedx-1.5.json");

        Assert.True(result.Success);
        Assert.True(result.Sbom!.HasDependencySection);
        Assert.Equal(2, result.Sbom.Dependencies.Count);

        var root = result.Sbom.Dependencies[0];
        Assert.Equal("demo-shop-api", root.Ref);
        Assert.Equal(new[] { "pkg:npm/express@4.17.1", "pkg:npm/lodash@4.17.20" }, root.DependsOn);
    }

    [Fact]
    public void ComplexSample_IsAccepted_AndKeepsEntriesAsDeclared()
    {
        var result = ParseSample("graph-complex.json");

        Assert.True(result.Success);
        Assert.Equal(11, result.Sbom!.Components.Count);
        Assert.Equal(10, result.Sbom.Dependencies.Count);           // parser does not merge or filter
        Assert.Equal(4, result.Sbom.Dependencies[0].DependsOn.Count); // including the duplicate edge
    }

    [Fact]
    public void MissingDependenciesSection_IsAcceptedWithWarning()
    {
        var result = ParseJson(Sbom(""));

        Assert.True(result.Success);
        Assert.False(result.Sbom!.HasDependencySection);
        Assert.Empty(result.Sbom.Dependencies);
        Assert.Contains(result.Warnings, w => w.Contains("nema sekciju \"dependencies\""));
    }

    [Fact]
    public void NullDependencies_IsTreatedAsMissing()
    {
        var result = ParseJson(Sbom("null"));

        Assert.True(result.Success);
        Assert.False(result.Sbom!.HasDependencySection);
    }

    [Fact]
    public void EmptyDependenciesArray_IsAPresentButEmptySection()
    {
        var result = ParseJson(Sbom("[]"));

        Assert.True(result.Success);
        Assert.True(result.Sbom!.HasDependencySection);
        Assert.Empty(result.Sbom.Dependencies);
        Assert.DoesNotContain(result.Warnings, w => w.Contains("sekciju \"dependencies\""));
    }

    [Fact]
    public void EntryWithoutDependsOn_IsALeaf()
    {
        var result = ParseJson(Sbom("""[ { "ref": "a" }, { "ref": "app", "dependsOn": null } ]"""));

        Assert.True(result.Success);
        Assert.All(result.Sbom!.Dependencies, d => Assert.Empty(d.DependsOn));
    }

    [Fact]
    public void UnknownReferences_AreNotAParserError()
    {
        // Matching references to components is the graph analyzer's job (it reports warnings).
        var result = ParseJson(Sbom("""[ { "ref": "nobody", "dependsOn": ["ghost"] } ]"""));

        Assert.True(result.Success);
        Assert.Equal("nobody", result.Sbom!.Dependencies.Single().Ref);
    }

    [Fact]
    public void ReferencesAreNotTrimmed()
    {
        var result = ParseJson(Sbom("""[ { "ref": "app", "dependsOn": [" a "] } ]"""));

        Assert.Equal(" a ", result.Sbom!.Dependencies.Single().DependsOn.Single());
    }

    [Fact]
    public void OtherProperties_LikeProvides_AreIgnored()
    {
        var result = ParseJson(Sbom("""[ { "ref": "app", "dependsOn": ["a"], "provides": ["a"] } ]"""));

        Assert.True(result.Success);
        Assert.Equal(new[] { "a" }, result.Sbom!.Dependencies.Single().DependsOn);
    }

    // ----- Invalid structure: the whole SBOM is rejected (same rule as Day 2) -----

    [Theory]
    [InlineData("{}", "\"dependencies\" mora biti niz")]
    [InlineData("\"app\"", "\"dependencies\" mora biti niz")]
    [InlineData("[ \"app\" ]", "svaka stavka mora biti JSON objekat")]
    [InlineData("[ { \"dependsOn\": [\"a\"] } ]", "\"ref\" je obavezan")]
    [InlineData("[ { \"ref\": \"\" } ]", "\"ref\" je obavezan")]
    [InlineData("[ { \"ref\": 5 } ]", "\"ref\" mora biti string")]
    [InlineData("[ { \"ref\": \"app\", \"dependsOn\": \"a\" } ]", "\"dependsOn\" mora biti niz")]
    [InlineData("[ { \"ref\": \"app\", \"dependsOn\": [1] } ]", "samo neprazne stringove")]
    [InlineData("[ { \"ref\": \"app\", \"dependsOn\": [\"\"] } ]", "samo neprazne stringove")]
    [InlineData("[ { \"ref\": \"app\", \"dependsOn\": [null] } ]", "samo neprazne stringove")]
    public void InvalidDependencyStructure_IsRejected(string dependenciesJson, string expectedMessage)
    {
        var result = ParseJson(Sbom(dependenciesJson));

        Assert.False(result.Success);
        Assert.Contains(expectedMessage, Assert.Single(result.Errors));
    }

    [Fact]
    public void InvalidDependenciesSample_IsRejected()
    {
        var result = ParseSample("invalid-dependencies.json");

        Assert.False(result.Success);
    }

    [Fact]
    public void TooLongReference_IsRejected()
    {
        var longRef = new string('r', 1001);
        var result = ParseJson(Sbom($$"""[ { "ref": "app", "dependsOn": ["{{longRef}}"] } ]"""));

        Assert.False(result.Success);
        Assert.Contains("duže od 1000", result.Errors.Single());
    }

    [Fact]
    public void TooManyDependencyReferences_AreRejected()
    {
        var result = ParseJson(Sbom("""[ { "ref": "app", "dependsOn": ["a", "a", "a"] } ]"""), maxDependencies: 2);

        Assert.False(result.Success);
        Assert.Contains("više od 2 referenci zavisnosti", result.Errors.Single());
    }

    [Fact]
    public void ConflictingBomRefs_AreRejected_EvenWithDependencies()
    {
        // Two different packages with the same bom-ref must not be merged, even when dependencies exist.
        var json = """
            {
              "bomFormat": "CycloneDX",
              "specVersion": "1.5",
              "metadata": { "component": { "bom-ref": "app", "name": "app" } },
              "components": [
                { "bom-ref": "x", "name": "lodash", "version": "1.0" },
                { "bom-ref": "x", "name": "express", "version": "2.0" }
              ],
              "dependencies": [ { "ref": "app", "dependsOn": ["x"] } ]
            }
            """;

        var result = ParseJson(json);

        Assert.False(result.Success);
        Assert.Contains("koriste različite komponente", result.Errors.Single());
    }
}
