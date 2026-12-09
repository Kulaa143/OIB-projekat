using DependencySecurityAnalyzer.Web.Models.Sbom;
using DependencySecurityAnalyzer.Web.Services.Sbom;
using Microsoft.Extensions.Options;

namespace DependencySecurityAnalyzer.Tests.Sbom;

public class CycloneDxParserTests
{
    private static CycloneDxParser CreateParser(int maxComponents = 10_000) =>
        new(Options.Create(new SbomUploadOptions { MaxComponents = maxComponents }));

    private static SbomParseResult ParseSample(string fileName)
    {
        using var stream = SampleFiles.Open(fileName);
        return CreateParser().Parse(stream);
    }

    private static SbomParseResult ParseJson(string json, int maxComponents = 10_000)
    {
        using var stream = SampleFiles.FromString(json);
        return CreateParser(maxComponents).Parse(stream);
    }

    // ----- Valid documents -----

    [Fact]
    public void ValidSbom_ExtractsAllComponentsAndFields()
    {
        var result = ParseSample("valid-cyclonedx-1.5.json");

        Assert.True(result.Success);
        var sbom = result.Sbom!;
        Assert.Equal("1.5", sbom.SpecVersion);
        Assert.Equal(6, sbom.Components.Count); // 5 top-level + 1 nested

        Assert.NotNull(sbom.RootComponent);
        Assert.Equal("demo-shop-api", sbom.RootComponent!.Name);
        Assert.Equal("application", sbom.RootComponent.Type);

        var lodash = sbom.Components.Single(c => c.Name == "lodash");
        Assert.Equal("4.17.20", lodash.Version);
        Assert.Equal("library", lodash.Type);
        Assert.Equal("pkg:npm/lodash@4.17.20", lodash.Purl);
        Assert.Equal("pkg:npm/lodash@4.17.20", lodash.Key);
        Assert.True(lodash.HasOriginalBomRef);
        Assert.Equal("npm", lodash.Ecosystem);
    }

    [Fact]
    public void ValidSbom_NestedComponentsAreFlattened()
    {
        var result = ParseSample("valid-cyclonedx-1.5.json");

        Assert.Contains(result.Sbom!.Components, c => c.Name == "body-parser");
    }

    [Fact]
    public void ValidSbom_EcosystemsAreDerivedFromPurl()
    {
        var components = ParseSample("valid-cyclonedx-1.5.json").Sbom!.Components;

        Assert.Equal("PyPI", components.Single(c => c.Name == "requests").Ecosystem);
        Assert.Equal("NuGet", components.Single(c => c.Name == "Newtonsoft.Json").Ecosystem);
        Assert.Equal("Maven", components.Single(c => c.Name == "jackson-databind").Ecosystem);
    }

    [Fact]
    public void EmptySbom_IsAcceptedWithWarning()
    {
        var result = ParseSample("empty-sbom.json");

        Assert.True(result.Success);
        Assert.Empty(result.Sbom!.Components);
        Assert.Contains(result.Warnings, w => w.Contains("ne sadrži komponente"));
    }

    [Fact]
    public void SbomWithoutComponentsProperty_IsAcceptedWithWarning()
    {
        var result = ParseJson("""{ "bomFormat": "CycloneDX", "specVersion": "1.6" }""");

        Assert.True(result.Success);
        Assert.Empty(result.Sbom!.Components);
        Assert.Null(result.Sbom.RootComponent);
        Assert.Contains(result.Warnings, w => w.Contains("metadata.component"));
    }

    [Theory]
    [InlineData("1.4")]
    [InlineData("1.5")]
    [InlineData("1.6")]
    [InlineData("1.7")]
    public void SupportedVersions_AreAccepted(string version)
    {
        var result = ParseJson($$"""{ "bomFormat": "CycloneDX", "specVersion": "{{version}}", "components": [] }""");

        Assert.True(result.Success);
    }

    // ----- Optional fields -----

    [Fact]
    public void MissingOptionalFields_DoNotCrash_AndAreNull()
    {
        var result = ParseSample("missing-optional-fields.json");

        Assert.True(result.Success);
        var components = result.Sbom!.Components;
        Assert.Equal(5, components.Count);

        var onlyName = components.Single(c => c.Name == "only-name-component");
        Assert.Null(onlyName.Version);
        Assert.Null(onlyName.Type);
        Assert.Null(onlyName.Purl);
        Assert.Null(onlyName.Ecosystem);
        Assert.False(onlyName.HasOriginalBomRef);
        Assert.Equal("only-name-component", onlyName.Key);
    }

    [Fact]
    public void MissingBomRef_FallsBackToPurl_ThenNameAtVersion()
    {
        var components = ParseSample("missing-optional-fields.json").Sbom!.Components;

        Assert.Equal("pkg:npm/minimist@1.2.5", components.Single(c => c.Name == "minimist").Key);
        Assert.Equal("name-and-version@2.0.0", components.Single(c => c.Name == "name-and-version").Key);
    }

    [Fact]
    public void MissingBomRef_ProducesWarning()
    {
        var result = ParseSample("missing-optional-fields.json");

        Assert.Contains(result.Warnings, w => w.Contains("bez bom-ref vrednosti"));
    }

    [Fact]
    public void InvalidPurl_IsIgnoredWithWarning()
    {
        var result = ParseSample("missing-optional-fields.json");

        var component = result.Sbom!.Components.Single(c => c.Name == "bad-purl-component");
        Assert.Null(component.Purl);
        Assert.Null(component.Ecosystem);
        Assert.Contains(result.Warnings, w => w.Contains("neispravan PURL"));
    }

    [Fact]
    public void UnknownPurlType_GivesNullEcosystem()
    {
        var component = ParseSample("missing-optional-fields.json").Sbom!.Components
            .Single(c => c.Name == "unknown-ecosystem");

        Assert.Equal("pkg:generic/unknown-ecosystem@3.1.0", component.Purl);
        Assert.Null(component.Ecosystem);
    }

    // ----- Duplicates -----

    [Fact]
    public void IdenticalDuplicates_AreRemovedWithWarning()
    {
        var result = ParseSample("duplicate-bom-refs.json");

        Assert.True(result.Success);
        Assert.Equal(2, result.Sbom!.Components.Count);
        Assert.Single(result.Sbom.Components, c => c.Name == "lodash");
        Assert.Single(result.Sbom.Components, c => c.Name == "minimist");
        Assert.Contains(result.Warnings, w => w.Contains("(isti identifikator i isti paket): 2"));
    }

    [Fact]
    public void SameBomRefForDifferentPackages_IsRejected()
    {
        var result = ParseSample("conflicting-bom-refs.json");

        Assert.False(result.Success);
        Assert.Contains(result.Errors, e => e.Contains("component-1") && e.Contains("moraju biti jedinstvene"));
    }

    [Fact]
    public void ComponentWithSameKeyAsRoot_IsTreatedAsDuplicate()
    {
        var result = ParseJson("""
        {
          "bomFormat": "CycloneDX", "specVersion": "1.5",
          "metadata": { "component": { "bom-ref": "app", "name": "app", "version": "1.0" } },
          "components": [ { "bom-ref": "app", "name": "app", "version": "1.0" } ]
        }
        """);

        Assert.True(result.Success);
        Assert.Empty(result.Sbom!.Components);
    }

    // ----- Invalid documents -----

    [Fact]
    public void InvalidJson_IsRejected()
    {
        var result = ParseSample("invalid-json.json");

        Assert.False(result.Success);
        Assert.Null(result.Sbom);
        Assert.Contains(result.Errors, e => e.StartsWith("Fajl nije ispravan JSON"));
    }

    /// <summary>
    /// Phase 8 (audit finding S2): bytes 0xC3 0x28 are not valid UTF-8. The parser must reject the file
    /// with a clear message instead of throwing (which ended in HTTP 500), wherever the bad string is.
    /// </summary>
    [Theory]
    [InlineData("{\"bomFormat\":\"Cyclone\u0001\",\"specVersion\":\"1.5\"}")]
    [InlineData("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"components\":[{\"bom-ref\":\"a\",\"name\":\"bad-\u0001\",\"version\":\"1\"}]}")]
    [InlineData("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"components\":[{\"bom-ref\":\"a\",\"name\":\"a\",\"version\":\"1\"}],\"dependencies\":[{\"ref\":\"a\",\"dependsOn\":[\"x\u0001\"]}]}")]
    public void InvalidUtf8_IsRejectedWithMessage(string template)
    {
        // \u0001 marks where the two invalid bytes are inserted.
        var parts = template.Split('\u0001');
        var bytes = System.Text.Encoding.UTF8.GetBytes(parts[0])
            .Concat(new byte[] { 0xC3, 0x28 })
            .Concat(System.Text.Encoding.UTF8.GetBytes(parts[1]))
            .ToArray();

        var result = CreateParser().Parse(new MemoryStream(bytes));

        Assert.False(result.Success);
        Assert.Null(result.Sbom);
        Assert.Contains(result.Errors, e => e.Contains("UTF-8"));
    }

    [Fact]
    public void UnsupportedVersion_IsRejected()
    {
        var result = ParseSample("unsupported-version.json");

        Assert.False(result.Success);
        Assert.Contains(result.Errors, e => e.Contains("Nepodržana CycloneDX verzija \"1.2\""));
    }

    [Fact]
    public void ValidJsonButNotCycloneDx_IsRejected()
    {
        var result = ParseSample("not-cyclonedx.json");

        Assert.False(result.Success);
        Assert.Contains(result.Errors, e => e.Contains("nije CycloneDX SBOM"));
    }

    [Theory]
    [InlineData("[]")]
    [InlineData("\"text\"")]
    [InlineData("42")]
    public void TopLevelValueNotObject_IsRejected(string json)
    {
        var result = ParseJson(json);

        Assert.False(result.Success);
        Assert.Contains(result.Errors, e => e.Contains("nije CycloneDX SBOM"));
    }

    [Fact]
    public void SpdxStyleFormat_IsRejected()
    {
        var result = ParseJson("""{ "bomFormat": "SPDX", "specVersion": "1.5" }""");

        Assert.False(result.Success);
    }

    [Fact]
    public void MissingSpecVersion_IsRejected()
    {
        var result = ParseJson("""{ "bomFormat": "CycloneDX", "components": [] }""");

        Assert.False(result.Success);
        Assert.Contains(result.Errors, e => e.Contains("specVersion"));
    }

    [Fact]
    public void ComponentsNotArray_IsRejected()
    {
        var result = ParseJson("""{ "bomFormat": "CycloneDX", "specVersion": "1.5", "components": {} }""");

        Assert.False(result.Success);
        Assert.Contains(result.Errors, e => e.Contains("\"components\" mora biti niz"));
    }

    [Fact]
    public void ComponentWithoutName_IsRejected()
    {
        var result = ParseJson("""{ "bomFormat": "CycloneDX", "specVersion": "1.5", "components": [ { "version": "1.0" } ] }""");

        Assert.False(result.Success);
        Assert.Contains(result.Errors, e => e.Contains("components[0]") && e.Contains("\"name\" je obavezan"));
    }

    [Fact]
    public void FieldWithWrongType_IsRejected()
    {
        var result = ParseJson("""{ "bomFormat": "CycloneDX", "specVersion": "1.5", "components": [ { "name": "x", "version": 5 } ] }""");

        Assert.False(result.Success);
        Assert.Contains(result.Errors, e => e.Contains("\"version\" mora biti string"));
    }

    [Fact]
    public void TooManyComponents_IsRejected()
    {
        var result = ParseJson(
            """{ "bomFormat": "CycloneDX", "specVersion": "1.5", "components": [ { "name": "a" }, { "name": "b" }, { "name": "c" } ] }""",
            maxComponents: 2);

        Assert.False(result.Success);
        Assert.Contains(result.Errors, e => e.Contains("prelazi podržano ograničenje"));
    }

    [Fact]
    public void TooLongName_IsRejected()
    {
        var longName = new string('a', 301);
        var result = ParseJson($$"""{ "bomFormat": "CycloneDX", "specVersion": "1.5", "components": [ { "name": "{{longName}}" } ] }""");

        Assert.False(result.Success);
        Assert.Contains(result.Errors, e => e.Contains("duže od 300"));
    }

    [Fact]
    public void ExcessiveNesting_IsRejectedSafely()
    {
        var json = new string('[', 200) + new string(']', 200);

        var result = ParseJson(json);

        Assert.False(result.Success);
    }
}
