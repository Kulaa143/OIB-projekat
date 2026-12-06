using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services.Osv;
using DependencySecurityAnalyzer.Web.Services.Sbom;

namespace DependencySecurityAnalyzer.Tests.Osv;

public class OsvPackageQueryBuilderTests
{
    /// <summary>Creates a component the way the importer does (ecosystem from EcosystemResolver).</summary>
    private static Component ComponentFor(string? purl, string? version, string name = "pkg") => new()
    {
        BomRef = purl ?? name,
        Name = name,
        Version = version,
        Purl = purl,
        Ecosystem = EcosystemResolver.FromPurl(purl)
    };

    private static OsvPackageQuery QueryFor(string? purl, string? version)
    {
        var result = OsvPackageQueryBuilder.Build(ComponentFor(purl, version));
        Assert.Null(result.NotQueryableReason);
        return result.Query!;
    }

    private static string ReasonFor(Component component)
    {
        var result = OsvPackageQueryBuilder.Build(component);
        Assert.Null(result.Query);
        Assert.False(string.IsNullOrWhiteSpace(result.NotQueryableReason));
        return result.NotQueryableReason!;
    }

    [Fact]
    public void Maven_NameIsGroupIdColonArtifactId()
    {
        var query = QueryFor("pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8", "2.9.8");
        Assert.Equal(new OsvPackageQuery("Maven", "com.fasterxml.jackson.core:jackson-databind", "2.9.8"), query);
    }

    [Fact]
    public void Maven_WithoutGroupId_IsNotQueryable()
    {
        // Querying OSV with only "jackson-databind" returns an EMPTY answer (a false "no vulnerabilities").
        ReasonFor(ComponentFor("pkg:maven/jackson-databind@2.9.8", "2.9.8"));
    }

    [Theory]
    [InlineData("pkg:npm/%40babel/core@7.0.0")]
    [InlineData("pkg:npm/@babel/core@7.0.0")]
    public void NpmScope_IsKeptInName(string purl)
    {
        var query = QueryFor(purl, "7.0.0");
        Assert.Equal("npm", query.Ecosystem);
        Assert.Equal("@babel/core", query.Name);
    }

    [Fact]
    public void Npm_WithoutScope()
    {
        Assert.Equal("lodash", QueryFor("pkg:npm/lodash@4.17.20", "4.17.20").Name);
    }

    [Fact]
    public void Npm_NamespaceWithoutAt_IsNotQueryable()
    {
        ReasonFor(ComponentFor("pkg:npm/babel/core@7.0.0", "7.0.0"));
    }

    [Fact]
    public void Go_NameIsFullModulePath()
    {
        var query = QueryFor("pkg:golang/github.com/gin-gonic/gin@v1.9.0", "v1.9.0");
        Assert.Equal(new OsvPackageQuery("Go", "github.com/gin-gonic/gin", "v1.9.0"), query);
    }

    [Fact]
    public void Go_WithoutNamespace_IsNotQueryable()
    {
        ReasonFor(ComponentFor("pkg:golang/gin@v1.9.0", "v1.9.0"));
    }

    [Fact]
    public void Packagist_NameIsVendorSlashPackage()
    {
        var query = QueryFor("pkg:composer/laravel/framework@8.0.0", "8.0.0");
        Assert.Equal(new OsvPackageQuery("Packagist", "laravel/framework", "8.0.0"), query);
    }

    [Fact]
    public void Packagist_WithoutVendor_IsNotQueryable()
    {
        ReasonFor(ComponentFor("pkg:composer/framework@8.0.0", "8.0.0"));
    }

    [Theory]
    [InlineData("pkg:pypi/requests@2.25.0", "PyPI", "requests")]
    [InlineData("pkg:nuget/Newtonsoft.Json@12.0.1", "NuGet", "Newtonsoft.Json")]
    [InlineData("pkg:cargo/serde@1.0.0", "crates.io", "serde")]
    public void OtherEcosystems_UseName(string purl, string ecosystem, string name)
    {
        var query = QueryFor(purl, purl[(purl.LastIndexOf('@') + 1)..]);
        Assert.Equal(ecosystem, query.Ecosystem);
        Assert.Equal(name, query.Name);
    }

    [Fact]
    public void OtherEcosystem_WithUnexpectedNamespace_IsNotQueryable()
    {
        ReasonFor(ComponentFor("pkg:pypi/somegroup/requests@2.25.0", "2.25.0"));
    }

    [Fact]
    public void NoPurl_IsNotQueryable()
    {
        Assert.Contains("PURL", ReasonFor(ComponentFor(null, "1.0.0")));
    }

    [Fact]
    public void InvalidPurl_IsNotQueryable()
    {
        var component = ComponentFor("pkg:npm", "1.0.0");
        component.Ecosystem = "npm";
        ReasonFor(component);
    }

    [Fact]
    public void UnsupportedEcosystem_IsNotQueryable()
    {
        ReasonFor(ComponentFor("pkg:generic/openssl@1.1.1", "1.1.1"));
    }

    [Fact]
    public void EcosystemNotMatchingPurlType_IsNotQueryable()
    {
        var component = ComponentFor("pkg:npm/lodash@4.17.20", "4.17.20");
        component.Ecosystem = "PyPI";
        ReasonFor(component);
    }

    [Fact]
    public void NoVersionAnywhere_IsNotQueryable()
    {
        ReasonFor(ComponentFor("pkg:npm/lodash", null));
    }

    [Fact]
    public void VersionOnlyInPurl_IsUsed()
    {
        Assert.Equal("4.17.20", QueryFor("pkg:npm/lodash@4.17.20", null).Version);
    }

    [Fact]
    public void VersionOnlyInComponent_IsUsed()
    {
        Assert.Equal("4.17.20", QueryFor("pkg:npm/lodash", "4.17.20").Version);
    }

    [Fact]
    public void DifferentVersions_InSbomAndPurl_AreNotQueryable()
    {
        ReasonFor(ComponentFor("pkg:npm/lodash@4.17.20", "4.17.21"));
    }

    [Fact]
    public void SamePackageAndVersion_HaveSameKey()
    {
        var a = QueryFor("pkg:npm/lodash@4.17.20", "4.17.20");
        var b = QueryFor("pkg:npm/lodash@4.17.20?foo=bar", "4.17.20");
        var c = QueryFor("pkg:npm/lodash@4.17.21", "4.17.21");
        Assert.Equal(a.Key, b.Key);
        Assert.NotEqual(a.Key, c.Key);
    }
}
