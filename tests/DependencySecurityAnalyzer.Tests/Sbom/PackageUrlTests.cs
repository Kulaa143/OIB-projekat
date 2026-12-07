using DependencySecurityAnalyzer.Web.Services.Sbom;

namespace DependencySecurityAnalyzer.Tests.Sbom;

public class PackageUrlTests
{
    [Fact]
    public void Simple_ReadsTypeNameAndVersion()
    {
        Assert.True(PackageUrl.TryParse("pkg:npm/lodash@4.17.20", out var purl));
        Assert.Equal(new PackageUrl("npm", null, "lodash", "4.17.20"), purl);
    }

    [Fact]
    public void Maven_NamespaceIsGroupId_QualifiersIgnored()
    {
        Assert.True(PackageUrl.TryParse("pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8?type=jar", out var purl));
        Assert.Equal("maven", purl!.Type);
        Assert.Equal("com.fasterxml.jackson.core", purl.Namespace);
        Assert.Equal("jackson-databind", purl.Name);
        Assert.Equal("2.9.8", purl.Version);
    }

    [Theory]
    [InlineData("pkg:npm/%40babel/core@7.0.0")]
    [InlineData("pkg:npm/@babel/core@7.0.0")]
    public void NpmScope_EncodedOrLiteral_IsDecoded(string value)
    {
        Assert.True(PackageUrl.TryParse(value, out var purl));
        Assert.Equal("@babel", purl!.Namespace);
        Assert.Equal("core", purl.Name);
        Assert.Equal("7.0.0", purl.Version);
    }

    [Fact]
    public void Golang_MultiSegmentNamespace()
    {
        Assert.True(PackageUrl.TryParse("pkg:golang/github.com/gin-gonic/gin@v1.9.0", out var purl));
        Assert.Equal("github.com/gin-gonic", purl!.Namespace);
        Assert.Equal("gin", purl.Name);
        Assert.Equal("v1.9.0", purl.Version);
    }

    [Fact]
    public void SubpathAndUppercaseType_AreHandled()
    {
        Assert.True(PackageUrl.TryParse("PKG:NPM/lodash@4.17.20#lib/x.js", out var purl));
        Assert.Equal("npm", purl!.Type);
        Assert.Equal("lodash", purl.Name);
    }

    [Fact]
    public void ScopeWithoutVersion_IsNotReadAsVersion()
    {
        Assert.True(PackageUrl.TryParse("pkg:npm/@babel/core", out var purl));
        Assert.Equal("@babel", purl!.Namespace);
        Assert.Null(purl.Version);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("npm/lodash@1.0.0")]        // no scheme
    [InlineData("pkg:npm")]                 // no name
    [InlineData("pkg:npm/lodash@")]         // empty version
    [InlineData("pkg:1npm/lodash@1.0.0")]   // type must start with a letter
    [InlineData("pkg:np m/lodash@1.0.0")]   // invalid character in type
    public void Invalid_IsRejected(string? value)
    {
        Assert.False(PackageUrl.TryParse(value, out var purl));
        Assert.Null(purl);
    }
}
