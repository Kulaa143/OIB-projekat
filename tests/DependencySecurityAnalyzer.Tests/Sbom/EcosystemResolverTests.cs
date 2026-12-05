using DependencySecurityAnalyzer.Web.Services.Sbom;

namespace DependencySecurityAnalyzer.Tests.Sbom;

public class EcosystemResolverTests
{
    [Theory]
    [InlineData("pkg:npm/lodash@4.17.20", "npm")]
    [InlineData("pkg:npm/%40babel/core@7.0.0", "npm")]
    [InlineData("pkg:pypi/requests@2.25.0", "PyPI")]
    [InlineData("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "Maven")]
    [InlineData("pkg:nuget/Newtonsoft.Json@12.0.1", "NuGet")]
    [InlineData("pkg:golang/github.com/gin-gonic/gin@v1.6.0", "Go")]
    [InlineData("pkg:cargo/serde@1.0.0", "crates.io")]
    [InlineData("pkg:gem/rails@6.0.0", "RubyGems")]
    [InlineData("pkg:composer/laravel/framework@8.0.0", "Packagist")]
    [InlineData("PKG:NPM/lodash@4.17.20", "npm")] // scheme and type are case-insensitive
    public void KnownPurlTypes_MapToOsvEcosystem(string purl, string expected)
    {
        Assert.Equal(expected, EcosystemResolver.FromPurl(purl));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("lodash")]
    [InlineData("pkg:")]
    [InlineData("pkg:npm")]
    [InlineData("pkg:generic/something@1.0")]
    [InlineData("pkg:deb/debian/openssl@1.1.1")] // OS packages need a distribution; not guessed
    public void UnknownOrInvalidPurls_ReturnNull(string? purl)
    {
        Assert.Null(EcosystemResolver.FromPurl(purl));
    }
}
