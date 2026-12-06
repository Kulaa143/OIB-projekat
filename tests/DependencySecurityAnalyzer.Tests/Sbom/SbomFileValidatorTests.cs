using DependencySecurityAnalyzer.Web.Services.Sbom;
using Microsoft.Extensions.Options;

namespace DependencySecurityAnalyzer.Tests.Sbom;

public class SbomFileValidatorTests
{
    private const long FiveMb = 5 * 1024 * 1024;

    private static SbomFileValidator CreateValidator() =>
        new(Options.Create(new SbomUploadOptions { MaxFileSizeBytes = FiveMb }));

    [Fact]
    public void ValidJsonFile_HasNoErrors()
    {
        Assert.Empty(CreateValidator().Validate("sbom.json", 1024));
    }

    [Fact]
    public void FileExactlyAtLimit_IsAccepted()
    {
        Assert.Empty(CreateValidator().Validate("sbom.json", FiveMb));
    }

    [Fact]
    public void FileExceedingSizeLimit_IsRejected()
    {
        var errors = CreateValidator().Validate("sbom.json", FiveMb + 1);

        Assert.Contains(errors, e => e.Contains("prevelik") && e.Contains("5 MB"));
    }

    [Fact]
    public void EmptyFile_IsRejected()
    {
        var errors = CreateValidator().Validate("sbom.json", 0);

        Assert.Contains(errors, e => e.Contains("prazan"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void MissingFile_IsRejected(string? fileName)
    {
        var errors = CreateValidator().Validate(fileName, 0);

        Assert.Contains(errors, e => e.Contains("Izaberite fajl"));
    }

    [Theory]
    [InlineData("sbom.xml")]
    [InlineData("sbom.exe")]
    [InlineData("sbom.json.exe")]
    [InlineData("sbom")]
    public void WrongExtension_IsRejected(string fileName)
    {
        var errors = CreateValidator().Validate(fileName, 100);

        Assert.Contains(errors, e => e.Contains(".json"));
    }

    [Fact]
    public void UppercaseExtension_IsAccepted()
    {
        Assert.Empty(CreateValidator().Validate("SBOM.JSON", 100));
    }

    [Theory]
    [InlineData("../../etc/passwd.json", "passwd.json")]
    [InlineData(@"..\..\Windows\evil.json", "evil.json")]
    [InlineData(@"C:\Users\someone\Desktop\bom.json", "bom.json")]
    [InlineData("normal.json", "normal.json")]
    [InlineData("bad\u0000name\u0007.json", "badname.json")]
    [InlineData("..", "unnamed.json")]
    [InlineData(null, "unnamed.json")]
    public void SanitizeFileName_RemovesPathsAndControlCharacters(string? input, string expected)
    {
        Assert.Equal(expected, CreateValidator().SanitizeFileName(input));
    }

    [Fact]
    public void SanitizeFileName_LimitsLength()
    {
        var longName = new string('a', 400) + ".json";

        Assert.Equal(255, CreateValidator().SanitizeFileName(longName).Length);
    }
}
