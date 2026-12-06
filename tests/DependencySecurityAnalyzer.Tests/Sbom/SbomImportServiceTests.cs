using DependencySecurityAnalyzer.Web.Data;
using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services.Graph;
using DependencySecurityAnalyzer.Web.Services.Sbom;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace DependencySecurityAnalyzer.Tests.Sbom;

public class SbomImportServiceTests
{
    private static SbomImportService CreateService(AppDbContext db, long maxFileSizeBytes = 5 * 1024 * 1024)
    {
        var options = Options.Create(new SbomUploadOptions { MaxFileSizeBytes = maxFileSizeBytes });
        return new SbomImportService(
            db,
            new SbomFileValidator(options),
            new CycloneDxParser(options),
            new DependencyGraphAnalyzer(),
            NullLogger<SbomImportService>.Instance);
    }

    private static SbomImportRequest SampleRequest(string sampleFile, string projectName = "Demo Shop") => new()
    {
        ProjectName = projectName,
        FileName = sampleFile,
        Length = SampleFiles.LengthOf(sampleFile),
        OpenReadStream = () => SampleFiles.Open(sampleFile)
    };

    [Fact]
    public async Task ValidSbom_SavesProjectRunAndComponents()
    {
        using var database = new TestDatabase();
        using (var db = database.CreateContext())
        {
            var result = await CreateService(db).ImportAsync(SampleRequest("valid-cyclonedx-1.5.json"));

            Assert.True(result.Success);
            Assert.Equal(6, result.ComponentCount);
        }

        using var check = database.CreateContext();
        var run = check.AnalysisRuns.Include(r => r.Project).Include(r => r.Components).Single();

        Assert.Equal("Demo Shop", run.Project!.Name);
        Assert.Equal("valid-cyclonedx-1.5.json", run.SbomFileName);
        Assert.Equal("1.5", run.SbomSpecVersion);
        Assert.Equal(AnalysisStatus.Imported, run.Status);
        Assert.Equal(7, run.Components.Count); // 6 components + root

        var root = Assert.Single(run.Components, c => c.IsRoot);
        Assert.Equal("demo-shop-api", root.Name);

        var lodash = run.Components.Single(c => c.Name == "lodash");
        Assert.Equal("4.17.20", lodash.Version);
        Assert.Equal("library", lodash.Type);
        Assert.Equal("npm", lodash.Ecosystem);
        Assert.Equal("pkg:npm/lodash@4.17.20", lodash.Purl);
        Assert.Equal("pkg:npm/lodash@4.17.20", lodash.BomRef);
        // Day 2 asserted Depth == null ("graph analysis is not part of the import").
        // Since Day 3 the import calculates depth: the sample declares demo-shop-api -> lodash.
        Assert.Equal(1, lodash.Depth);
    }

    [Fact]
    public async Task SecondImportWithSameProjectName_ReusesProject()
    {
        using var database = new TestDatabase();
        using (var db = database.CreateContext())
        {
            await CreateService(db).ImportAsync(SampleRequest("valid-cyclonedx-1.5.json"));
        }
        using (var db = database.CreateContext())
        {
            await CreateService(db).ImportAsync(SampleRequest("empty-sbom.json"));
        }

        using var check = database.CreateContext();
        Assert.Equal(1, check.Projects.Count());
        Assert.Equal(2, check.AnalysisRuns.Count());
    }

    [Fact]
    public async Task EmptySbom_SavesRunWithOnlyRoot()
    {
        using var database = new TestDatabase();
        using var db = database.CreateContext();

        var result = await CreateService(db).ImportAsync(SampleRequest("empty-sbom.json"));

        Assert.True(result.Success);
        Assert.Equal(0, result.ComponentCount);
        Assert.Contains(result.Warnings, w => w.Contains("ne sadrži komponente"));
        Assert.Single(db.Components, c => c.IsRoot);
    }

    [Theory]
    [InlineData("invalid-json.json")]
    [InlineData("unsupported-version.json")]
    [InlineData("not-cyclonedx.json")]
    [InlineData("conflicting-bom-refs.json")]
    public async Task InvalidSbom_SavesNothing(string sampleFile)
    {
        using var database = new TestDatabase();
        using (var db = database.CreateContext())
        {
            var result = await CreateService(db).ImportAsync(SampleRequest(sampleFile));

            Assert.False(result.Success);
            Assert.NotEmpty(result.Errors);
            Assert.Null(result.AnalysisRunId);
        }

        using var check = database.CreateContext();
        Assert.Empty(check.Projects);
        Assert.Empty(check.AnalysisRuns);
        Assert.Empty(check.Components);
    }

    [Fact]
    public async Task FileExceedingSizeLimit_IsRejectedBeforeReading()
    {
        using var database = new TestDatabase();
        using var db = database.CreateContext();
        var streamOpened = false;

        var request = new SbomImportRequest
        {
            ProjectName = "Demo",
            FileName = "big.json",
            Length = 6 * 1024 * 1024,
            OpenReadStream = () =>
            {
                streamOpened = true;
                return Stream.Null;
            }
        };

        var result = await CreateService(db).ImportAsync(request);

        Assert.False(result.Success);
        Assert.Contains(result.Errors, e => e.Contains("prevelik"));
        Assert.False(streamOpened); // the content is never read
        Assert.Empty(db.Projects);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task MissingProjectName_IsRejected(string? projectName)
    {
        using var database = new TestDatabase();
        using var db = database.CreateContext();

        var result = await CreateService(db).ImportAsync(SampleRequest("valid-cyclonedx-1.5.json", projectName!));

        Assert.False(result.Success);
        Assert.Contains(result.Errors, e => e.Contains("Naziv projekta je obavezan"));
    }

    [Fact]
    public async Task TooLongProjectName_IsRejected()
    {
        using var database = new TestDatabase();
        using var db = database.CreateContext();

        var result = await CreateService(db).ImportAsync(SampleRequest("valid-cyclonedx-1.5.json", new string('p', 201)));

        Assert.False(result.Success);
    }

    [Fact]
    public async Task UnsafeFileName_IsStoredSanitized()
    {
        using var database = new TestDatabase();
        using var db = database.CreateContext();

        var request = new SbomImportRequest
        {
            ProjectName = "Demo",
            FileName = "../../secret/valid.json",
            Length = SampleFiles.LengthOf("valid-cyclonedx-1.5.json"),
            OpenReadStream = () => SampleFiles.Open("valid-cyclonedx-1.5.json")
        };

        var result = await CreateService(db).ImportAsync(request);

        Assert.True(result.Success);
        Assert.Equal("valid.json", db.AnalysisRuns.Single().SbomFileName);
    }

    [Fact]
    public async Task DuplicateComponents_AreSavedOnce()
    {
        using var database = new TestDatabase();
        using var db = database.CreateContext();

        var result = await CreateService(db).ImportAsync(SampleRequest("duplicate-bom-refs.json"));

        Assert.True(result.Success);
        Assert.Equal(2, db.Components.Count(c => !c.IsRoot));
    }
}
