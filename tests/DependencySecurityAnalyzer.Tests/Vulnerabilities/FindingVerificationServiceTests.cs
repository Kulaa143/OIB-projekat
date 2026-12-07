using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services.Vulnerabilities;
using Microsoft.EntityFrameworkCore;
using static DependencySecurityAnalyzer.Tests.Vulnerabilities.VulnerabilityTestData;

namespace DependencySecurityAnalyzer.Tests.Vulnerabilities;

/// <summary>Phase 4A: manual verification of findings (status, note, date) without changing OSV data.</summary>
public class FindingVerificationServiceTests
{
    [Fact]
    public async Task Verify_SavesStatusNoteAndDate_AndDoesNotChangeOsvData()
    {
        using var database = new TestDatabase();
        var seed = await SeedAsync(database);
        var now = new DateTimeOffset(2026, 12, 7, 10, 0, 0, TimeSpan.Zero);

        await using (var db = database.CreateContext())
        {
            var result = await new FindingVerificationService(db, new TestClock(now))
                .UpdateAsync(seed.FindingIds["GHSA-lodash"], VerificationStatus.Verified, "  Function _.template is used in our code.  ");
            Assert.True(result.Success);
        }

        await using var check = database.CreateContext();
        var finding = check.Findings.Include(f => f.Vulnerability).Single(f => f.Id == seed.FindingIds["GHSA-lodash"]);
        Assert.Equal(VerificationStatus.Verified, finding.VerificationStatus);
        Assert.Equal("Function _.template is used in our code.", finding.VerificationNote);
        Assert.Equal(now.UtcDateTime, finding.VerifiedAt);

        // Automatic data untouched.
        Assert.Equal("4.17.21", finding.FixedVersion);
        Assert.Equal(Critical98, finding.Vulnerability!.CvssVector);
        Assert.Null(finding.Vulnerability.CvssScore);
        Assert.Equal(new[] { "CVE-2021-1000" }, finding.Vulnerability.Aliases);
        Assert.Equal("Prototype pollution", finding.Vulnerability.Summary);
        // The other finding of the same group is reviewed separately.
        Assert.Equal(VerificationStatus.Unverified, check.Findings.Single(f => f.Id == seed.FindingIds["PYSEC-lodash"]).VerificationStatus);
    }

    [Theory]
    [InlineData(VerificationStatus.Verified, null)]
    [InlineData(VerificationStatus.Verified, "   ")]
    [InlineData(VerificationStatus.Rejected, "")]
    [InlineData((VerificationStatus)42, "reason")]
    public async Task Verify_InvalidInput_IsRejected_AndNothingChanges(VerificationStatus status, string? note)
    {
        using var database = new TestDatabase();
        var seed = await SeedAsync(database);

        await using (var db = database.CreateContext())
        {
            var result = await new FindingVerificationService(db).UpdateAsync(seed.FindingIds["GHSA-qs"], status, note);
            Assert.True(result.Found);
            Assert.False(result.Success);
            Assert.NotEmpty(result.Errors);
        }

        await using var check = database.CreateContext();
        var finding = check.Findings.Single(f => f.Id == seed.FindingIds["GHSA-qs"]);
        Assert.Equal(VerificationStatus.Unverified, finding.VerificationStatus);
        Assert.Null(finding.VerifiedAt);
    }

    [Fact]
    public async Task Verify_TooLongNote_IsRejected()
    {
        using var database = new TestDatabase();
        var seed = await SeedAsync(database);
        await using var db = database.CreateContext();

        var result = await new FindingVerificationService(db).UpdateAsync(seed.FindingIds["GHSA-qs"], VerificationStatus.Rejected,
            new string('x', FindingVerificationService.MaxNoteLength + 1));

        Assert.False(result.Success);
    }

    [Fact]
    public async Task Verify_ResetToUnverified_NeedsNoNote_AndRecordsTheDate()
    {
        using var database = new TestDatabase();
        var seed = await SeedAsync(database);
        await using var db = database.CreateContext();
        var service = new FindingVerificationService(db);

        Assert.True((await service.UpdateAsync(seed.FindingIds["GHSA-qs"], VerificationStatus.Rejected, "Not reachable")).Success);
        Assert.True((await service.UpdateAsync(seed.FindingIds["GHSA-qs"], VerificationStatus.Unverified, null)).Success);

        var finding = db.Findings.Single(f => f.Id == seed.FindingIds["GHSA-qs"]);
        Assert.Equal(VerificationStatus.Unverified, finding.VerificationStatus);
        Assert.Null(finding.VerificationNote);
        Assert.NotNull(finding.VerifiedAt); // "reviewed and reset", not "never reviewed"
    }

    [Fact]
    public async Task Verify_UnknownFinding_IsNotFound()
    {
        using var database = new TestDatabase();
        await using var db = database.CreateContext();

        var result = await new FindingVerificationService(db).UpdateAsync(12345, VerificationStatus.Verified, "x");

        Assert.False(result.Found);
    }
}
