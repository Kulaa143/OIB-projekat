using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services.Risk;
using Microsoft.Extensions.Options;

namespace DependencySecurityAnalyzer.Tests.Risk;

/// <summary>
/// Phase 4: RiskScore = CVSS * ExposureFactor, exposure from the dependency depth, categories.
/// </summary>
public class RiskScoringServiceTests
{
    private const string Critical98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"; // 9.8
    private const string High75 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H";    // 7.5

    private static RiskScoringService CreateService(RiskScoringOptions? options = null) =>
        new(Options.Create(options ?? new RiskScoringOptions()));

    private static Component Dependency(int? depth) => new() { Name = "pkg", Depth = depth };

    [Theory]
    [InlineData(1, 1.00, 9.8, RiskCategory.Critical)]
    [InlineData(2, 0.85, 8.3, RiskCategory.High)]     // 9.8 * 0.85 = 8.33
    [InlineData(3, 0.70, 6.9, RiskCategory.Medium)]   // 9.8 * 0.70 = 6.86
    [InlineData(7, 0.70, 6.9, RiskCategory.Medium)]   // every depth >= 3 uses the same factor
    public void KnownDepth_GivesEstimatedExposureAndScore(int depth, double factor, double risk, RiskCategory category)
    {
        var result = CreateService().Assess(Critical98, Dependency(depth), hasDependencyData: true);

        Assert.Equal(ExposureStatus.Estimated, result.Exposure);
        Assert.Equal(factor, result.ExposureFactor);
        Assert.Equal(9.8, result.Cvss.Score);
        Assert.Equal(risk, result.RiskScore);
        Assert.Equal(category, result.Category);
        Assert.Null(result.MissingScoreReason);
    }

    [Fact]
    public void Rounding_IsExactHalfUp()
    {
        // In double arithmetic 7.5 * 0.7 = 5.2499999…; the documented rule gives 5.3.
        var result = CreateService().Assess(High75, Dependency(3), hasDependencyData: true);

        Assert.Equal(5.3, result.RiskScore);
        Assert.Equal(RiskCategory.Medium, result.Category);
    }

    [Fact]
    public void UnknownDepth_GivesUnknownExposureAndNoScore()
    {
        var result = CreateService().Assess(Critical98, Dependency(null), hasDependencyData: true);

        Assert.Equal(ExposureStatus.Unknown, result.Exposure);
        Assert.Null(result.ExposureFactor);
        Assert.Null(result.RiskScore);
        Assert.Null(result.Category);
        Assert.Equal(9.8, result.Cvss.Score); // CVSS itself is still shown
        Assert.Contains("izloženost je nepoznata", result.MissingScoreReason);
    }

    [Fact]
    public void SbomWithoutDependencyData_GivesUnknownExposure_EvenWithADepthValue()
    {
        var result = CreateService().Assess(Critical98, Dependency(1), hasDependencyData: false);

        Assert.Equal(ExposureStatus.Unknown, result.Exposure);
        Assert.Null(result.RiskScore);
    }

    [Fact]
    public void RootComponent_IsNotADependency_SoExposureIsUnknown()
    {
        var root = new Component { Name = "app", IsRoot = true, Depth = null };

        var result = CreateService().Assess(Critical98, root, hasDependencyData: true);

        Assert.Equal(ExposureStatus.Unknown, result.Exposure);
        Assert.Null(result.RiskScore);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")]
    [InlineData("CVSS:3.1/AV:N/broken")]
    public void MissingCvss_GivesNoNumericScore_ButExposureIsStillEstimated(string? vector)
    {
        var result = CreateService().Assess(vector, Dependency(1), hasDependencyData: true);

        Assert.Null(result.Cvss.Score);
        Assert.Null(result.RiskScore);
        Assert.Null(result.Category);
        Assert.Equal(ExposureStatus.Estimated, result.Exposure);
        Assert.Equal(1.00, result.ExposureFactor);
        Assert.Contains("CVSS skor nije dostupan", result.MissingScoreReason);
    }

    [Fact]
    public void ConfiguredFactors_AreUsed()
    {
        var service = CreateService(new RiskScoringOptions { DirectFactor = 0.9, Depth2Factor = 0.5, Depth3PlusFactor = 0.25 });

        Assert.Equal(8.8, service.Assess(Critical98, Dependency(1), true).RiskScore); // 8.82
        Assert.Equal(4.9, service.Assess(Critical98, Dependency(2), true).RiskScore); // 4.90
        Assert.Equal(2.5, service.Assess(Critical98, Dependency(4), true).RiskScore); // 2.45 -> 2.5
    }

    [Theory]
    [InlineData(0.0, 0.85, 0.70)]
    [InlineData(1.5, 0.85, 0.70)]
    [InlineData(1.0, -0.1, 0.70)]
    [InlineData(1.0, 0.85, double.NaN)]
    public void InvalidFactors_AreRejected(double direct, double depth2, double depth3)
    {
        var options = new RiskScoringOptions { DirectFactor = direct, Depth2Factor = depth2, Depth3PlusFactor = depth3 };

        Assert.False(options.IsValid());
        Assert.Throws<ArgumentException>(() => CreateService(options));
    }

    [Fact]
    public void DefaultFactors_MatchTheSpecification()
    {
        var options = new RiskScoringOptions();

        Assert.Equal(1.00, options.DirectFactor);
        Assert.Equal(0.85, options.Depth2Factor);
        Assert.Equal(0.70, options.Depth3PlusFactor);
        Assert.True(options.IsValid());
    }

    [Theory]
    [InlineData(10.0, RiskCategory.Critical)]
    [InlineData(9.0, RiskCategory.Critical)]
    [InlineData(8.9, RiskCategory.High)]
    [InlineData(7.0, RiskCategory.High)]
    [InlineData(6.9, RiskCategory.Medium)]
    [InlineData(4.0, RiskCategory.Medium)]
    [InlineData(3.9, RiskCategory.Low)]
    [InlineData(0.1, RiskCategory.Low)]
    [InlineData(0.0, RiskCategory.None)]
    public void Categories_FollowTheSpecificationBoundaries(double score, RiskCategory expected)
    {
        Assert.Equal(expected, RiskScoringService.Categorize(score));
    }

    [Fact]
    public void Scoring_DoesNotChangeTheStoredOsvData()
    {
        var vulnerability = new Vulnerability { OsvId = "GHSA-test", CvssVector = Critical98, CvssScore = null };

        CreateService().Assess(vulnerability.CvssVector, Dependency(1), true);

        Assert.Null(vulnerability.CvssScore); // the calculated score is never written back
        Assert.Equal(Critical98, vulnerability.CvssVector);
    }

    [Fact]
    public void DetailsViewModel_ScoresOnlyTheFindingsOfTheShownPage()
    {
        var run = new AnalysisRun { HasDependencyData = true };
        for (var i = 0; i < 3; i++)
        {
            var component = new Component { Name = $"pkg-{i}", Depth = i + 1 };
            component.Findings.Add(new Finding
            {
                Id = i + 1,
                Vulnerability = new Vulnerability { OsvId = $"GHSA-{i}", CvssVector = Critical98 }
            });
            run.Components.Add(component);
        }

        var model = ImportDetailsViewModel.Create(run, requestedPage: 2, CreateService(), pageSize: 2);

        var finding = Assert.Single(model.PageComponents).Findings.Single();
        Assert.Single(model.Risks);
        Assert.Equal(6.9, model.RiskFor(finding)!.RiskScore); // depth 3
        Assert.Null(model.RiskFor(run.Components[0].Findings[0])); // not on this page
    }
}
