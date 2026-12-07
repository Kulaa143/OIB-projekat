namespace DependencySecurityAnalyzer.Web.Services.Risk;

/// <summary>
/// Exposure factors used in RiskScore = CVSS * ExposureFactor, read from the "RiskScoring" section of
/// appsettings.json. The defaults are the values required by the project specification (CLAUDE.md).
/// Every factor must be in (0, 1]; the application refuses to start with an invalid configuration.
/// </summary>
public class RiskScoringOptions
{
    public const string SectionName = "RiskScoring";

    /// <summary>Direct dependency (depth 1).</summary>
    public double DirectFactor { get; set; } = 1.00;

    /// <summary>Transitive dependency at depth 2.</summary>
    public double Depth2Factor { get; set; } = 0.85;

    /// <summary>Transitive dependency at depth 3 or more.</summary>
    public double Depth3PlusFactor { get; set; } = 0.70;

    public bool IsValid() => IsFactor(DirectFactor) && IsFactor(Depth2Factor) && IsFactor(Depth3PlusFactor);

    private static bool IsFactor(double value) => value > 0 && value <= 1 && !double.IsNaN(value);
}
