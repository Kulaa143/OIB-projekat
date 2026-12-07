using DependencySecurityAnalyzer.Web.Models;
using Microsoft.Extensions.Options;

namespace DependencySecurityAnalyzer.Web.Services.Risk;

/// <summary>Risk category from the project specification. None is used only for a score of exactly 0.0.</summary>
public enum RiskCategory
{
    None = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

/// <summary>
/// The full, explainable result of scoring ONE finding. Every number keeps the reason it exists
/// (or the reason it does not), so the UI never shows a score without saying where it came from.
/// </summary>
public sealed record RiskAssessment
{
    /// <summary>CVSS base score calculated from the vector (or the reason it is unavailable).</summary>
    public required CvssResult Cvss { get; init; }

    /// <summary>Estimated (from the dependency graph) or Unknown. Never "confirmed reachability".</summary>
    public required ExposureStatus Exposure { get; init; }

    /// <summary>Serbian explanation of the exposure, e.g. "Direktna zavisnost (dubina 1)".</summary>
    public required string ExposureReason { get; init; }

    /// <summary>Configured factor for the depth; null when exposure is unknown.</summary>
    public double? ExposureFactor { get; init; }

    /// <summary>CVSS * ExposureFactor rounded to one decimal; null when either part is missing.</summary>
    public double? RiskScore { get; init; }

    public RiskCategory? Category { get; init; }

    /// <summary>Serbian reason why RiskScore is null (shown as "Rizik: nije izračunat (reason)"); null when a score exists.</summary>
    public string? MissingScoreReason { get; init; }
}

public interface IRiskScoringService
{
    /// <param name="cvssVector">Vulnerability.CvssVector exactly as stored from OSV.</param>
    /// <param name="component">The affected component (uses IsRoot and Depth).</param>
    /// <param name="hasDependencyData">AnalysisRun.HasDependencyData of the component's run.</param>
    RiskAssessment Assess(string? cvssVector, Component component, bool hasDependencyData);
}

/// <summary>
/// Calculates RiskScore = CVSS * ExposureFactor (documented in Documentation/Algoritmi.md).
///
///   * CVSS comes from CvssCalculator (v3.0/v3.1/v2 base score from the vector). No vector, v4 or an
///     invalid vector => no CVSS => no numeric risk score. Nothing is guessed.
///   * ExposureFactor comes from the dependency depth: 1 => DirectFactor, 2 => Depth2Factor,
///     3+ => Depth3PlusFactor. Unknown depth, a missing "dependencies" section or the root component
///     itself => Unknown exposure => no factor => no numeric risk score.
///
/// This is a graph-based ESTIMATE of exposure. It does not prove that vulnerable code is executed.
/// Stateless and computed on demand, so the stored OSV data is never changed and a change of the
/// factors in appsettings.json is visible immediately after a restart, without re-scanning.
/// </summary>
public sealed class RiskScoringService : IRiskScoringService
{
    private readonly RiskScoringOptions _options;

    public RiskScoringService(IOptions<RiskScoringOptions> options)
    {
        _options = options.Value;
        if (!_options.IsValid())
        {
            throw new ArgumentException("RiskScoring factors must be greater than 0 and at most 1.", nameof(options));
        }
    }

    public RiskAssessment Assess(string? cvssVector, Component component, bool hasDependencyData)
    {
        ArgumentNullException.ThrowIfNull(component);

        var cvss = CvssCalculator.Calculate(cvssVector);
        var (exposure, factor, reason) = EstimateExposure(component, hasDependencyData);

        if (cvss.Score is null || factor is null)
        {
            var missing = cvss.Score is null
                ? "CVSS skor nije dostupan"
                : "izloženost je nepoznata";
            return new RiskAssessment
            {
                Cvss = cvss,
                Exposure = exposure,
                ExposureReason = reason,
                ExposureFactor = factor,
                MissingScoreReason = missing
            };
        }

        var risk = MultiplyAndRound(cvss.Score.Value, factor.Value);
        return new RiskAssessment
        {
            Cvss = cvss,
            Exposure = exposure,
            ExposureReason = reason,
            ExposureFactor = factor,
            RiskScore = risk,
            Category = Categorize(risk)
        };
    }

    private (ExposureStatus Status, double? Factor, string Reason) EstimateExposure(Component component, bool hasDependencyData)
    {
        if (!hasDependencyData)
        {
            return (ExposureStatus.Unknown, null, "SBOM nema podatke o zavisnostima (odeljak „dependencies“).");
        }
        if (component.IsRoot)
        {
            return (ExposureStatus.Unknown, null, "Komponenta je sam projekat (koren), a ne zavisnost.");
        }

        return component.Depth switch
        {
            1 => (ExposureStatus.Estimated, _options.DirectFactor, "Direktna zavisnost (dubina 1)."),
            2 => (ExposureStatus.Estimated, _options.Depth2Factor, "Tranzitivna zavisnost (dubina 2)."),
            >= 3 => (ExposureStatus.Estimated, _options.Depth3PlusFactor, $"Tranzitivna zavisnost (dubina {component.Depth})."),
            _ => (ExposureStatus.Unknown, null, "Graf ne povezuje komponentu sa korenom; dubina je nepoznata.")
        };
    }

    /// <summary>
    /// cvss * factor rounded to one decimal, halves up, so every result falls into exactly one category
    /// range. Calculated in decimal: in double, 7.5 * 0.7 is 5.2499999… and would round to 5.2 instead of 5.3.
    /// </summary>
    internal static double MultiplyAndRound(double cvss, double factor) =>
        (double)Math.Round((decimal)cvss * (decimal)factor, 1, MidpointRounding.AwayFromZero);

    /// <summary>Critical 9.0–10.0, High 7.0–8.9, Medium 4.0–6.9, Low 0.1–3.9, None 0.0.</summary>
    public static RiskCategory Categorize(double score) => score switch
    {
        >= 9.0 => RiskCategory.Critical,
        >= 7.0 => RiskCategory.High,
        >= 4.0 => RiskCategory.Medium,
        >= 0.1 => RiskCategory.Low,
        _ => RiskCategory.None
    };
}
