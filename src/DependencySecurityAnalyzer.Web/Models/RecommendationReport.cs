using DependencySecurityAnalyzer.Web.Models.Graph;
using DependencySecurityAnalyzer.Web.Services.Risk;

namespace DependencySecurityAnalyzer.Web.Models;

/// <summary>
/// Where a recommendation comes from. The page shows the two kinds differently, so the user can see
/// which advice is backed by source data and which is only a suggestion.
/// </summary>
public enum RecommendationSource
{
    /// <summary>Backed by OSV data (a "fixed" version from the OSV record).</summary>
    Osv = 0,

    /// <summary>A suggestion derived from the dependency graph or from missing data. Not confirmed by any source.</summary>
    Heuristic = 1
}

public enum RecommendationKind
{
    /// <summary>OSV lists a version in which the vulnerability is fixed.</summary>
    Upgrade = 0,

    /// <summary>Transitive dependency: look at the direct dependency that pulls it in.</summary>
    ReviewParentDependency,

    /// <summary>OSV lists no fixed version: follow the advisory, consider replacement or mitigation.</summary>
    ConsiderReplacement,

    /// <summary>No declared path from the root (or no dependency data): review how the package is included.</summary>
    ReviewDependencyPath,

    /// <summary>Some findings have no risk score: assess the severity manually.</summary>
    AssessUnscored,

    /// <summary>High or critical findings that nobody has verified yet.</summary>
    VerifyManually,

    /// <summary>Findings that the latest OSV check did not return again.</summary>
    RecheckEarlierFinding
}

/// <summary>Filter of the Recommendations page.</summary>
public enum RecommendationFixFilter
{
    All = 0,

    /// <summary>At least one active finding has a fixed version from OSV.</summary>
    WithOsvFix,

    /// <summary>No active finding has a fixed version from OSV.</summary>
    WithoutOsvFix
}

/// <summary>One action for one component, e.g. "update" or "review the parent dependency".</summary>
public sealed record RecommendationAction(RecommendationKind Kind, RecommendationSource Source, string Title, string Text);

/// <summary>
/// All recommendations for one affected component of one import.
/// Findings that were manually rejected are not part of the recommendation (they are only counted).
/// </summary>
public sealed class ComponentRecommendation
{
    public required int ComponentId { get; init; }
    public required string Name { get; init; }
    public string? Version { get; init; }
    public string? Purl { get; init; }
    public string? Ecosystem { get; init; }

    /// <summary>Null = unknown (no declared path from the root, or no dependency data).</summary>
    public int? Depth { get; init; }

    /// <summary>One shortest declared path from the root (labels); empty when unknown.</summary>
    public IReadOnlyList<string> ShortestPath { get; init; } = Array.Empty<string>();

    /// <summary>Findings that are not manually rejected, highest risk first.</summary>
    public required IReadOnlyList<FindingReportRow> Findings { get; init; }

    /// <summary>Manually rejected findings of this component (not part of the recommendation).</summary>
    public int RejectedCount { get; init; }

    public required IReadOnlyList<RecommendationAction> Actions { get; init; }

    public double? MaxRisk => Findings.Max(f => f.Risk.RiskScore);
    public RiskCategory? MaxCategory => MaxRisk is double risk ? RiskScoringService.Categorize(risk) : null;
    public double? MaxCvss => Findings.Max(f => f.Risk.Cvss.Score);
    public bool HasOsvFix => Findings.Any(f => !string.IsNullOrWhiteSpace(f.Finding.FixedVersion));
}

public sealed class RecommendationFilter
{
    public int? RunId { get; set; }
    public RecommendationFixFilter Fix { get; set; }
    public int Page { get; set; } = 1;
}

public sealed class RecommendationsViewModel
{
    public IReadOnlyList<AnalysisRunOption> Runs { get; init; } = Array.Empty<AnalysisRunOption>();

    /// <summary>Null when there are no imports yet.</summary>
    public AnalysisRunOption? SelectedRun { get; init; }

    public RecommendationFilter Filter { get; init; } = new();
    public bool HasDependencyData { get; init; }
    public DateTime? ScanCompletedAt { get; init; }

    /// <summary>Components (not the root) whose latest check gave no complete answer.</summary>
    public int NotCheckedComponents { get; init; }
    public int FailedComponents { get; init; }
    public int IncompleteComponents { get; init; }

    /// <summary>Before the filter: components with at least one active finding.</summary>
    public int TotalComponents { get; init; }

    /// <summary>Components whose findings are all manually rejected (no recommendation).</summary>
    public int RejectedOnlyComponents { get; init; }

    /// <summary>After the filter.</summary>
    public int FilteredComponents { get; init; }

    public PageInfo Paging { get; init; } = PageInfo.Create(1, 25, 0);
    public IReadOnlyList<ComponentRecommendation> Items { get; init; } = Array.Empty<ComponentRecommendation>();
}
