using DependencySecurityAnalyzer.Web.Services.Risk;
using DependencySecurityAnalyzer.Web.Services.Vulnerabilities;

namespace DependencySecurityAnalyzer.Web.Models;

/// <summary>
/// Severity bucket used on the dashboard. "NoScore" means OSV gave no usable CVSS vector, so no
/// number is invented; "None" is a real score of 0.0.
/// </summary>
public enum SeverityBucket
{
    Critical,
    High,
    Medium,
    Low,
    None,
    NoScore
}

/// <summary>Dependency depth group used by the depth × severity matrix.</summary>
public enum DepthGroup
{
    Direct,
    Depth2,
    Depth3Plus,
    Unknown
}

public sealed record BucketCount(SeverityBucket Bucket, int Count);

public sealed record DepthRow(DepthGroup Group, IReadOnlyList<BucketCount> Cells)
{
    public int Total => Cells.Sum(c => c.Count);
}

/// <summary>
/// Phase 6: one component in the "components with the most vulnerabilities" chart.
/// VulnerabilityCount counts distinct vulnerabilities (OSV records with the same CVE set are ONE
/// vulnerability, VulnerabilityGrouping), so GHSA + PYSEC for the same CVE are not counted twice.
/// FindingCount is the number of component × OSV record links (shown in the tooltip).
/// </summary>
public sealed record ComponentFindingSummary(
    int ComponentId,
    string Name,
    string? Version,
    int? Depth,
    int VulnerabilityCount,
    int FindingCount,
    SeverityBucket MaxRisk);

/// <summary>
/// Redesign (dashboard): risk overview of ONE import, counted from findings that already exist.
/// Pure aggregation, no database access, no new rules:
///   * CVSS severity  = RiskScoringService.Categorize(CVSS base score)   (the OSV data)
///   * estimated risk = RiskScoringService.Categorize(CVSS × exposure factor) (Phase 4 formula)
///   * depth          = Component.Depth (1 direct, 2, 3+; unknown when the SBOM has no dependency data)
/// Manually rejected findings are left out (the same rule as the Dependency Graph colours) and counted separately.
/// Findings from an earlier check are counted, because findings are never deleted.
/// </summary>
public sealed class RiskOverview
{
    public static readonly IReadOnlyList<SeverityBucket> Buckets =
        new[] { SeverityBucket.Critical, SeverityBucket.High, SeverityBucket.Medium, SeverityBucket.Low, SeverityBucket.None, SeverityBucket.NoScore };

    public required AnalysisHistoryRow Run { get; init; }

    /// <summary>Findings (component × OSV record) that were not manually rejected.</summary>
    public int ActiveFindingCount { get; init; }
    public int RejectedFindingCount { get; init; }
    public int AffectedComponentCount { get; init; }
    public int UnverifiedFindingCount { get; init; }

    public required IReadOnlyList<BucketCount> CvssDistribution { get; init; }
    public required IReadOnlyList<BucketCount> RiskDistribution { get; init; }
    public required IReadOnlyList<DepthRow> DepthMatrix { get; init; }

    /// <summary>Phase 6: number of components shown in the "most vulnerabilities" chart (readable on a phone).</summary>
    public const int TopComponentLimit = 8;

    /// <summary>Phase 6: components with the most distinct vulnerabilities (active findings only), at most TopComponentLimit.</summary>
    public IReadOnlyList<ComponentFindingSummary> TopComponents { get; init; } = Array.Empty<ComponentFindingSummary>();

    /// <summary>True when at least one active finding has a known depth; otherwise the matrix is not shown.</summary>
    public bool HasDepthData => DepthMatrix.Where(r => r.Group != DepthGroup.Unknown).Any(r => r.Total > 0);

    /// <summary>
    /// The import shown on the dashboard: the newest one whose OSV check produced answers
    /// (Completed or Incomplete). Failed checks and imports that were never checked are skipped,
    /// so an empty distribution never pretends that "nothing was found". Null when there is none.
    /// </summary>
    public static AnalysisHistoryRow? PickRun(IEnumerable<AnalysisHistoryRow> newestFirst) =>
        newestFirst.FirstOrDefault(r => r.ScanState is ScanState.Completed or ScanState.Incomplete);

    public static SeverityBucket ToBucket(double? score) => score is double s
        ? RiskScoringService.Categorize(s) switch
        {
            RiskCategory.Critical => SeverityBucket.Critical,
            RiskCategory.High => SeverityBucket.High,
            RiskCategory.Medium => SeverityBucket.Medium,
            RiskCategory.Low => SeverityBucket.Low,
            _ => SeverityBucket.None
        }
        : SeverityBucket.NoScore;

    public static DepthGroup ToDepthGroup(int? depth) => depth switch
    {
        1 => DepthGroup.Direct,
        2 => DepthGroup.Depth2,
        >= 3 => DepthGroup.Depth3Plus,
        _ => DepthGroup.Unknown
    };

    public static RiskOverview From(AnalysisHistoryRow run, IEnumerable<FindingReportRow> rows)
    {
        ArgumentNullException.ThrowIfNull(run);
        ArgumentNullException.ThrowIfNull(rows);

        var all = rows.ToList();
        var active = all.Where(r => r.Finding.VerificationStatus != VerificationStatus.Rejected).ToList();

        // Without dependency data the depth stored on a component is not meaningful (Phase 4 rule).
        DepthGroup GroupOf(FindingReportRow r) => run.HasDependencyData ? ToDepthGroup(r.Component.Depth) : DepthGroup.Unknown;

        IReadOnlyList<BucketCount> Count(Func<FindingReportRow, SeverityBucket> bucketOf, IEnumerable<FindingReportRow> source)
        {
            var list = source.ToList();
            return Buckets.Select(b => new BucketCount(b, list.Count(r => bucketOf(r) == b))).ToList();
        }

        return new RiskOverview
        {
            Run = run,
            ActiveFindingCount = active.Count,
            RejectedFindingCount = all.Count - active.Count,
            AffectedComponentCount = active.Select(r => r.Component.Id).Distinct().Count(),
            UnverifiedFindingCount = active.Count(r => r.Finding.VerificationStatus == VerificationStatus.Unverified),
            CvssDistribution = Count(r => ToBucket(r.Risk.Cvss.Score), active),
            RiskDistribution = Count(r => ToBucket(r.Risk.RiskScore), active),
            DepthMatrix = new[] { DepthGroup.Direct, DepthGroup.Depth2, DepthGroup.Depth3Plus, DepthGroup.Unknown }
                .Select(g => new DepthRow(g, Count(r => ToBucket(r.Risk.Cvss.Score), active.Where(r => GroupOf(r) == g))))
                .ToList(),
            TopComponents = TopComponentsOf(active, TopComponentLimit)
        };
    }

    /// <summary>
    /// Phase 6: components ordered by distinct vulnerabilities (desc), then by the highest estimated
    /// risk (desc; "not calculated" last), then by name. Only the given (active) findings are used.
    /// The risk category is taken from the risk scores that RiskScoringService already calculated.
    /// </summary>
    public static IReadOnlyList<ComponentFindingSummary> TopComponentsOf(IEnumerable<FindingReportRow> activeRows, int limit)
    {
        return activeRows
            .GroupBy(r => r.Component.Id)
            .Select(g =>
            {
                var component = g.First().Component;
                var maxRisk = g.Max(r => r.Risk.RiskScore);
                return new ComponentFindingSummary(
                    component.Id,
                    component.Name,
                    component.Version,
                    component.Depth,
                    g.Select(r => VulnerabilityGrouping.GroupKey(r.Vulnerability)).Distinct(StringComparer.Ordinal).Count(),
                    g.Count(), // one row = one finding (component × OSV record)
                    ToBucket(maxRisk));
            })
            .OrderByDescending(c => c.VulnerabilityCount)
            .ThenBy(c => SeverityRank(c.MaxRisk))
            .ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(c => c.Version, StringComparer.OrdinalIgnoreCase)
            .Take(limit)
            .ToList();
    }

    /// <summary>Sort order: Critical first, "no score" last.</summary>
    private static int SeverityRank(SeverityBucket bucket) => bucket switch
    {
        SeverityBucket.Critical => 0,
        SeverityBucket.High => 1,
        SeverityBucket.Medium => 2,
        SeverityBucket.Low => 3,
        SeverityBucket.None => 4,
        _ => 5
    };
}

/// <summary>Everything the dashboard shows. Every number comes from the database.</summary>
public sealed class DashboardViewModel
{
    public required DashboardSummary Summary { get; init; }

    /// <summary>Newest imports with their OSV check state (reused from "Istorija analiza").</summary>
    public IReadOnlyList<AnalysisHistoryRow> RecentRuns { get; init; } = Array.Empty<AnalysisHistoryRow>();

    /// <summary>Null when no import has a usable OSV check yet.</summary>
    public RiskOverview? Overview { get; init; }
}
