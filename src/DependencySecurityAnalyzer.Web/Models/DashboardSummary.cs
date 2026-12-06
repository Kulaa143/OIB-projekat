namespace DependencySecurityAnalyzer.Web.Models;

/// <summary>
/// Read-only numbers shown on the dashboard. Every value is counted from the database;
/// nothing here is hardcoded.
/// </summary>
public class DashboardSummary
{
    public int ProjectCount { get; init; }
    public int AnalysisRunCount { get; init; }
    public int ComponentCount { get; init; }
    /// <summary>
    /// Rows in Vulnerabilities = distinct OSV records (OSV IDs), NOT distinct security problems:
    /// one CVE can have several OSV records (e.g. GHSA-... and PYSEC-...). Records are never merged by alias.
    /// </summary>
    public int VulnerabilityCount { get; init; }

    /// <summary>All component–OSV record links, in all runs, including findings not re-confirmed by the latest check.</summary>
    public int FindingCount { get; init; }
    public int UnverifiedFindingCount { get; init; }

    public IReadOnlyList<RecentAnalysisItem> RecentAnalyses { get; init; } = Array.Empty<RecentAnalysisItem>();
}

/// <summary>One row in the "Recent analyses" table.</summary>
public class RecentAnalysisItem
{
    public int AnalysisRunId { get; init; }
    public string ProjectName { get; init; } = string.Empty;
    public string? SbomFileName { get; init; }
    public AnalysisStatus Status { get; init; }
    public DateTime StartedAt { get; init; }
    public int ComponentCount { get; init; }
}
