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
}
