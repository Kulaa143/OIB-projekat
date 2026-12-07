namespace DependencySecurityAnalyzer.Web.Models;

/// <summary>
/// State of the OSV check of one import, derived from data that already exists
/// (AnalysisRun.VulnerabilityScanCompletedAt and the check status of its components). Nothing new is stored.
/// </summary>
public enum ScanState
{
    /// <summary>Imported only: the OSV check was never run (also every import made before Day 4).</summary>
    NotScanned = 0,

    /// <summary>Every queryable component got a complete OSV answer.</summary>
    Completed,

    /// <summary>Some components got no complete answer (failed, incomplete, not checked) while others did.</summary>
    Incomplete,

    /// <summary>The check ran, but every queried component failed (e.g. no network). Nothing is known.</summary>
    Failed,

    /// <summary>The check ran, but no component had a usable query (e.g. only OS packages). Nothing was checked.</summary>
    NothingQueryable
}

/// <summary>Number of non-root components per check status in one import.</summary>
public sealed record CheckStatusCounts(int NotChecked, int NoKnown, int Found, int Failed, int NotQueryable, int Incomplete)
{
    public int Total => NotChecked + NoKnown + Found + Failed + NotQueryable + Incomplete;
    public int Answered => NoKnown + Found;
}

/// <summary>One row of the "Istorija analiza" page.</summary>
public sealed class AnalysisHistoryRow
{
    public required int RunId { get; init; }
    public required string ProjectName { get; init; }
    public string? SbomFileName { get; init; }
    public string? SbomSpecVersion { get; init; }
    public DateTime ImportedAt { get; init; }
    public AnalysisStatus Status { get; init; }
    public string? ErrorMessage { get; init; }

    /// <summary>Components without the root component (the same count as on the Components page).</summary>
    public int ComponentCount { get; init; }

    /// <summary>False for SBOMs without "dependencies" and for imports made before Day 3: the count is unknown, not 0.</summary>
    public bool HasDependencyData { get; init; }
    public int DependencyCount { get; init; }

    /// <summary>Different OSV records (OSV IDs) among the findings of this import. Not the number of CVEs.</summary>
    public int OsvRecordCount { get; init; }

    /// <summary>Findings = component × OSV record, including findings from an earlier check.</summary>
    public int FindingCount { get; init; }

    public DateTime? ScanCompletedAt { get; init; }
    public required CheckStatusCounts Checks { get; init; }
    public ScanState ScanState { get; init; }
}

public sealed class AnalysisHistoryFilter
{
    public int? ProjectId { get; set; }
    public int Page { get; set; } = 1;
}

public sealed record ProjectOption(int Id, string Name);

public sealed class AnalysisHistoryViewModel
{
    public AnalysisHistoryFilter Filter { get; init; } = new();
    public IReadOnlyList<ProjectOption> Projects { get; init; } = Array.Empty<ProjectOption>();

    /// <summary>All imports in the database (before the project filter).</summary>
    public int TotalRuns { get; init; }

    public PageInfo Paging { get; init; } = PageInfo.Create(1, 25, 0);
    public IReadOnlyList<AnalysisHistoryRow> Rows { get; init; } = Array.Empty<AnalysisHistoryRow>();
}
