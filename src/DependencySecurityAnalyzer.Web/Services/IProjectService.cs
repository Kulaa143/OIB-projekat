using DependencySecurityAnalyzer.Web.Models;

namespace DependencySecurityAnalyzer.Web.Services;

/// <summary>
/// Read-only queries for projects and their imported SBOMs.
/// </summary>
public interface IProjectService
{
    Task<IReadOnlyList<ProjectListItem>> GetProjectsAsync(CancellationToken cancellationToken = default);

    /// <summary>Returns one analysis run with its project and components, or null when it does not exist.</summary>
    Task<AnalysisRun?> GetAnalysisRunAsync(int analysisRunId, CancellationToken cancellationToken = default);
}

/// <summary>One row on the Projects page.</summary>
public class ProjectListItem
{
    public int Id { get; init; }
    public string Name { get; init; } = string.Empty;
    public DateTime CreatedAt { get; init; }
    public int AnalysisRunCount { get; init; }
    public int? LatestAnalysisRunId { get; init; }
    public DateTime? LatestImportAt { get; init; }
}
