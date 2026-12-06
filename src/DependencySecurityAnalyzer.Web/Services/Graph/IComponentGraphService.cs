using DependencySecurityAnalyzer.Web.Models.Graph;

namespace DependencySecurityAnalyzer.Web.Services.Graph;

/// <summary>
/// Loads a saved dependency graph from the database and prepares it for the Components page.
/// </summary>
public interface IComponentGraphService
{
    /// <summary>All imports, newest first (for the selection list).</summary>
    Task<IReadOnlyList<AnalysisRunOption>> GetAnalysisRunsAsync(CancellationToken cancellationToken = default);

    /// <summary>The graph of one analysis run, or null when the run does not exist.</summary>
    Task<ComponentGraphView?> GetGraphAsync(int analysisRunId, CancellationToken cancellationToken = default);
}
