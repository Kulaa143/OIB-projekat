using DependencySecurityAnalyzer.Web.Models.Graph;

namespace DependencySecurityAnalyzer.Web.Services.Graph;

/// <summary>
/// Builds and analyzes the declared dependency graph of one SBOM (in memory, no database access).
/// </summary>
public interface IDependencyGraphAnalyzer
{
    /// <summary>
    /// Matches declared relationships to components, removes invalid/duplicate edges,
    /// calculates shortest depth (BFS) and detects cycles (iterative DFS).
    /// </summary>
    DependencyGraphResult Analyze(DependencyGraphInput input);

    /// <summary>
    /// Turns the problems found in a result into short, safe, user-facing warnings
    /// (aggregated per category, with at most a few examples each).
    /// </summary>
    /// <param name="includeConnectivity">
    /// False when the SBOM has no "dependencies" section: then every component is trivially isolated
    /// and repeating that as a warning would only be noise.
    /// </param>
    IReadOnlyList<string> DescribeIssues(DependencyGraphResult result, bool includeConnectivity);
}
