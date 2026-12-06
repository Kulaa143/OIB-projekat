using DependencySecurityAnalyzer.Web.Models.Graph;

namespace DependencySecurityAnalyzer.Web.Models;

/// <summary>Data for the Components page.</summary>
public class ComponentsPageViewModel
{
    /// <summary>All imports (newest first) for the selection list.</summary>
    public IReadOnlyList<AnalysisRunOption> Runs { get; init; } = Array.Empty<AnalysisRunOption>();

    /// <summary>The selected import. Null when there are no imports yet.</summary>
    public ComponentGraphView? Graph { get; init; }
}
