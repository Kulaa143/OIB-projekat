using DependencySecurityAnalyzer.Web.Services.Risk;

namespace DependencySecurityAnalyzer.Web.Models;

/// <summary>
/// Data for the "Detalji uvoza" page (Phase 3: with pagination).
///
/// The summary (counts by check status, confirmed findings) is still calculated from ALL components
/// of the run, so it never depends on which page is shown. Only the table shows one page.
/// </summary>
public sealed class ImportDetailsViewModel
{
    /// <summary>Rows per page in the component table. Chosen from Phase 3 measurements (see Testiranje.md).</summary>
    public const int DefaultPageSize = 100;

    public required AnalysisRun Run { get; init; }

    /// <summary>The root component (the application itself), or null when the SBOM does not describe it.</summary>
    public Component? Root { get; init; }

    /// <summary>All components except the root.</summary>
    public int ComponentCount { get; init; }

    public required VulnerabilityScanSummary Scan { get; init; }
    public required PageInfo Paging { get; init; }

    /// <summary>Components of the current page only (root excluded).</summary>
    public required IReadOnlyList<Component> PageComponents { get; init; }

    /// <summary>Phase 4: risk assessment per Finding.Id, for the findings of the current page only.</summary>
    public IReadOnlyDictionary<int, RiskAssessment> Risks { get; init; } = new Dictionary<int, RiskAssessment>();

    public RiskAssessment? RiskFor(Finding finding) => Risks.GetValueOrDefault(finding.Id);

    /// <param name="run">The run with components (and their findings) loaded.</param>
    /// <param name="riskScoring">When given, the findings of the current page get a risk assessment.</param>
    public static ImportDetailsViewModel Create(AnalysisRun run, int requestedPage, IRiskScoringService? riskScoring = null,
        int pageSize = DefaultPageSize)
    {
        ArgumentNullException.ThrowIfNull(run);

        var dependencies = run.Components.Where(c => !c.IsRoot).ToList();
        var paging = PageInfo.Create(requestedPage, pageSize, dependencies.Count);
        var pageComponents = paging.Slice(dependencies);

        var risks = new Dictionary<int, RiskAssessment>();
        if (riskScoring is not null)
        {
            foreach (var component in pageComponents)
            {
                foreach (var finding in component.Findings.Where(f => f.Vulnerability is not null))
                {
                    risks[finding.Id] = riskScoring.Assess(finding.Vulnerability!.CvssVector, component, run.HasDependencyData);
                }
            }
        }

        return new ImportDetailsViewModel
        {
            Run = run,
            Root = run.Components.FirstOrDefault(c => c.IsRoot),
            ComponentCount = dependencies.Count,
            Scan = VulnerabilityScanSummary.From(dependencies),
            Paging = paging,
            PageComponents = pageComponents,
            Risks = risks
        };
    }
}
