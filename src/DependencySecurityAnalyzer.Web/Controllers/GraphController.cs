using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services.Graph;
using DependencySecurityAnalyzer.Web.Services.Vulnerabilities;
using Microsoft.AspNetCore.Mvc;

namespace DependencySecurityAnalyzer.Web.Controllers;

/// <summary>
/// "Graf zavisnosti" page (Phase 5): the dependency graph of one import, coloured by vulnerability risk.
/// Reuses the existing services: IComponentGraphService builds the graph (Day 3) and
/// IVulnerabilityReportService provides the per-component vulnerability state (Phase 4A).
/// </summary>
public class GraphController : Controller
{
    private readonly IComponentGraphService _graphService;
    private readonly IVulnerabilityReportService _reportService;

    public GraphController(IComponentGraphService graphService, IVulnerabilityReportService reportService)
    {
        _graphService = graphService;
        _reportService = reportService;
    }

    /// <summary>/Graph or /Graph?runId=5. Without runId the newest import is shown.</summary>
    [HttpGet]
    public async Task<IActionResult> Index(int? runId, CancellationToken cancellationToken)
    {
        var runs = await _graphService.GetAnalysisRunsAsync(cancellationToken);
        if (runs.Count == 0)
        {
            return View(new ComponentsPageViewModel { Runs = runs });
        }

        var graph = await _graphService.GetGraphAsync(runId ?? runs[0].Id, cancellationToken);
        return graph is null ? NotFound() : View(new ComponentsPageViewModel { Runs = runs, Graph = graph });
    }

    /// <summary>JSON for wwwroot/js/dependency-graph.js: the graph plus the vulnerability state of every component.</summary>
    [HttpGet]
    public async Task<IActionResult> Data(int runId, CancellationToken cancellationToken)
    {
        var graph = await _graphService.GetGraphAsync(runId, cancellationToken);
        if (graph is null)
        {
            return NotFound();
        }

        var components = await _reportService.GetComponentSummariesAsync(runId, graph.HasDependencyData, cancellationToken);
        return Json(new { graph, components });
    }
}
