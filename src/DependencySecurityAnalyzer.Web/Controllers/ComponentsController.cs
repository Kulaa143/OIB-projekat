using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services.Graph;
using Microsoft.AspNetCore.Mvc;

namespace DependencySecurityAnalyzer.Web.Controllers;

/// <summary>
/// Components page: statistics, interactive dependency graph and component table for one import.
/// All graph logic lives in IComponentGraphService / DependencyGraphAnalyzer.
/// </summary>
public class ComponentsController : Controller
{
    private readonly IComponentGraphService _graphService;

    public ComponentsController(IComponentGraphService graphService)
    {
        _graphService = graphService;
    }

    /// <summary>/Components or /Components?runId=5. Without runId the newest import is shown.</summary>
    [HttpGet]
    public async Task<IActionResult> Index(int? runId, CancellationToken cancellationToken)
    {
        var runs = await _graphService.GetAnalysisRunsAsync(cancellationToken);
        if (runs.Count == 0)
        {
            return View(new ComponentsPageViewModel { Runs = runs });
        }

        var selectedId = runId ?? runs[0].Id;
        var graph = await _graphService.GetGraphAsync(selectedId, cancellationToken);
        if (graph is null)
        {
            return NotFound();
        }

        return View(new ComponentsPageViewModel { Runs = runs, Graph = graph });
    }

    /// <summary>JSON data for the graph and the table (read by wwwroot/js/components-graph.js).</summary>
    [HttpGet]
    public async Task<IActionResult> GraphData(int runId, CancellationToken cancellationToken)
    {
        var graph = await _graphService.GetGraphAsync(runId, cancellationToken);
        return graph is null ? NotFound() : Json(graph);
    }
}
