using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services.History;
using Microsoft.AspNetCore.Mvc;

namespace DependencySecurityAnalyzer.Web.Controllers;

/// <summary>"Istorija analiza" page (Phase 5A). Read-only: nothing is changed or deleted here.</summary>
public class HistoryController : Controller
{
    private readonly IAnalysisHistoryService _historyService;

    public HistoryController(IAnalysisHistoryService historyService)
    {
        _historyService = historyService;
    }

    /// <summary>/History?projectId=2&amp;page=2</summary>
    [HttpGet]
    public async Task<IActionResult> Index([FromQuery] AnalysisHistoryFilter filter, CancellationToken cancellationToken)
    {
        var model = await _historyService.GetAsync(filter, cancellationToken);
        return View(model);
    }
}
