using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services.Recommendations;
using Microsoft.AspNetCore.Mvc;

namespace DependencySecurityAnalyzer.Web.Controllers;

/// <summary>"Preporuke" page (Phase 5A). The recommendations are built in IRecommendationService.</summary>
public class RecommendationsController : Controller
{
    private readonly IRecommendationService _recommendationService;

    public RecommendationsController(IRecommendationService recommendationService)
    {
        _recommendationService = recommendationService;
    }

    /// <summary>/Recommendations?runId=5&amp;fix=WithOsvFix&amp;page=2</summary>
    [HttpGet]
    public async Task<IActionResult> Index([FromQuery] RecommendationFilter filter, CancellationToken cancellationToken)
    {
        // Invalid enum values in the query string are ignored (the default is used), never an error page.
        var model = await _recommendationService.GetAsync(filter, cancellationToken);
        if (filter.RunId is not null && model.SelectedRun is null && model.Runs.Count > 0)
        {
            return NotFound();
        }

        return View(model);
    }
}
