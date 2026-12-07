using System.Diagnostics;
using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services;
using DependencySecurityAnalyzer.Web.Services.History;
using DependencySecurityAnalyzer.Web.Services.Vulnerabilities;
using Microsoft.AspNetCore.Mvc;

namespace DependencySecurityAnalyzer.Web.Controllers;

/// <summary>
/// Dashboard (home page). The controller only asks the service for data and picks a view;
/// all counting logic lives in the services (DashboardService, AnalysisHistoryService,
/// VulnerabilityReportService) and in the pure RiskOverview aggregation.
/// </summary>
public class HomeController : Controller
{
    private const int RecentRunCount = 5;

    private readonly IDashboardService _dashboardService;
    private readonly IAnalysisHistoryService _historyService;
    private readonly IVulnerabilityReportService _reportService;

    public HomeController(IDashboardService dashboardService, IAnalysisHistoryService historyService,
        IVulnerabilityReportService reportService)
    {
        _dashboardService = dashboardService;
        _historyService = historyService;
        _reportService = reportService;
    }

    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        var summary = await _dashboardService.GetSummaryAsync(RecentRunCount, cancellationToken);

        // First page of "Istorija analiza" (newest imports, with their OSV check state).
        var history = await _historyService.GetAsync(new AnalysisHistoryFilter { Page = 1 }, cancellationToken);

        RiskOverview? overview = null;
        var run = RiskOverview.PickRun(history.Rows);
        if (run is not null)
        {
            var rows = await _reportService.GetFindingRowsAsync(run.RunId, run.HasDependencyData, cancellationToken);
            overview = RiskOverview.From(run, rows);
        }

        return View(new DashboardViewModel
        {
            Summary = summary,
            RecentRuns = history.Rows.Take(RecentRunCount).ToList(),
            Overview = overview
        });
    }

    /// <summary>Shown for HTTP error status codes (e.g. 404 Not Found, 413 Payload Too Large).</summary>
    [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
    public IActionResult Status(int code)
    {
        ViewData["StatusCode"] = code;
        ViewData["StatusMessage"] = code switch
        {
            400 => "Zahtev nije moguće obraditi. Ako ste otpremali fajl, možda je prevelik ili neispravan.",
            404 => "Tražena stranica nije pronađena.",
            413 => "Otpremljeni fajl je prevelik.",
            _ => "Zahtev nije moguće završiti."
        };
        return View();
    }

    [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
    public IActionResult Error()
    {
        return View(new ErrorViewModel { RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier });
    }
}
