using System.Diagnostics;
using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services;
using Microsoft.AspNetCore.Mvc;

namespace DependencySecurityAnalyzer.Web.Controllers;

/// <summary>
/// Dashboard (home page). The controller only asks the service for data and picks a view;
/// all counting logic lives in DashboardService.
/// </summary>
public class HomeController : Controller
{
    private readonly IDashboardService _dashboardService;

    public HomeController(IDashboardService dashboardService)
    {
        _dashboardService = dashboardService;
    }

    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        var summary = await _dashboardService.GetSummaryAsync(cancellationToken: cancellationToken);
        return View(summary);
    }

    /// <summary>Shown for HTTP error status codes (e.g. 404 Not Found, 413 Payload Too Large).</summary>
    [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
    public IActionResult Status(int code)
    {
        ViewData["StatusCode"] = code;
        ViewData["StatusMessage"] = code switch
        {
            400 => "The request could not be processed. If you were uploading a file, it may be too large or malformed.",
            404 => "The requested page was not found.",
            413 => "The uploaded file is too large.",
            _ => "The request could not be completed."
        };
        return View();
    }

    [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
    public IActionResult Error()
    {
        return View(new ErrorViewModel { RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier });
    }
}
