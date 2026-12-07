using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services.Vulnerabilities;
using Microsoft.AspNetCore.Mvc;

namespace DependencySecurityAnalyzer.Web.Controllers;

/// <summary>
/// Vulnerabilities, Vulnerability Details and manual verification (Phase 4A).
/// Report building is in IVulnerabilityReportService, saving the review in IFindingVerificationService;
/// the controller only maps HTTP to those calls.
/// </summary>
public class VulnerabilitiesController : Controller
{
    private readonly IVulnerabilityReportService _reportService;
    private readonly IFindingVerificationService _verificationService;

    public VulnerabilitiesController(IVulnerabilityReportService reportService, IFindingVerificationService verificationService)
    {
        _reportService = reportService;
        _verificationService = verificationService;
    }

    /// <summary>/Vulnerabilities?runId=5&amp;risk=High&amp;verification=Unverified&amp;search=lodash&amp;page=2</summary>
    [HttpGet]
    public async Task<IActionResult> Index([FromQuery] VulnerabilityFilter filter, CancellationToken cancellationToken)
    {
        // Invalid enum values in the query string are ignored (the default is used), never an error page.
        filter.Search = filter.Search is { Length: > 100 } ? filter.Search[..100] : filter.Search;
        filter.ComponentId = filter.ComponentId is > 0 ? filter.ComponentId : null;
        var model = await _reportService.GetListAsync(filter, cancellationToken);
        if (filter.RunId is not null && model.SelectedRun is null && model.Runs.Count > 0)
        {
            return NotFound();
        }

        return View(model);
    }

    /// <summary>/Vulnerabilities/Details/12?runId=5 — the CVE group of OSV record 12 within import 5.</summary>
    [HttpGet]
    public async Task<IActionResult> Details(int id, int runId, CancellationToken cancellationToken)
    {
        var model = await _reportService.GetDetailsAsync(runId, id, cancellationToken);
        return model is null ? NotFound() : View(model);
    }

    /// <summary>Saves the manual review of one finding, then returns to the details page (Post/Redirect/Get).</summary>
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Verify(int findingId, VerificationStatus status, string? note,
        int vulnerabilityId, int runId, CancellationToken cancellationToken)
    {
        var result = await _verificationService.UpdateAsync(findingId, status, note, cancellationToken);
        if (!result.Found)
        {
            return NotFound();
        }

        if (result.Success)
        {
            TempData["VerifyMessage"] = "Ručna verifikacija je sačuvana. OSV podaci nisu menjani.";
        }
        else
        {
            TempData["VerifyError"] = string.Join(" ", result.Errors);
            TempData["VerifyErrorFindingId"] = findingId;
            // The typed text is kept so the user does not lose it (shown HTML-encoded by Razor).
            TempData["VerifyNoteDraft"] = note is { Length: > FindingVerificationService.MaxNoteLength }
                ? note[..FindingVerificationService.MaxNoteLength]
                : note;
        }

        // Only integer route values: no user-controlled redirect target.
        return Redirect(Url.Action(nameof(Details), new { id = vulnerabilityId, runId }) + $"#finding-{findingId}");
    }
}
