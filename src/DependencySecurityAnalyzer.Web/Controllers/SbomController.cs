using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services;
using DependencySecurityAnalyzer.Web.Services.Osv;
using DependencySecurityAnalyzer.Web.Services.Risk;
using DependencySecurityAnalyzer.Web.Services.Sbom;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace DependencySecurityAnalyzer.Web.Controllers;

/// <summary>
/// SBOM upload and import result pages. All validation and parsing is done by ISbomImportService;
/// this controller only maps the HTTP form to a request and chooses what to show.
/// </summary>
public class SbomController : Controller
{
    /// <summary>
    /// Hard limit for the whole HTTP request, checked by the web server before our code runs.
    /// It is larger than the application limit (5 MB) so that a slightly too large file still
    /// reaches the validator and gets a clear message.
    /// </summary>
    private const long RequestBodyLimitBytes = 10 * 1024 * 1024;

    private readonly ISbomImportService _importService;
    private readonly IProjectService _projectService;
    private readonly IVulnerabilityScanService _scanService;
    private readonly IRiskScoringService _riskScoring;
    private readonly SbomUploadOptions _options;

    public SbomController(ISbomImportService importService, IProjectService projectService,
        IVulnerabilityScanService scanService, IRiskScoringService riskScoring, IOptions<SbomUploadOptions> options)
    {
        _importService = importService;
        _projectService = projectService;
        _scanService = scanService;
        _riskScoring = riskScoring;
        _options = options.Value;
    }

    [HttpGet]
    public IActionResult Upload()
    {
        return View(CreateViewModel(projectName: null, errors: Array.Empty<string>()));
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    [RequestSizeLimit(RequestBodyLimitBytes)]
    [RequestFormLimits(MultipartBodyLengthLimit = RequestBodyLimitBytes)]
    public async Task<IActionResult> Upload(string? projectName, IFormFile? file, CancellationToken cancellationToken)
    {
        var request = new SbomImportRequest
        {
            ProjectName = projectName,
            FileName = file?.FileName,         // used for validation and display only
            Length = file?.Length ?? 0,
            OpenReadStream = () => file!.OpenReadStream() // read in memory; never saved to disk
        };

        var result = await _importService.ImportAsync(request, cancellationToken);

        if (!result.Success)
        {
            Response.StatusCode = StatusCodes.Status400BadRequest;
            return View(CreateViewModel(projectName, result.Errors));
        }

        TempData["ImportMessage"] = $"SBOM je uspešno uvezen. Broj sačuvanih komponenti: {result.ComponentCount}.";

        // Post/Redirect/Get: refreshing the result page does not upload the file again.
        return RedirectToAction(nameof(Details), new { id = result.AnalysisRunId });
    }

    [HttpGet]
    public async Task<IActionResult> Details(int id, CancellationToken cancellationToken, int page = 1)
    {
        var run = await _projectService.GetAnalysisRunAsync(id, cancellationToken);
        if (run is null)
        {
            return NotFound();
        }

        // Phase 3: the component table is paginated; an invalid page number is clamped, never an error.
        // Phase 4: risk is scored on demand for the findings of the shown page only.
        return View(ImportDetailsViewModel.Create(run, page, _riskScoring));
    }

    /// <summary>
    /// Starts the OSV.dev check of all components of one analysis run. The whole logic is in
    /// IVulnerabilityScanService; the controller only reports the outcome and redirects (Post/Redirect/Get).
    /// </summary>
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> ScanVulnerabilities(int id, CancellationToken cancellationToken)
    {
        var result = await _scanService.ScanAsync(id, cancellationToken);
        if (result is null)
        {
            return NotFound();
        }

        if (!result.Saved)
        {
            TempData["ScanError"] = result.ErrorMessage;
        }
        else
        {
            var s = result.Summary;
            var message = $"Provera na OSV.dev je završena ({result.QueriesSent} upita). " +
                          $"Pronađene ranjivosti: {s.VulnerabilitiesFound} komp., bez poznatih ranjivosti: {s.NoKnownVulnerabilities}, " +
                          $"neuspešno: {s.Failed}, nepotpuno: {s.Incomplete}, upit nije moguć: {s.NotQueryable}.";
            TempData[s.Failed > 0 || s.Incomplete > 0 ? "ScanWarning" : "ScanMessage"] = message;
        }

        return RedirectToAction(nameof(Details), new { id });
    }

    private SbomUploadViewModel CreateViewModel(string? projectName, IReadOnlyList<string> errors) => new()
    {
        ProjectName = projectName,
        MaxFileSizeBytes = _options.MaxFileSizeBytes,
        SupportedVersions = CycloneDxParser.SupportedSpecVersions,
        Errors = errors
    };
}
