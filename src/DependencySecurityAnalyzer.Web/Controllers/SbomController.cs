using System.Text.Json;
using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services;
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

    private const int MaxWarningsShown = 10;
    private const string WarningsTempDataKey = "ImportWarnings";

    private readonly ISbomImportService _importService;
    private readonly IProjectService _projectService;
    private readonly SbomUploadOptions _options;

    public SbomController(ISbomImportService importService, IProjectService projectService, IOptions<SbomUploadOptions> options)
    {
        _importService = importService;
        _projectService = projectService;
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

        TempData[WarningsTempDataKey] = JsonSerializer.Serialize(result.Warnings.Take(MaxWarningsShown).ToList());
        TempData["ImportMessage"] = $"SBOM imported successfully: {result.ComponentCount} component(s) saved.";

        // Post/Redirect/Get: refreshing the result page does not upload the file again.
        return RedirectToAction(nameof(Details), new { id = result.AnalysisRunId });
    }

    [HttpGet]
    public async Task<IActionResult> Details(int id, CancellationToken cancellationToken)
    {
        var run = await _projectService.GetAnalysisRunAsync(id, cancellationToken);
        if (run is null)
        {
            return NotFound();
        }

        ViewData["Warnings"] = ReadWarnings();
        return View(run);
    }

    private IReadOnlyList<string> ReadWarnings()
    {
        if (TempData[WarningsTempDataKey] is not string json)
        {
            return Array.Empty<string>();
        }

        try
        {
            return JsonSerializer.Deserialize<List<string>>(json) ?? new List<string>();
        }
        catch (JsonException)
        {
            return Array.Empty<string>();
        }
    }

    private SbomUploadViewModel CreateViewModel(string? projectName, IReadOnlyList<string> errors) => new()
    {
        ProjectName = projectName,
        MaxFileSizeBytes = _options.MaxFileSizeBytes,
        SupportedVersions = CycloneDxParser.SupportedSpecVersions,
        Errors = errors
    };
}
