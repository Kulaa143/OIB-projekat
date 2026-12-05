using DependencySecurityAnalyzer.Web.Data;
using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Models.Sbom;
using Microsoft.EntityFrameworkCore;

namespace DependencySecurityAnalyzer.Web.Services.Sbom;

/// <summary>
/// Coordinates the import. It does not parse JSON itself; it calls:
///   ISbomFileValidator -> ICycloneDxParser -> AppDbContext.
/// Nothing is written to the database unless every step succeeds.
/// </summary>
public class SbomImportService : ISbomImportService
{
    public const int MaxProjectNameLength = 200;

    private readonly AppDbContext _db;
    private readonly ISbomFileValidator _fileValidator;
    private readonly ICycloneDxParser _parser;
    private readonly ILogger<SbomImportService> _logger;

    public SbomImportService(
        AppDbContext db,
        ISbomFileValidator fileValidator,
        ICycloneDxParser parser,
        ILogger<SbomImportService> logger)
    {
        _db = db;
        _fileValidator = fileValidator;
        _parser = parser;
        _logger = logger;
    }

    public async Task<SbomImportResult> ImportAsync(SbomImportRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        // ----- 1. Validate user input and the file (before reading the content) -----
        var errors = new List<string>();

        var projectName = request.ProjectName?.Trim();
        if (string.IsNullOrEmpty(projectName))
        {
            errors.Add("Project name is required.");
        }
        else if (projectName.Length > MaxProjectNameLength)
        {
            errors.Add($"Project name must be at most {MaxProjectNameLength} characters.");
        }

        errors.AddRange(_fileValidator.Validate(request.FileName, request.Length));
        if (errors.Count > 0)
        {
            return SbomImportResult.Fail(errors);
        }

        // ----- 2. Parse and validate the CycloneDX content (in memory, never executed) -----
        SbomParseResult parseResult;
        await using (var stream = request.OpenReadStream())
        {
            parseResult = _parser.Parse(stream);
        }

        if (!parseResult.Success)
        {
            // The uploaded content itself is never logged.
            _logger.LogInformation("SBOM rejected: {ErrorCount} validation error(s).", parseResult.Errors.Count);
            return SbomImportResult.Fail(parseResult.Errors);
        }

        var sbom = parseResult.Sbom!;

        // ----- 3. Save: project (existing or new) + analysis run + components -----
        var project = await _db.Projects.FirstOrDefaultAsync(p => p.Name == projectName, cancellationToken)
                      ?? new Project { Name = projectName! };

        var now = DateTime.UtcNow;
        var run = new AnalysisRun
        {
            Project = project,
            SbomFileName = _fileValidator.SanitizeFileName(request.FileName),
            SbomSpecVersion = sbom.SpecVersion,
            Status = AnalysisStatus.Imported,
            StartedAt = now,
            CompletedAt = now
        };

        if (sbom.RootComponent is not null)
        {
            run.Components.Add(ToEntity(sbom.RootComponent, isRoot: true));
        }

        foreach (var component in sbom.Components)
        {
            run.Components.Add(ToEntity(component, isRoot: false));
        }

        _db.AnalysisRuns.Add(run);

        try
        {
            // SaveChanges runs in a single transaction: either everything is saved or nothing is.
            await _db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException ex)
        {
            _logger.LogError(ex, "Saving an imported SBOM failed.");
            return SbomImportResult.Fail("The SBOM could not be saved. Please try again.");
        }

        _logger.LogInformation("SBOM imported as analysis run {RunId} with {Count} components.", run.Id, sbom.Components.Count);

        return new SbomImportResult
        {
            AnalysisRunId = run.Id,
            ComponentCount = sbom.Components.Count,
            Warnings = parseResult.Warnings
        };
    }

    private static Component ToEntity(ParsedComponent parsed, bool isRoot) => new()
    {
        BomRef = parsed.Key,
        Name = parsed.Name,
        Version = parsed.Version,
        Type = parsed.Type,
        Purl = parsed.Purl,
        Ecosystem = parsed.Ecosystem,
        IsRoot = isRoot,
        Depth = null // calculated by the dependency graph analysis (Day 3)
    };
}
