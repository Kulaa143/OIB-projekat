using DependencySecurityAnalyzer.Web.Data;
using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Models.Graph;
using DependencySecurityAnalyzer.Web.Models.Sbom;
using DependencySecurityAnalyzer.Web.Services.Graph;
using Microsoft.EntityFrameworkCore;

namespace DependencySecurityAnalyzer.Web.Services.Sbom;

/// <summary>
/// Coordinates the import. It does not parse JSON or analyze the graph itself; it calls:
///   ISbomFileValidator -> ICycloneDxParser -> IDependencyGraphAnalyzer -> AppDbContext.
/// Components, dependency edges, depths and warnings are saved in ONE SaveChanges call, which is
/// one database transaction: nothing (not even part of the graph) is saved unless every step succeeds.
/// </summary>
public class SbomImportService : ISbomImportService
{
    public const int MaxProjectNameLength = 200;

    /// <summary>Upper limit for stored warnings (they are aggregated, so normally there are only a few).</summary>
    public const int MaxStoredWarnings = 50;

    private readonly AppDbContext _db;
    private readonly ISbomFileValidator _fileValidator;
    private readonly ICycloneDxParser _parser;
    private readonly IDependencyGraphAnalyzer _graphAnalyzer;
    private readonly ILogger<SbomImportService> _logger;

    public SbomImportService(
        AppDbContext db,
        ISbomFileValidator fileValidator,
        ICycloneDxParser parser,
        IDependencyGraphAnalyzer graphAnalyzer,
        ILogger<SbomImportService> logger)
    {
        _db = db;
        _fileValidator = fileValidator;
        _parser = parser;
        _graphAnalyzer = graphAnalyzer;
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
            errors.Add("Naziv projekta je obavezan.");
        }
        else if (projectName.Length > MaxProjectNameLength)
        {
            errors.Add($"Naziv projekta može imati najviše {MaxProjectNameLength} znakova.");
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

        // ----- 3. Dependency graph (in memory, before anything is saved) -----
        var graph = _graphAnalyzer.Analyze(new DependencyGraphInput
        {
            RootKey = sbom.RootComponent?.Key,
            ComponentKeys = AllComponents(sbom).Select(c => c.Key).ToList(),
            Declarations = sbom.Dependencies
        });

        var warnings = parseResult.Warnings
            .Concat(_graphAnalyzer.DescribeIssues(graph, includeConnectivity: sbom.HasDependencySection))
            .ToList();

        // ----- 4. Save: project (existing or new) + analysis run + components + edges -----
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
            CompletedAt = now,
            HasDependencyData = sbom.HasDependencySection,
            MissingRefCount = graph.MissingRefs.Count,
            MissingDependsOnCount = graph.MissingDependsOnTargets.Count,
            SelfReferenceCount = graph.SelfReferences.Count,
            DuplicateDependencyCount = graph.DuplicateEdgeCount,
            ImportWarnings = warnings.Take(MaxStoredWarnings).ToList()
        };

        // Key -> entity, so edges can be connected by key. EF Core fills in the database IDs when saving.
        var entities = new Dictionary<string, Component>(StringComparer.Ordinal);
        foreach (var parsed in AllComponents(sbom))
        {
            var entity = ToEntity(parsed, isRoot: ReferenceEquals(parsed, sbom.RootComponent), graph);
            entities.Add(parsed.Key, entity);
            run.Components.Add(entity);
        }

        // The run and its components are tracked first, WITHOUT edges.
        _db.AnalysisRuns.Add(run);

        // Only edges that the analyzer accepted (both ends exist, no self-reference, no duplicate).
        // Phase 8: every edge is added on its own. Both ends are already tracked, so EF Core does not
        // walk further. If the edges were in the components' DependsOn collections before Add(run),
        // EF Core would follow a long chain recursively (A -> B -> C ...) and crash the process with a
        // stack overflow (audit finding S1). One SaveChanges below still means one transaction.
        foreach (var edge in graph.Edges)
        {
            _db.Dependencies.Add(new Dependency
            {
                ParentComponent = entities[edge.Parent],
                ChildComponent = entities[edge.Child]
            });
        }

        try
        {
            // SaveChanges runs in a single transaction: either everything is saved or nothing is.
            await _db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException ex)
        {
            _logger.LogError(ex, "Saving an imported SBOM failed.");
            return SbomImportResult.Fail("SBOM nije moguće sačuvati. Pokušajte ponovo.");
        }

        _logger.LogInformation("SBOM imported as analysis run {RunId} with {Count} components and {EdgeCount} dependency edges.",
            run.Id, sbom.Components.Count, graph.Edges.Count);

        return new SbomImportResult
        {
            AnalysisRunId = run.Id,
            ComponentCount = sbom.Components.Count,
            Warnings = warnings
        };
    }

    /// <summary>The root first (when present), then all other components.</summary>
    private static IEnumerable<ParsedComponent> AllComponents(ParsedSbom sbom) =>
        sbom.RootComponent is null ? sbom.Components : sbom.Components.Prepend(sbom.RootComponent);

    private static Component ToEntity(ParsedComponent parsed, bool isRoot, DependencyGraphResult graph) => new()
    {
        BomRef = parsed.Key,
        Name = parsed.Name,
        Version = parsed.Version,
        Type = parsed.Type,
        Purl = parsed.Purl,
        Ecosystem = parsed.Ecosystem,
        IsRoot = isRoot,
        // Shortest DECLARED distance from the root; null when no declared path exists (exposure Unknown).
        Depth = graph.Depths.TryGetValue(parsed.Key, out var depth) ? depth : null
    };
}
