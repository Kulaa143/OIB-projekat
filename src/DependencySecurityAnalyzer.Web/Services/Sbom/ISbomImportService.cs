namespace DependencySecurityAnalyzer.Web.Services.Sbom;

/// <summary>
/// Full import workflow: validate the file, parse it, and save the project and its components.
/// </summary>
public interface ISbomImportService
{
    Task<SbomImportResult> ImportAsync(SbomImportRequest request, CancellationToken cancellationToken = default);
}

/// <summary>
/// Input for an import. It uses plain values (not IFormFile) so the service is independent of HTTP
/// and easy to test.
/// </summary>
public class SbomImportRequest
{
    public string? ProjectName { get; init; }
    public string? FileName { get; init; }
    public long Length { get; init; }

    /// <summary>Opens the uploaded content. Called only after the file-level checks pass.</summary>
    public Func<Stream> OpenReadStream { get; init; } = () => Stream.Null;
}

/// <summary>Outcome of an import: the new AnalysisRun id, or safe error messages.</summary>
public class SbomImportResult
{
    public bool Success => AnalysisRunId.HasValue && Errors.Count == 0;
    public int? AnalysisRunId { get; init; }
    public int ComponentCount { get; init; }
    public IReadOnlyList<string> Errors { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();

    public static SbomImportResult Fail(params string[] errors) => new() { Errors = errors };
    public static SbomImportResult Fail(IReadOnlyList<string> errors) => new() { Errors = errors };
}
