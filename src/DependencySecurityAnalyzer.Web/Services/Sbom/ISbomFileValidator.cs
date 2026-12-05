namespace DependencySecurityAnalyzer.Web.Services.Sbom;

/// <summary>
/// File-level checks that happen BEFORE the content is read:
/// is there a file, is it small enough, does it have the expected extension.
/// </summary>
public interface ISbomFileValidator
{
    /// <summary>Returns a list of safe error messages. An empty list means the file is acceptable.</summary>
    IReadOnlyList<string> Validate(string? fileName, long length);

    /// <summary>
    /// Returns a display-only version of the uploaded file name (no directories, no control characters,
    /// limited length). The result is never used to build a file path.
    /// </summary>
    string SanitizeFileName(string? fileName);
}
