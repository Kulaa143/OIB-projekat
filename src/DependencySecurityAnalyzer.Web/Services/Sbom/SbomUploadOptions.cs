namespace DependencySecurityAnalyzer.Web.Services.Sbom;

/// <summary>
/// Limits for SBOM upload, read from the "SbomUpload" section of appsettings.json.
/// </summary>
public class SbomUploadOptions
{
    public const string SectionName = "SbomUpload";

    /// <summary>Maximum accepted file size in bytes. Default: 5 MB.</summary>
    public long MaxFileSizeBytes { get; set; } = 5 * 1024 * 1024;

    /// <summary>Maximum number of components in one SBOM (protects memory and the database).</summary>
    public int MaxComponents { get; set; } = 10_000;
}
