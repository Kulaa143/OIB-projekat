using System.ComponentModel.DataAnnotations;

namespace DependencySecurityAnalyzer.Web.Models;

/// <summary>Data for the SBOM Upload page (form values + messages).</summary>
public class SbomUploadViewModel
{
    [Display(Name = "Project name")]
    public string? ProjectName { get; set; }

    public long MaxFileSizeBytes { get; set; }
    public IReadOnlyList<string> SupportedVersions { get; set; } = Array.Empty<string>();
    public IReadOnlyList<string> Errors { get; set; } = Array.Empty<string>();
}
