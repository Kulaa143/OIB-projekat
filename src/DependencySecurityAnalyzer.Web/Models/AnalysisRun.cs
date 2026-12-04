using System.ComponentModel.DataAnnotations;

namespace DependencySecurityAnalyzer.Web.Models;

/// <summary>
/// One analysis of one uploaded SBOM file. It is a snapshot:
/// components, dependencies and findings belong to the run in which they were found.
/// This makes the "Analysis History" page possible.
/// </summary>
public class AnalysisRun
{
    public int Id { get; set; }

    public int ProjectId { get; set; }
    public Project? Project { get; set; }

    /// <summary>Original file name, stored only for display. Never used as a file path.</summary>
    [StringLength(255)]
    public string? SbomFileName { get; set; }

    /// <summary>CycloneDX specification version declared in the SBOM, e.g. "1.5".</summary>
    [StringLength(20)]
    public string? SbomSpecVersion { get; set; }

    public AnalysisStatus Status { get; set; } = AnalysisStatus.Pending;

    public DateTime StartedAt { get; set; } = DateTime.UtcNow;
    public DateTime? CompletedAt { get; set; }

    /// <summary>A safe, user-friendly error message. Never a stack trace.</summary>
    [StringLength(1000)]
    public string? ErrorMessage { get; set; }

    public List<Component> Components { get; set; } = new();
}
