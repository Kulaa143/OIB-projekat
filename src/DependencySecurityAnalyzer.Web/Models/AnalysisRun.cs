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

    // ----- Dependency graph information saved at import time (Day 3) -----

    /// <summary>
    /// True when the SBOM contained a "dependencies" section. False means relationships are unknown
    /// (also true for runs imported before Day 3), so depth and exposure must be treated as Unknown.
    /// </summary>
    public bool HasDependencyData { get; set; }

    /// <summary>Dependency entries whose "ref" matched no component (the entry was ignored).</summary>
    public int MissingRefCount { get; set; }

    /// <summary>"dependsOn" values that matched no component (the relationship was ignored).</summary>
    public int MissingDependsOnCount { get; set; }

    /// <summary>Components that declared a dependency on themselves (ignored).</summary>
    public int SelfReferenceCount { get; set; }

    /// <summary>Repeated relationships that were removed.</summary>
    public int DuplicateDependencyCount { get; set; }

    /// <summary>
    /// Import warnings (parser + graph analysis), so they are not lost after the first page view.
    /// Messages are short and contain only shortened identifiers from the SBOM. Stored as JSON.
    /// </summary>
    public List<string> ImportWarnings { get; set; } = new();

    // ----- OSV.dev vulnerability check (Day 4) -----

    /// <summary>
    /// When the latest OSV check of this run finished (UTC). Null = never checked.
    /// The per-status counts are calculated from the components, so they are not stored twice.
    /// </summary>
    public DateTime? VulnerabilityScanCompletedAt { get; set; }
}
