using System.ComponentModel.DataAnnotations;

namespace DependencySecurityAnalyzer.Web.Models;

/// <summary>
/// One software package listed in an SBOM (a node in the dependency graph).
/// Example: name "lodash", version "4.17.20", ecosystem "npm",
/// purl "pkg:npm/lodash@4.17.20".
/// </summary>
public class Component
{
    public int Id { get; set; }

    public int AnalysisRunId { get; set; }
    public AnalysisRun? AnalysisRun { get; set; }

    /// <summary>
    /// Stable identifier of the component inside one SBOM. It is the CycloneDX "bom-ref" when present;
    /// otherwise it falls back to the PURL, and then to "name@version" (see CycloneDxParser).
    /// Dependency edges (Day 3) are matched using this value.
    /// </summary>
    [Required]
    [StringLength(1000)]
    public string BomRef { get; set; } = string.Empty;

    [Required]
    [StringLength(300)]
    public string Name { get; set; } = string.Empty;

    [StringLength(100)]
    public string? Version { get; set; }

    /// <summary>CycloneDX component type, e.g. "library", "framework", "application". Null when not provided.</summary>
    [StringLength(50)]
    public string? Type { get; set; }

    /// <summary>OSV ecosystem name such as "npm", "PyPI", "Maven", "NuGet". Null when unknown.</summary>
    [StringLength(50)]
    public string? Ecosystem { get; set; }

    /// <summary>Package URL (purl). Null when the SBOM does not provide one.</summary>
    [StringLength(1000)]
    public string? Purl { get; set; }

    /// <summary>True for the application itself (CycloneDX metadata.component), the root of the graph.</summary>
    public bool IsRoot { get; set; }

    /// <summary>
    /// Shortest distance from the root (1 = direct dependency, 2+ = transitive).
    /// Null when the graph does not connect this component to the root.
    /// </summary>
    public int? Depth { get; set; }

    /// <summary>Edges where this component is the parent ("this depends on ...").</summary>
    public List<Dependency> DependsOn { get; set; } = new();

    /// <summary>Edges where this component is the child ("... depends on this").</summary>
    public List<Dependency> RequiredBy { get; set; } = new();

    public List<Finding> Findings { get; set; } = new();

    // ----- Latest OSV.dev vulnerability check (Day 4) -----

    /// <summary>Result of the latest OSV check. Stored as text in the database.</summary>
    public VulnerabilityCheckStatus VulnerabilityCheckStatus { get; set; } = VulnerabilityCheckStatus.NotChecked;

    /// <summary>
    /// When the latest check ran (UTC). Findings whose LastConfirmedAt equals this value were
    /// returned by OSV in this latest check; older findings were found earlier and not re-confirmed.
    /// </summary>
    public DateTime? VulnerabilityCheckedAt { get; set; }

    /// <summary>Short, safe explanation for "not queryable", "failed" and "incomplete" (Serbian, shown to the user).</summary>
    [StringLength(300)]
    public string? VulnerabilityCheckMessage { get; set; }
}
