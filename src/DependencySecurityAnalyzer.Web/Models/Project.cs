using System.ComponentModel.DataAnnotations;

namespace DependencySecurityAnalyzer.Web.Models;

/// <summary>
/// A software project whose dependencies we analyze (for example "MyShop backend").
/// A project can be analyzed many times; every SBOM upload creates a new AnalysisRun.
/// </summary>
public class Project
{
    public int Id { get; set; }

    [Required]
    [StringLength(200)]
    public string Name { get; set; } = string.Empty;

    [StringLength(1000)]
    public string? Description { get; set; }

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

    public List<AnalysisRun> AnalysisRuns { get; set; } = new();
}
