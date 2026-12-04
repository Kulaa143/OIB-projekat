using System.ComponentModel.DataAnnotations;

namespace DependencySecurityAnalyzer.Web.Models;

/// <summary>
/// The link "this component is affected by this vulnerability", plus our analysis of it:
/// estimated exposure, risk score and the user's manual verification.
/// </summary>
public class Finding
{
    public int Id { get; set; }

    public int ComponentId { get; set; }
    public Component? Component { get; set; }

    public int VulnerabilityId { get; set; }
    public Vulnerability? Vulnerability { get; set; }

    /// <summary>
    /// A fixed version taken from OSV data for this package, if OSV provides one.
    /// Null means "no fixed version is known" — we never invent one.
    /// </summary>
    [StringLength(100)]
    public string? FixedVersion { get; set; }

    // ----- Exposure estimation (graph-based heuristic, NOT code reachability) -----

    public ExposureStatus ExposureStatus { get; set; } = ExposureStatus.Unknown;

    /// <summary>Multiplier from the scoring configuration (1.00 / 0.85 / 0.70). Null when exposure is unknown.</summary>
    public double? ExposureFactor { get; set; }

    /// <summary>CVSS * ExposureFactor. Null when CVSS or exposure is unavailable.</summary>
    public double? RiskScore { get; set; }

    // ----- Manual verification (does not change the OSV data) -----

    public VerificationStatus VerificationStatus { get; set; } = VerificationStatus.Unverified;

    [StringLength(2000)]
    public string? VerificationNote { get; set; }

    public DateTime? VerifiedAt { get; set; }
}
