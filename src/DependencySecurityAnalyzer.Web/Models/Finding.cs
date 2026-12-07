using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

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
    /// Fixed version(s) taken from OSV data for this package ("affected[].ranges[].events[].fixed"),
    /// e.g. "4.17.21" or "3.0.5, 4.17.21". Filled by the OSV check since Phase 4A
    /// (see OsvVulnerabilityMapper.ReadFixedVersions). Null means "OSV lists no fixed version" — never invented.
    /// </summary>
    [StringLength(100)]
    public string? FixedVersion { get; set; }

    // ----- When OSV reported this finding (Day 4) -----

    /// <summary>When an OSV check first returned this vulnerability for this component (UTC).</summary>
    public DateTime? FirstDetectedAt { get; set; }

    /// <summary>
    /// The latest OSV check that returned this vulnerability for this component (UTC).
    /// Findings are never deleted automatically (manual verification must not be lost), so a finding
    /// that the latest check did NOT return keeps an older value here and is shown as "found earlier".
    /// </summary>
    public DateTime? LastConfirmedAt { get; set; }

    /// <summary>
    /// True when the latest OSV check of the component returned this finding.
    /// Requires Component to be loaded. Not stored in the database.
    /// </summary>
    [NotMapped]
    public bool IsConfirmedByLatestCheck => Component is not null && WasConfirmedByLatestCheckOf(Component);

    /// <summary>
    /// Same rule as IsConfirmedByLatestCheck, but with the owning component passed in explicitly
    /// (useful when the Component navigation is not loaded).
    /// </summary>
    public bool WasConfirmedByLatestCheckOf(Component component) =>
        LastConfirmedAt is not null
        && LastConfirmedAt == component.VulnerabilityCheckedAt
        && component.VulnerabilityCheckStatus is VulnerabilityCheckStatus.VulnerabilitiesFound or VulnerabilityCheckStatus.Incomplete;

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
