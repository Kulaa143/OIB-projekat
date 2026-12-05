namespace DependencySecurityAnalyzer.Web.Models;

/// <summary>
/// Lifecycle of one analysis run (one uploaded SBOM).
/// </summary>
public enum AnalysisStatus
{
    Pending = 0,
    Running = 1,
    Completed = 2,
    Failed = 3,

    /// <summary>The SBOM was parsed and its components saved; graph and vulnerability analysis have not run yet.</summary>
    Imported = 4
}

/// <summary>
/// How much we know about the exposure of a vulnerable component.
/// This is a graph-based ESTIMATE, never proof of code reachability.
/// </summary>
public enum ExposureStatus
{
    /// <summary>The dependency graph is missing or incomplete for this component.</summary>
    Unknown = 0,

    /// <summary>Exposure was estimated from dependency depth and paths.</summary>
    Estimated = 1
}

/// <summary>
/// Result of a manual review performed by the user.
/// </summary>
public enum VerificationStatus
{
    Unverified = 0,
    Verified = 1,
    Rejected = 2
}
