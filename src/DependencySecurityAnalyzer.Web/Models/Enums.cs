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
/// Result of the latest OSV.dev check of ONE component (Day 4).
/// "Not checked", "failed", "not queryable" and "incomplete" never mean "no vulnerabilities".
/// </summary>
public enum VulnerabilityCheckStatus
{
    /// <summary>No OSV check has been run for this component yet.</summary>
    NotChecked = 0,

    /// <summary>OSV answered successfully and returned no known vulnerabilities for this package version.</summary>
    NoKnownVulnerabilities = 1,

    /// <summary>OSV answered successfully and returned at least one vulnerability.</summary>
    VulnerabilitiesFound = 2,

    /// <summary>The request failed (network, timeout, HTTP error or invalid response). Nothing is known.</summary>
    Failed = 3,

    /// <summary>A reliable query could not be built (no PURL, unknown ecosystem, no version, unreliable name...).</summary>
    NotQueryable = 4,

    /// <summary>OSV returned more result pages than the configured limit; the stored results are only partial.</summary>
    Incomplete = 5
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
