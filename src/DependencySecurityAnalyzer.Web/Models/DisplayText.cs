using DependencySecurityAnalyzer.Web.Services.Risk;

namespace DependencySecurityAnalyzer.Web.Models;

/// <summary>
/// Serbian (Latin) display names for enum values shown in the user interface.
/// The enum values themselves stay in English: they are used in code and stored in the database.
/// </summary>
public static class DisplayText
{
    public static string For(AnalysisStatus status) => status switch
    {
        AnalysisStatus.Pending => "Na čekanju",
        AnalysisStatus.Running => "U toku",
        AnalysisStatus.Completed => "Završeno",
        AnalysisStatus.Failed => "Neuspešno",
        AnalysisStatus.Imported => "Uvezeno",
        _ => status.ToString()
    };

    /// <summary>
    /// Labels for the OSV check status. Only NoKnownVulnerabilities means "checked, nothing known";
    /// every problem state has its own label and is never shown as "no vulnerabilities".
    /// </summary>
    public static string For(VulnerabilityCheckStatus status) => status switch
    {
        VulnerabilityCheckStatus.NotChecked => "Nije provereno",
        VulnerabilityCheckStatus.NoKnownVulnerabilities => "Provereno – nema poznatih ranjivosti",
        VulnerabilityCheckStatus.VulnerabilitiesFound => "Provereno – pronađene ranjivosti",
        VulnerabilityCheckStatus.Failed => "Provera nije uspela",
        VulnerabilityCheckStatus.NotQueryable => "Upit nije moguće formirati",
        VulnerabilityCheckStatus.Incomplete => "Provera nije kompletna",
        _ => status.ToString()
    };

    /// <summary>Badge tone (site.css "tone-*") for the OSV check status.</summary>
    public static string BadgeClass(VulnerabilityCheckStatus status) => status switch
    {
        VulnerabilityCheckStatus.NoKnownVulnerabilities => "tone-ok",
        VulnerabilityCheckStatus.VulnerabilitiesFound => "tone-danger",
        VulnerabilityCheckStatus.Failed => "tone-warn",
        VulnerabilityCheckStatus.Incomplete => "tone-warn",
        _ => "tone-neutral"
    };

    /// <summary>
    /// Exposure labels required by the specification. "Procenjena" (estimated) is deliberate:
    /// a dependency graph never proves that vulnerable code is executed.
    /// </summary>
    public static string For(ExposureStatus status) => status switch
    {
        ExposureStatus.Estimated => "Procenjena izloženost",
        ExposureStatus.Unknown => "Nepoznata izloženost",
        _ => status.ToString()
    };

    /// <summary>Manual review labels. "Potvrđeno" is the specification's "Ručno verifikovano".</summary>
    public static string For(VerificationStatus status) => status switch
    {
        VerificationStatus.Unverified => "Neverifikovano",
        VerificationStatus.Verified => "Ručno verifikovano – potvrđeno",
        VerificationStatus.Rejected => "Ručno odbačeno",
        _ => status.ToString()
    };

    public static string BadgeClass(VerificationStatus status) => status switch
    {
        VerificationStatus.Verified => "tone-dark",
        VerificationStatus.Rejected => "tone-neutral",
        _ => "tone-outline"
    };

    public static string For(RiskCategory category) => category switch
    {
        RiskCategory.Critical => "Kritičan",
        RiskCategory.High => "Visok",
        RiskCategory.Medium => "Srednji",
        RiskCategory.Low => "Nizak",
        RiskCategory.None => "Bez rizika (0.0)",
        _ => category.ToString()
    };

    /// <summary>
    /// Badge tone for a risk category: Critical dark red, High orange-red, Medium amber, Low green,
    /// "no risk" neutral. Teal is never used for severity (it marks actions and selection).
    /// </summary>
    public static string BadgeClass(RiskCategory category) => category switch
    {
        RiskCategory.Critical => "tone-critical",
        RiskCategory.High => "tone-high",
        RiskCategory.Medium => "tone-medium",
        RiskCategory.Low => "tone-low",
        _ => "tone-neutral"
    };

    /// <summary>Phase 5A: state of the OSV check of a whole import (Istorija analiza).</summary>
    public static string For(ScanState state) => state switch
    {
        ScanState.NotScanned => "Samo uvoz – OSV provera nije pokrenuta",
        ScanState.Completed => "OSV provera završena",
        ScanState.Incomplete => "OSV provera nepotpuna",
        ScanState.Failed => "OSV provera nije uspela",
        ScanState.NothingQueryable => "OSV provera – nijedna komponenta nema upit",
        _ => state.ToString()
    };

    public static string BadgeClass(ScanState state) => state switch
    {
        ScanState.Completed => "tone-ok",
        ScanState.Incomplete => "tone-warn",
        ScanState.Failed => "tone-danger",
        _ => "tone-neutral"
    };
}
