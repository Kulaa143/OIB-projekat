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

    /// <summary>Bootstrap badge color for the OSV check status.</summary>
    public static string BadgeClass(VulnerabilityCheckStatus status) => status switch
    {
        VulnerabilityCheckStatus.NoKnownVulnerabilities => "text-bg-success",
        VulnerabilityCheckStatus.VulnerabilitiesFound => "text-bg-danger",
        VulnerabilityCheckStatus.Failed => "text-bg-warning",
        VulnerabilityCheckStatus.Incomplete => "text-bg-warning",
        _ => "text-bg-secondary"
    };
}
