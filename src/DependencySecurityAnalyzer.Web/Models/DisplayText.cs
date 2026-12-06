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
}
