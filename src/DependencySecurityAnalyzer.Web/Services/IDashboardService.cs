using DependencySecurityAnalyzer.Web.Models;

namespace DependencySecurityAnalyzer.Web.Services;

/// <summary>
/// Builds the summary shown on the dashboard.
/// An interface lets the controller depend on "what" (a summary) instead of "how" (EF queries),
/// and makes the controller easy to test.
/// </summary>
public interface IDashboardService
{
    Task<DashboardSummary> GetSummaryAsync(int recentCount = 5, CancellationToken cancellationToken = default);
}
