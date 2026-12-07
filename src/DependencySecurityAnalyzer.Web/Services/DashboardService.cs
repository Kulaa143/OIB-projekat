using DependencySecurityAnalyzer.Web.Data;
using DependencySecurityAnalyzer.Web.Models;
using Microsoft.EntityFrameworkCore;

namespace DependencySecurityAnalyzer.Web.Services;

/// <summary>
/// Counts real records in the database for the dashboard.
/// </summary>
public class DashboardService : IDashboardService
{
    private readonly AppDbContext _db;

    public DashboardService(AppDbContext db)
    {
        _db = db;
    }

    public async Task<DashboardSummary> GetSummaryAsync(CancellationToken cancellationToken = default)
    {
        return new DashboardSummary
        {
            ProjectCount = await _db.Projects.CountAsync(cancellationToken),
            AnalysisRunCount = await _db.AnalysisRuns.CountAsync(cancellationToken),
            ComponentCount = await _db.Components.CountAsync(c => !c.IsRoot, cancellationToken),
            VulnerabilityCount = await _db.Vulnerabilities.CountAsync(cancellationToken),
            FindingCount = await _db.Findings.CountAsync(cancellationToken),
            UnverifiedFindingCount = await _db.Findings
                .CountAsync(f => f.VerificationStatus == VerificationStatus.Unverified, cancellationToken)
        };
    }
}
