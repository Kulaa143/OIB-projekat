using DependencySecurityAnalyzer.Web.Data;
using DependencySecurityAnalyzer.Web.Models;
using Microsoft.EntityFrameworkCore;

namespace DependencySecurityAnalyzer.Web.Services;

public class ProjectService : IProjectService
{
    private readonly AppDbContext _db;

    public ProjectService(AppDbContext db)
    {
        _db = db;
    }

    public async Task<IReadOnlyList<ProjectListItem>> GetProjectsAsync(CancellationToken cancellationToken = default)
    {
        return await _db.Projects
            .AsNoTracking()
            .OrderBy(p => p.Name)
            .Select(p => new ProjectListItem
            {
                Id = p.Id,
                Name = p.Name,
                CreatedAt = p.CreatedAt,
                AnalysisRunCount = p.AnalysisRuns.Count,
                LatestAnalysisRunId = p.AnalysisRuns
                    .OrderByDescending(r => r.StartedAt)
                    .Select(r => (int?)r.Id)
                    .FirstOrDefault(),
                LatestImportAt = p.AnalysisRuns
                    .OrderByDescending(r => r.StartedAt)
                    .Select(r => (DateTime?)r.StartedAt)
                    .FirstOrDefault()
            })
            .ToListAsync(cancellationToken);
    }

    public async Task<AnalysisRun?> GetAnalysisRunAsync(int analysisRunId, CancellationToken cancellationToken = default)
    {
        return await _db.AnalysisRuns
            .AsNoTracking()
            .Include(r => r.Project)
            .Include(r => r.Components.OrderByDescending(c => c.IsRoot).ThenBy(c => c.Name))
                .ThenInclude(c => c.Findings)
                .ThenInclude(f => f.Vulnerability)
            .AsSplitQuery()
            .FirstOrDefaultAsync(r => r.Id == analysisRunId, cancellationToken);
    }
}
