using DependencySecurityAnalyzer.Web.Data;
using DependencySecurityAnalyzer.Web.Models;
using Microsoft.EntityFrameworkCore;

namespace DependencySecurityAnalyzer.Web.Services.History;

public interface IAnalysisHistoryService
{
    /// <summary>All imports, newest first, optionally of one project, paginated. Read-only.</summary>
    Task<AnalysisHistoryViewModel> GetAsync(AnalysisHistoryFilter filter, CancellationToken cancellationToken = default);
}

/// <summary>
/// Phase 5A: the "Istorija analiza" page. Reads existing imports and counts their data; it never changes or deletes anything.
///
/// Older imports are shown correctly because every value has a meaning when data is missing:
///   * before Day 3 (no "dependencies" saved): HasDependencyData = false, so the dependency count is shown as unknown;
///   * before Day 4 (no OSV check existed): VulnerabilityScanCompletedAt = null and all components NotChecked -> NotScanned.
///
/// Queries: one for the page of imports, then one grouped query each for check statuses, dependencies and findings
/// of the imports on the page (no query per import).
/// </summary>
public sealed class AnalysisHistoryService : IAnalysisHistoryService
{
    public const int PageSize = 25;

    private readonly AppDbContext _db;

    public AnalysisHistoryService(AppDbContext db)
    {
        _db = db;
    }

    public async Task<AnalysisHistoryViewModel> GetAsync(AnalysisHistoryFilter filter, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(filter);

        var projects = await _db.Projects
            .AsNoTracking()
            .OrderBy(p => p.Name)
            .Select(p => new ProjectOption(p.Id, p.Name))
            .ToListAsync(cancellationToken);
        var totalRuns = await _db.AnalysisRuns.CountAsync(cancellationToken);

        var query = _db.AnalysisRuns.AsNoTracking();
        if (filter.ProjectId is int projectId)
        {
            query = query.Where(r => r.ProjectId == projectId);
        }

        var paging = PageInfo.Create(filter.Page, PageSize, await query.CountAsync(cancellationToken));
        var runs = await query
            .OrderByDescending(r => r.StartedAt)
            .ThenByDescending(r => r.Id)
            .Skip(paging.Skip)
            .Take(paging.PageSize)
            .Select(r => new
            {
                r.Id,
                ProjectName = r.Project!.Name,
                r.SbomFileName,
                r.SbomSpecVersion,
                r.StartedAt,
                r.Status,
                r.ErrorMessage,
                r.HasDependencyData,
                r.VulnerabilityScanCompletedAt
            })
            .ToListAsync(cancellationToken);
        var ids = runs.Select(r => r.Id).ToList();

        var statusRows = await _db.Components
            .AsNoTracking()
            .Where(c => ids.Contains(c.AnalysisRunId) && !c.IsRoot)
            .GroupBy(c => new { c.AnalysisRunId, c.VulnerabilityCheckStatus })
            .Select(g => new { g.Key.AnalysisRunId, g.Key.VulnerabilityCheckStatus, Count = g.Count() })
            .ToListAsync(cancellationToken);

        var dependencyCounts = await _db.Dependencies
            .AsNoTracking()
            .Where(d => ids.Contains(d.ParentComponent!.AnalysisRunId))
            .GroupBy(d => d.ParentComponent!.AnalysisRunId)
            .Select(g => new { RunId = g.Key, Count = g.Count() })
            .ToDictionaryAsync(x => x.RunId, x => x.Count, cancellationToken);

        // One row per (import, OSV record) with the number of findings: enough for both counts.
        var findingRows = await _db.Findings
            .AsNoTracking()
            .Where(f => ids.Contains(f.Component!.AnalysisRunId))
            .GroupBy(f => new { f.Component!.AnalysisRunId, f.VulnerabilityId })
            .Select(g => new { g.Key.AnalysisRunId, Count = g.Count() })
            .ToListAsync(cancellationToken);

        var rows = runs.Select(r =>
        {
            int Count(VulnerabilityCheckStatus status) => statusRows
                .Where(s => s.AnalysisRunId == r.Id && s.VulnerabilityCheckStatus == status)
                .Sum(s => s.Count);
            var checks = new CheckStatusCounts(
                Count(VulnerabilityCheckStatus.NotChecked),
                Count(VulnerabilityCheckStatus.NoKnownVulnerabilities),
                Count(VulnerabilityCheckStatus.VulnerabilitiesFound),
                Count(VulnerabilityCheckStatus.Failed),
                Count(VulnerabilityCheckStatus.NotQueryable),
                Count(VulnerabilityCheckStatus.Incomplete));
            var runFindings = findingRows.Where(f => f.AnalysisRunId == r.Id).ToList();

            return new AnalysisHistoryRow
            {
                RunId = r.Id,
                ProjectName = r.ProjectName,
                SbomFileName = r.SbomFileName,
                SbomSpecVersion = r.SbomSpecVersion,
                ImportedAt = r.StartedAt,
                Status = r.Status,
                ErrorMessage = r.ErrorMessage,
                ComponentCount = checks.Total,
                HasDependencyData = r.HasDependencyData,
                DependencyCount = dependencyCounts.GetValueOrDefault(r.Id),
                OsvRecordCount = runFindings.Count,
                FindingCount = runFindings.Sum(f => f.Count),
                ScanCompletedAt = r.VulnerabilityScanCompletedAt,
                Checks = checks,
                ScanState = DetermineScanState(r.VulnerabilityScanCompletedAt, checks)
            };
        }).ToList();

        return new AnalysisHistoryViewModel
        {
            Filter = filter,
            Projects = projects,
            TotalRuns = totalRuns,
            Paging = paging,
            Rows = rows
        };
    }

    /// <summary>
    /// OSV check state of one import (Algoritmi.md, section 11):
    ///   1. never finished (no completion time) and nothing checked -> NotScanned;
    ///      no completion time but some components have a result (interrupted check) -> Incomplete;
    ///   2. every queried component failed and none was answered -> Failed;
    ///   3. some components failed, are incomplete or were not checked -> Incomplete;
    ///   4. nothing could be queried (and nothing failed) -> NothingQueryable;
    ///   5. otherwise -> Completed (components without a usable query are reported separately).
    /// </summary>
    public static ScanState DetermineScanState(DateTime? scanCompletedAt, CheckStatusCounts checks)
    {
        ArgumentNullException.ThrowIfNull(checks);

        if (scanCompletedAt is null)
        {
            return checks.NotChecked == checks.Total ? ScanState.NotScanned : ScanState.Incomplete;
        }

        if (checks.Failed > 0 && checks.Answered == 0 && checks.Incomplete == 0)
        {
            return ScanState.Failed;
        }

        if (checks.Failed > 0 || checks.Incomplete > 0 || checks.NotChecked > 0)
        {
            return ScanState.Incomplete;
        }

        if (checks.Answered == 0 && checks.NotQueryable > 0)
        {
            return ScanState.NothingQueryable;
        }

        return ScanState.Completed;
    }
}
