using DependencySecurityAnalyzer.Web.Data;
using DependencySecurityAnalyzer.Web.Models.Graph;
using DependencySecurityAnalyzer.Web.Models.Sbom;
using Microsoft.EntityFrameworkCore;

namespace DependencySecurityAnalyzer.Web.Services.Graph;

/// <summary>
/// Reads one analysis run from the database with exactly three queries (run, components, edges),
/// so there is no N+1 problem, and re-runs DependencyGraphAnalyzer on the stored edges to get
/// positions, shortest paths and cycles. The same analyzer is used as during import, so the result
/// is consistent with the stored Depth values.
/// </summary>
public class ComponentGraphService : IComponentGraphService
{
    private readonly AppDbContext _db;
    private readonly IDependencyGraphAnalyzer _analyzer;

    public ComponentGraphService(AppDbContext db, IDependencyGraphAnalyzer analyzer)
    {
        _db = db;
        _analyzer = analyzer;
    }

    public async Task<IReadOnlyList<AnalysisRunOption>> GetAnalysisRunsAsync(CancellationToken cancellationToken = default)
    {
        return await _db.AnalysisRuns
            .AsNoTracking()
            .OrderByDescending(r => r.StartedAt)
            .ThenByDescending(r => r.Id)
            .Select(r => new AnalysisRunOption
            {
                Id = r.Id,
                ProjectName = r.Project!.Name,
                SbomFileName = r.SbomFileName,
                ImportedAt = r.StartedAt
            })
            .ToListAsync(cancellationToken);
    }

    public async Task<ComponentGraphView?> GetGraphAsync(int analysisRunId, CancellationToken cancellationToken = default)
    {
        // Query 1: the run itself.
        var run = await _db.AnalysisRuns
            .AsNoTracking()
            .Where(r => r.Id == analysisRunId)
            .Select(r => new
            {
                r.Id,
                ProjectName = r.Project!.Name,
                r.SbomFileName,
                r.StartedAt,
                r.HasDependencyData,
                r.MissingRefCount,
                r.MissingDependsOnCount,
                r.SelfReferenceCount,
                r.DuplicateDependencyCount,
                r.ImportWarnings
            })
            .FirstOrDefaultAsync(cancellationToken);

        if (run is null)
        {
            return null;
        }

        // Query 2: all components of this run (root first, then by name).
        var components = await _db.Components
            .AsNoTracking()
            .Where(c => c.AnalysisRunId == analysisRunId)
            .OrderByDescending(c => c.IsRoot)
            .ThenBy(c => c.Name)
            .ThenBy(c => c.Id)
            .ToListAsync(cancellationToken);

        // Query 3: all edges whose parent belongs to this run. Edges always connect components of the
        // same run (import creates them that way), so edges of other imports are never included.
        var edges = await _db.Dependencies
            .AsNoTracking()
            .Where(d => d.ParentComponent!.AnalysisRunId == analysisRunId)
            .OrderBy(d => d.Id)
            .Select(d => new { d.ParentComponentId, d.ChildComponentId })
            .ToListAsync(cancellationToken);

        var keyById = components.ToDictionary(c => c.Id, c => c.BomRef);
        var labelByKey = components.ToDictionary(c => c.BomRef, c => Label(c.Name, c.Version), StringComparer.Ordinal);
        var idByKey = components.ToDictionary(c => c.BomRef, c => c.Id, StringComparer.Ordinal);
        var root = components.FirstOrDefault(c => c.IsRoot);

        // Rebuild the declarations from the stored edges and analyze again (in memory).
        var declarations = edges
            .Where(e => keyById.ContainsKey(e.ParentComponentId) && keyById.ContainsKey(e.ChildComponentId))
            .GroupBy(e => e.ParentComponentId)
            .Select(g => new ParsedDependency
            {
                Ref = keyById[g.Key],
                DependsOn = g.Select(e => keyById[e.ChildComponentId]).ToList()
            })
            .ToList();

        var graph = _analyzer.Analyze(new DependencyGraphInput
        {
            RootKey = root?.BomRef,
            ComponentKeys = components.Select(c => c.BomRef).ToList(),
            Declarations = declarations
        });

        var parentCount = graph.Edges.GroupBy(e => e.Child).ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
        var childCount = graph.Edges.GroupBy(e => e.Parent).ToDictionary(g => g.Key, g => g.Count(), StringComparer.Ordinal);
        var inCycle = new HashSet<string>(graph.CyclicEdges.SelectMany(e => new[] { e.Parent, e.Child }), StringComparer.Ordinal);

        var nodes = components.Select(c => new GraphNodeView
        {
            Id = c.Id,
            BomRef = c.BomRef,
            Name = c.Name,
            Version = c.Version,
            Type = c.Type,
            Ecosystem = c.Ecosystem,
            Purl = c.Purl,
            IsRoot = c.IsRoot,
            Depth = graph.Depths.TryGetValue(c.BomRef, out var depth) ? depth : null,
            Position = graph.Positions[c.BomRef].ToString(),
            ParentCount = parentCount.GetValueOrDefault(c.BomRef),
            ChildCount = childCount.GetValueOrDefault(c.BomRef),
            InCycle = inCycle.Contains(c.BomRef),
            ShortestPath = graph.GetShortestPath(c.BomRef).Select(k => labelByKey[k]).ToList()
        }).ToList();

        var edgeViews = graph.Edges.Select(e => new GraphEdgeView
        {
            Source = idByKey[e.Parent],
            Target = idByKey[e.Child],
            InCycle = graph.CyclicEdges.Contains(e)
        }).ToList();

        var nonRootDepths = graph.Depths.Where(d => d.Key != graph.RootKey).Select(d => d.Value).ToList();

        return new ComponentGraphView
        {
            AnalysisRunId = run.Id,
            ProjectName = run.ProjectName,
            SbomFileName = run.SbomFileName,
            ImportedAt = run.StartedAt,
            HasDependencyData = run.HasDependencyData,
            HasRoot = root is not null,
            Nodes = nodes,
            Edges = edgeViews,
            Cycles = graph.Cycles.Select(cycle => (IReadOnlyList<string>)cycle.Select(k => labelByKey[k]).ToList()).ToList(),
            Warnings = run.ImportWarnings,
            Statistics = new GraphStatistics
            {
                TotalComponents = components.Count(c => !c.IsRoot),
                Direct = graph.CountPosition(GraphPosition.Direct),
                Transitive = graph.CountPosition(GraphPosition.Transitive),
                Unreachable = graph.CountPosition(GraphPosition.Unreachable),
                Isolated = graph.CountPosition(GraphPosition.Isolated),
                Edges = graph.Edges.Count,
                Cycles = graph.CycleCount,
                MaxDepth = nonRootDepths.Count == 0 ? 0 : nonRootDepths.Max(),
                MissingRefs = run.MissingRefCount,
                MissingDependsOn = run.MissingDependsOnCount,
                SelfReferences = run.SelfReferenceCount,
                DuplicateDependencies = run.DuplicateDependencyCount
            }
        };
    }

    private static string Label(string name, string? version) => version is null ? name : $"{name}@{version}";
}
