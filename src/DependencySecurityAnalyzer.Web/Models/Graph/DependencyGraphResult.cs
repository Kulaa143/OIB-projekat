using DependencySecurityAnalyzer.Web.Models.Sbom;

namespace DependencySecurityAnalyzer.Web.Models.Graph;

/// <summary>
/// Input for DependencyGraphAnalyzer. Components are identified by their stable key
/// (the bom-ref, see CycloneDxParser.BuildKey), so the same analyzer works both during import
/// (before database IDs exist) and when a graph is loaded back from the database.
/// </summary>
public class DependencyGraphInput
{
    /// <summary>Key of the root component (the application). Null when the SBOM has no metadata.component.</summary>
    public string? RootKey { get; init; }

    /// <summary>Keys of all components, including the root. Order is kept (it makes results deterministic).</summary>
    public IReadOnlyList<string> ComponentKeys { get; init; } = Array.Empty<string>();

    /// <summary>Declared relationships (CycloneDX "dependencies" entries).</summary>
    public IReadOnlyList<ParsedDependency> Declarations { get; init; } = Array.Empty<ParsedDependency>();
}

/// <summary>A valid, de-duplicated directed edge: Parent depends on Child.</summary>
public readonly record struct GraphEdge(string Parent, string Child);

/// <summary>A dependsOn value that does not match any component: Ref -> Target (Target is unknown).</summary>
public readonly record struct MissingDependencyTarget(string Ref, string Target);

/// <summary>
/// Where a component sits in the declared dependency graph.
/// These are SEPARATE categories on purpose (an isolated component is not the same as an unreachable one).
/// </summary>
public enum GraphPosition
{
    /// <summary>The application itself (depth 0).</summary>
    Root,

    /// <summary>Shortest path from the root has length 1.</summary>
    Direct,

    /// <summary>Shortest path from the root has length 2 or more.</summary>
    Transitive,

    /// <summary>Has at least one valid edge, but no path leads to it from the root (or the root is unknown).</summary>
    Unreachable,

    /// <summary>Has no valid edges at all (neither parents nor children).</summary>
    Isolated
}

/// <summary>
/// Result of the dependency graph analysis. Everything here describes the DECLARED structure of the SBOM.
/// It does not prove that any code is executed.
/// </summary>
public class DependencyGraphResult
{
    /// <summary>Maximum number of representative cycles kept (the total count is still exact).</summary>
    public const int MaxRepresentativeCycles = 100;

    public string? RootKey { get; init; }

    /// <summary>Valid, unique edges in declaration order.</summary>
    public IReadOnlyList<GraphEdge> Edges { get; init; } = Array.Empty<GraphEdge>();

    /// <summary>Shortest distance from the root, only for components reachable from the root (root = 0).</summary>
    public IReadOnlyDictionary<string, int> Depths { get; init; } = new Dictionary<string, int>();

    /// <summary>
    /// For each reachable component (except the root): the parent through which BFS first reached it.
    /// Following these links back gives one shortest path from the root.
    /// </summary>
    public IReadOnlyDictionary<string, string> ShortestPathParent { get; init; } = new Dictionary<string, string>();

    public IReadOnlyDictionary<string, GraphPosition> Positions { get; init; } = new Dictionary<string, GraphPosition>();

    /// <summary>"ref" values of dependency entries that do not match any component (entry ignored).</summary>
    public IReadOnlyList<string> MissingRefs { get; init; } = Array.Empty<string>();

    /// <summary>"dependsOn" values that do not match any component (edge ignored).</summary>
    public IReadOnlyList<MissingDependencyTarget> MissingDependsOnTargets { get; init; } = Array.Empty<MissingDependencyTarget>();

    /// <summary>Components that declare a dependency on themselves (A -> A). Such edges are ignored.</summary>
    public IReadOnlyList<string> SelfReferences { get; init; } = Array.Empty<string>();

    /// <summary>How many repeated edges were removed (same parent and child declared more than once).</summary>
    public int DuplicateEdgeCount { get; init; }

    /// <summary>How many dependency entries repeated a "ref" that already had an entry (their lists were merged).</summary>
    public int DuplicateRefEntryCount { get; init; }

    /// <summary>
    /// Number of cyclic edges found by DFS (edges that lead back to a component on the current DFS path).
    /// Each such edge closes at least one cycle.
    /// </summary>
    public int CycleCount { get; init; }

    /// <summary>One representative cycle per cyclic edge, e.g. [a, b, c, a]. At most MaxRepresentativeCycles.</summary>
    public IReadOnlyList<IReadOnlyList<string>> Cycles { get; init; } = Array.Empty<IReadOnlyList<string>>();

    /// <summary>All edges that lie on a representative cycle (used to highlight them in the UI).</summary>
    public IReadOnlySet<GraphEdge> CyclicEdges { get; init; } = new HashSet<GraphEdge>();

    /// <summary>Returns one shortest path from the root to the component, or an empty list when it is not reachable.</summary>
    public IReadOnlyList<string> GetShortestPath(string key)
    {
        if (!Depths.ContainsKey(key))
        {
            return Array.Empty<string>();
        }

        var path = new List<string> { key };
        var current = key;
        while (ShortestPathParent.TryGetValue(current, out var parent))
        {
            path.Add(parent);
            current = parent;
        }

        path.Reverse();
        return path;
    }

    public int CountPosition(GraphPosition position) => Positions.Values.Count(p => p == position);
}
