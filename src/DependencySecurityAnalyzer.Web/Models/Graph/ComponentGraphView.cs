namespace DependencySecurityAnalyzer.Web.Models.Graph;

/// <summary>One entry in the "choose an import" list on the Components page.</summary>
public class AnalysisRunOption
{
    public int Id { get; init; }
    public string ProjectName { get; init; } = string.Empty;
    public string? SbomFileName { get; init; }
    public DateTime ImportedAt { get; init; }
}

/// <summary>
/// Everything the Components page needs for one analysis run: statistics, nodes and edges.
/// It is also returned as JSON to the browser (Cytoscape.js draws it). It contains only data,
/// never HTML, and the browser inserts all text with textContent.
/// </summary>
public class ComponentGraphView
{
    public int AnalysisRunId { get; init; }
    public string ProjectName { get; init; } = string.Empty;
    public string? SbomFileName { get; init; }
    public DateTime ImportedAt { get; init; }

    /// <summary>False when the SBOM had no "dependencies" section (or was imported before Day 3).</summary>
    public bool HasDependencyData { get; init; }

    public bool HasRoot { get; init; }

    public GraphStatistics Statistics { get; init; } = new();
    public IReadOnlyList<GraphNodeView> Nodes { get; init; } = Array.Empty<GraphNodeView>();
    public IReadOnlyList<GraphEdgeView> Edges { get; init; } = Array.Empty<GraphEdgeView>();

    /// <summary>Representative cycles as readable labels, e.g. ["a@1.0", "b@2.0", "a@1.0"].</summary>
    public IReadOnlyList<IReadOnlyList<string>> Cycles { get; init; } = Array.Empty<IReadOnlyList<string>>();

    /// <summary>Warnings stored at import time.</summary>
    public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();
}

/// <summary>Counts shown on the Components page. The root (the application itself) is not counted as a component.</summary>
public class GraphStatistics
{
    public int TotalComponents { get; init; }
    public int Direct { get; init; }
    public int Transitive { get; init; }
    public int Unreachable { get; init; }
    public int Isolated { get; init; }
    public int Edges { get; init; }
    public int Cycles { get; init; }
    public int MaxDepth { get; init; }

    // Stored at import time (unknown references are not components, so they cannot be recomputed later).
    public int MissingRefs { get; init; }
    public int MissingDependsOn { get; init; }
    public int SelfReferences { get; init; }
    public int DuplicateDependencies { get; init; }
}

/// <summary>A node of the graph as sent to the browser.</summary>
public class GraphNodeView
{
    public int Id { get; init; }
    public string BomRef { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string? Version { get; init; }
    public string? Type { get; init; }
    public string? Ecosystem { get; init; }
    public string? Purl { get; init; }
    public bool IsRoot { get; init; }

    /// <summary>Shortest declared distance from the root; null when not reachable.</summary>
    public int? Depth { get; init; }

    /// <summary>Root, Direct, Transitive, Unreachable or Isolated (see GraphPosition).</summary>
    public string Position { get; init; } = string.Empty;

    public int ParentCount { get; init; }
    public int ChildCount { get; init; }
    public bool InCycle { get; init; }

    /// <summary>One shortest declared path from the root, as labels. Empty when not reachable.</summary>
    public IReadOnlyList<string> ShortestPath { get; init; } = Array.Empty<string>();
}

/// <summary>A directed edge as sent to the browser: Source depends on Target.</summary>
public class GraphEdgeView
{
    public int Source { get; init; }
    public int Target { get; init; }
    public bool InCycle { get; init; }
}
