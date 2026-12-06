using DependencySecurityAnalyzer.Web.Models.Graph;

namespace DependencySecurityAnalyzer.Web.Services.Graph;

/// <summary>
/// Dependency graph analysis (documented in Documentation/Algoritmi.md, section 1).
///
/// Steps:
///   1. Build edges ONLY from explicit "ref -> dependsOn" declarations. Unknown references,
///      self-references and duplicate edges are skipped and reported (nothing is invented).
///   2. BFS (breadth-first search) from the root: the first time BFS reaches a component is
///      always via a shortest path, so that distance is the component's Depth.
///   3. Classify every component: Root, Direct (depth 1), Transitive (depth >= 2),
///      Unreachable (has edges but no path from the root), Isolated (no edges at all).
///   4. Iterative DFS (depth-first search) with three colours finds cyclic edges and one
///      representative cycle for each of them. It does NOT try to list every possible cycle
///      (their number can grow exponentially).
///
/// Both traversals mark visited components, so cycles can never cause an infinite loop.
/// Neither traversal is recursive, so very deep graphs cannot cause a stack overflow.
/// Time complexity: O(V + E) (V = components, E = edges).
///
/// IMPORTANT: the result describes DECLARED dependencies from the SBOM. It is not proof that
/// the code of a component is ever executed.
/// </summary>
public class DependencyGraphAnalyzer : IDependencyGraphAnalyzer
{
    private const int MaxExamplesPerWarning = 5;

    public DependencyGraphResult Analyze(DependencyGraphInput input)
    {
        ArgumentNullException.ThrowIfNull(input);

        var known = new HashSet<string>(input.ComponentKeys, StringComparer.Ordinal);
        var rootKey = input.RootKey is not null && known.Contains(input.RootKey) ? input.RootKey : null;

        // ----- 1. Edges from explicit declarations only -----
        var adjacency = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        var edgeSet = new HashSet<GraphEdge>();
        var edges = new List<GraphEdge>();

        var missingRefs = new List<string>();
        var missingRefSet = new HashSet<string>(StringComparer.Ordinal);
        var missingTargets = new List<MissingDependencyTarget>();
        var missingTargetSet = new HashSet<MissingDependencyTarget>();
        var selfReferences = new List<string>();
        var selfReferenceSet = new HashSet<string>(StringComparer.Ordinal);
        var seenRefs = new HashSet<string>(StringComparer.Ordinal);
        var duplicateEdges = 0;
        var duplicateRefEntries = 0;

        foreach (var declaration in input.Declarations)
        {
            if (!known.Contains(declaration.Ref))
            {
                // The entry describes a component that is not in the SBOM: we cannot attach its edges to anything.
                if (missingRefSet.Add(declaration.Ref))
                {
                    missingRefs.Add(declaration.Ref);
                }

                continue;
            }

            if (!seenRefs.Add(declaration.Ref))
            {
                duplicateRefEntries++; // a second entry for the same ref: its edges are merged with the first one
            }

            foreach (var target in declaration.DependsOn)
            {
                if (string.Equals(target, declaration.Ref, StringComparison.Ordinal))
                {
                    if (selfReferenceSet.Add(target))
                    {
                        selfReferences.Add(target);
                    }

                    continue;
                }

                if (!known.Contains(target))
                {
                    var missing = new MissingDependencyTarget(declaration.Ref, target);
                    if (missingTargetSet.Add(missing))
                    {
                        missingTargets.Add(missing);
                    }

                    continue;
                }

                var edge = new GraphEdge(declaration.Ref, target);
                if (!edgeSet.Add(edge))
                {
                    duplicateEdges++;
                    continue;
                }

                edges.Add(edge);
                if (!adjacency.TryGetValue(edge.Parent, out var children))
                {
                    children = new List<string>();
                    adjacency[edge.Parent] = children;
                }

                children.Add(edge.Child);
            }
        }

        // ----- 2. BFS: shortest depth from the root -----
        var depths = new Dictionary<string, int>(StringComparer.Ordinal);
        var shortestPathParent = new Dictionary<string, string>(StringComparer.Ordinal);

        if (rootKey is not null)
        {
            var queue = new Queue<string>();
            depths[rootKey] = 0;
            queue.Enqueue(rootKey);

            while (queue.Count > 0)
            {
                var current = queue.Dequeue();
                if (!adjacency.TryGetValue(current, out var children))
                {
                    continue;
                }

                foreach (var child in children)
                {
                    // Already visited = already has a depth that is shorter or equal. This check also stops cycles.
                    if (depths.ContainsKey(child))
                    {
                        continue;
                    }

                    depths[child] = depths[current] + 1;
                    shortestPathParent[child] = current;
                    queue.Enqueue(child);
                }
            }
        }

        // ----- 3. Classification -----
        var hasAnyEdge = new HashSet<string>(StringComparer.Ordinal);
        foreach (var edge in edges)
        {
            hasAnyEdge.Add(edge.Parent);
            hasAnyEdge.Add(edge.Child);
        }

        var positions = new Dictionary<string, GraphPosition>(StringComparer.Ordinal);
        foreach (var key in known)
        {
            positions[key] = key == rootKey
                ? GraphPosition.Root
                : depths.TryGetValue(key, out var depth)
                    ? depth == 1 ? GraphPosition.Direct : GraphPosition.Transitive
                    : hasAnyEdge.Contains(key) ? GraphPosition.Unreachable : GraphPosition.Isolated;
        }

        // ----- 4. Cycles -----
        var (cycleCount, cycles, cyclicEdges) = FindCycles(input.ComponentKeys, rootKey, adjacency);

        return new DependencyGraphResult
        {
            RootKey = rootKey,
            Edges = edges,
            Depths = depths,
            ShortestPathParent = shortestPathParent,
            Positions = positions,
            MissingRefs = missingRefs,
            MissingDependsOnTargets = missingTargets,
            SelfReferences = selfReferences,
            DuplicateEdgeCount = duplicateEdges,
            DuplicateRefEntryCount = duplicateRefEntries,
            CycleCount = cycleCount,
            Cycles = cycles,
            CyclicEdges = cyclicEdges
        };
    }

    /// <summary>
    /// Iterative DFS with three colours:
    ///   White = not visited yet, Gray = on the current DFS path, Black = completely finished.
    /// An edge that leads to a Gray component goes "back" into the current path, so it closes a cycle.
    /// The representative cycle is the part of the current path from that component to the end, plus the edge.
    /// An explicit stack is used instead of recursion, so a very long dependency chain cannot overflow the call stack.
    /// </summary>
    private static (int Count, List<IReadOnlyList<string>> Cycles, HashSet<GraphEdge> CyclicEdges) FindCycles(
        IReadOnlyList<string> componentKeys,
        string? rootKey,
        Dictionary<string, List<string>> adjacency)
    {
        const byte White = 0, Gray = 1, Black = 2;

        var colour = new Dictionary<string, byte>(StringComparer.Ordinal);
        var cycles = new List<IReadOnlyList<string>>();
        var cyclicEdges = new HashSet<GraphEdge>();
        var count = 0;

        // Current DFS path: components and, for each, the index of the next child to visit.
        var pathNodes = new List<string>();
        var nextChild = new List<int>();
        var positionInPath = new Dictionary<string, int>(StringComparer.Ordinal);

        // Start from the root first (natural order), then from every other component, so that
        // cycles that are not reachable from the root are found too.
        var starts = rootKey is null ? componentKeys : componentKeys.Prepend(rootKey);

        foreach (var start in starts)
        {
            if (colour.GetValueOrDefault(start, White) != White)
            {
                continue;
            }

            Push(start);

            while (pathNodes.Count > 0)
            {
                var top = pathNodes.Count - 1;
                var node = pathNodes[top];
                var children = adjacency.TryGetValue(node, out var list) ? list : null;

                if (children is not null && nextChild[top] < children.Count)
                {
                    var child = children[nextChild[top]];
                    nextChild[top]++;

                    switch (colour.GetValueOrDefault(child, White))
                    {
                        case White:
                            Push(child);
                            break;

                        case Gray:
                            count++;
                            if (cycles.Count < DependencyGraphResult.MaxRepresentativeCycles)
                            {
                                var cycle = pathNodes.Skip(positionInPath[child]).Append(child).ToList();
                                cycles.Add(cycle);
                                for (var i = 0; i < cycle.Count - 1; i++)
                                {
                                    cyclicEdges.Add(new GraphEdge(cycle[i], cycle[i + 1]));
                                }
                            }

                            break;

                        // Black: already fully explored, nothing new can be found there.
                    }
                }
                else
                {
                    colour[node] = Black;
                    positionInPath.Remove(node);
                    pathNodes.RemoveAt(top);
                    nextChild.RemoveAt(top);
                }
            }
        }

        return (count, cycles, cyclicEdges);

        void Push(string key)
        {
            colour[key] = Gray;
            positionInPath[key] = pathNodes.Count;
            pathNodes.Add(key);
            nextChild.Add(0);
        }
    }

    public IReadOnlyList<string> DescribeIssues(DependencyGraphResult result, bool includeConnectivity)
    {
        ArgumentNullException.ThrowIfNull(result);
        var warnings = new List<string>();

        // User-facing messages are in Serbian (Latin script). "Broj ...: N" avoids Serbian plural forms.
        if (result.MissingRefs.Count > 0)
        {
            warnings.Add($"Broj stavki u sekciji \"dependencies\" čiji \"ref\" ne odgovara nijednoj komponenti u SBOM-u: " +
                         $"{result.MissingRefs.Count} ({Examples(result.MissingRefs)}). Ove stavke su zanemarene.");
        }

        if (result.MissingDependsOnTargets.Count > 0)
        {
            warnings.Add($"Broj \"dependsOn\" referenci koje upućuju na komponente kojih nema u SBOM-u: {result.MissingDependsOnTargets.Count} " +
                         $"({Examples(result.MissingDependsOnTargets.Select(m => $"{Shorten(m.Ref)} -> {Shorten(m.Target)}"))}). " +
                         "Ove veze su zanemarene; za njih nisu kreirane komponente.");
        }

        if (result.SelfReferences.Count > 0)
        {
            warnings.Add($"Broj komponenti koje deklarišu zavisnost od same sebe (samoreferenca): {result.SelfReferences.Count} " +
                         $"({Examples(result.SelfReferences)}). Samoreference su zanemarene.");
        }

        if (result.DuplicateEdgeCount > 0)
        {
            warnings.Add($"Broj uklonjenih dupliranih veza zavisnosti: {result.DuplicateEdgeCount}.");
        }

        if (result.DuplicateRefEntryCount > 0)
        {
            warnings.Add($"Broj stavki u sekciji \"dependencies\" koje ponavljaju \"ref\" koji već ima stavku: {result.DuplicateRefEntryCount}. " +
                         "Njihove \"dependsOn\" liste su spojene.");
        }

        if (result.CycleCount > 0)
        {
            var example = string.Join(" -> ", result.Cycles[0].Select(Shorten));
            warnings.Add($"Broj cikličnih veza u grafu zavisnosti: {result.CycleCount}, na primer: {example}. " +
                         "Ciklusi su dozvoljeni; dubina se računa po najkraćoj putanji.");
        }

        if (includeConnectivity)
        {
            var unreachable = result.CountPosition(GraphPosition.Unreachable);
            if (unreachable > 0)
            {
                warnings.Add(result.RootKey is null
                    ? $"Broj komponenti koje imaju veze, ali im se dubina ne može odrediti jer je korenska komponenta nepoznata: {unreachable}."
                    : $"Broj komponenti koje imaju veze, ali do njih ne vodi nijedna deklarisana putanja od korenske komponente (nedostupne): {unreachable}.");
            }

            var isolated = result.CountPosition(GraphPosition.Isolated);
            if (isolated > 0)
            {
                warnings.Add($"Broj komponenti koje nemaju nijednu deklarisanu vezu (izolovane): {isolated}.");
            }
        }

        return warnings;
    }

    private static string Examples(IEnumerable<string> values)
    {
        var all = values.ToList();
        var shown = string.Join(", ", all.Take(MaxExamplesPerWarning).Select(v => $"\"{Shorten(v)}\""));
        return all.Count > MaxExamplesPerWarning ? $"{shown} i još {all.Count - MaxExamplesPerWarning}" : shown;
    }

    /// <summary>Limits how much of an untrusted value is repeated back in a message.</summary>
    private static string Shorten(string value) => value.Length <= 80 ? value : value[..80] + "...";
}
