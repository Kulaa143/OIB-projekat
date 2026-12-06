using System.Diagnostics;
using DependencySecurityAnalyzer.Web.Models.Graph;
using DependencySecurityAnalyzer.Web.Models.Sbom;
using DependencySecurityAnalyzer.Web.Services.Graph;

namespace DependencySecurityAnalyzer.Tests.Graph;

/// <summary>
/// Unit tests for the in-memory graph algorithms (no database).
/// Notation in comments: "a -> b" means "a depends on b".
/// </summary>
public class DependencyGraphAnalyzerTests
{
    private readonly DependencyGraphAnalyzer _analyzer = new();

    /// <summary>Analyzes a graph. "root" is added to the component list automatically when not null.</summary>
    private DependencyGraphResult Analyze(string? root, string[] components, params (string Ref, string[] DependsOn)[] dependencies)
    {
        var keys = root is null ? components.ToList() : components.Prepend(root).ToList();
        return _analyzer.Analyze(new DependencyGraphInput
        {
            RootKey = root,
            ComponentKeys = keys,
            Declarations = dependencies
                .Select(d => new ParsedDependency { Ref = d.Ref, DependsOn = d.DependsOn })
                .ToList()
        });
    }

    private static (string, string[]) D(string from, params string[] to) => (from, to);

    // ----- Simple graph, levels, direct and transitive -----

    [Fact]
    public void SimpleGraph_DirectDependenciesHaveDepthOne()
    {
        // app -> a, app -> b
        var result = Analyze("app", new[] { "a", "b" }, D("app", "a", "b"));

        Assert.Equal(0, result.Depths["app"]);
        Assert.Equal(1, result.Depths["a"]);
        Assert.Equal(1, result.Depths["b"]);
        Assert.Equal(GraphPosition.Root, result.Positions["app"]);
        Assert.Equal(GraphPosition.Direct, result.Positions["a"]);
        Assert.Equal(GraphPosition.Direct, result.Positions["b"]);
        Assert.Equal(2, result.Edges.Count);
    }

    [Fact]
    public void MultipleLevels_DepthGrowsAndDeeperComponentsAreTransitive()
    {
        // app -> a -> b -> c -> d
        var result = Analyze("app", new[] { "a", "b", "c", "d" },
            D("app", "a"), D("a", "b"), D("b", "c"), D("c", "d"));

        Assert.Equal(1, result.Depths["a"]);
        Assert.Equal(2, result.Depths["b"]);
        Assert.Equal(3, result.Depths["c"]);
        Assert.Equal(4, result.Depths["d"]);
        Assert.Equal(GraphPosition.Direct, result.Positions["a"]);
        Assert.Equal(GraphPosition.Transitive, result.Positions["b"]);
        Assert.Equal(GraphPosition.Transitive, result.Positions["d"]);
        Assert.Equal(1, result.CountPosition(GraphPosition.Direct));
        Assert.Equal(3, result.CountPosition(GraphPosition.Transitive));
    }

    [Fact]
    public void ComponentWithMultipleParents_IsStoredOnceWithAllEdges()
    {
        // app -> a, app -> b, a -> shared, b -> shared
        var result = Analyze("app", new[] { "a", "b", "shared" },
            D("app", "a", "b"), D("a", "shared"), D("b", "shared"));

        Assert.Equal(2, result.Edges.Count(e => e.Child == "shared"));
        Assert.Equal(2, result.Depths["shared"]);
        Assert.Equal(GraphPosition.Transitive, result.Positions["shared"]);
    }

    [Fact]
    public void MultiplePathsOfDifferentLength_DepthIsTheShortest()
    {
        // Long path declared FIRST: app -> a -> b -> c -> target; short path: app -> x -> target.
        var result = Analyze("app", new[] { "a", "b", "c", "x", "target" },
            D("app", "a", "x"), D("a", "b"), D("b", "c"), D("c", "target"), D("x", "target"));

        Assert.Equal(2, result.Depths["target"]);
        Assert.Equal(new[] { "app", "x", "target" }, result.GetShortestPath("target"));
    }

    [Fact]
    public void DirectAndTransitiveAtTheSameTime_IsDirect()
    {
        // lodash is declared by the root AND by express: shortest distance is 1.
        var result = Analyze("app", new[] { "express", "lodash" },
            D("express", "lodash"), D("app", "express", "lodash"));

        Assert.Equal(1, result.Depths["lodash"]);
        Assert.Equal(GraphPosition.Direct, result.Positions["lodash"]);
    }

    [Fact]
    public void ShortestPath_StartsAtRootAndEndsAtComponent()
    {
        var result = Analyze("app", new[] { "a", "b" }, D("app", "a"), D("a", "b"));

        Assert.Equal(new[] { "app", "a", "b" }, result.GetShortestPath("b"));
        Assert.Equal(new[] { "app" }, result.GetShortestPath("app"));
    }

    [Fact]
    public void ShortestPath_ForUnreachableComponent_IsEmpty()
    {
        var result = Analyze("app", new[] { "a", "lonely" }, D("app", "a"));

        Assert.Empty(result.GetShortestPath("lonely"));
        Assert.Empty(result.GetShortestPath("does-not-exist"));
    }

    // ----- Root special cases -----

    [Fact]
    public void RootWithoutDependencies_AllOtherComponentsAreIsolated()
    {
        var result = Analyze("app", new[] { "a", "b" }, D("app"));

        Assert.Equal(GraphPosition.Root, result.Positions["app"]);
        Assert.Equal(0, result.Depths["app"]);
        Assert.Single(result.Depths);
        Assert.Equal(GraphPosition.Isolated, result.Positions["a"]);
        Assert.Equal(GraphPosition.Isolated, result.Positions["b"]);
        Assert.Empty(result.Edges);
    }

    [Fact]
    public void OnlyRoot_NoComponents_Works()
    {
        var result = Analyze("app", Array.Empty<string>());

        Assert.Single(result.Positions);
        Assert.Equal(GraphPosition.Root, result.Positions["app"]);
        Assert.Equal(0, result.CycleCount);
    }

    [Fact]
    public void NoRoot_NoDepthIsCalculated_ConnectedComponentsAreUnreachable()
    {
        var result = Analyze(null, new[] { "a", "b", "c" }, D("a", "b"));

        Assert.Null(result.RootKey);
        Assert.Empty(result.Depths);
        Assert.Equal(GraphPosition.Unreachable, result.Positions["a"]);
        Assert.Equal(GraphPosition.Unreachable, result.Positions["b"]);
        Assert.Equal(GraphPosition.Isolated, result.Positions["c"]);
    }

    [Fact]
    public void RootKeyNotAmongComponents_IsTreatedAsMissingRoot()
    {
        var result = _analyzer.Analyze(new DependencyGraphInput
        {
            RootKey = "ghost-root",
            ComponentKeys = new[] { "a" },
            Declarations = Array.Empty<ParsedDependency>()
        });

        Assert.Null(result.RootKey);
        Assert.Empty(result.Depths);
    }

    [Fact]
    public void EmptyInput_GivesEmptyResult()
    {
        var result = Analyze(null, Array.Empty<string>());

        Assert.Empty(result.Positions);
        Assert.Empty(result.Edges);
        Assert.Equal(0, result.CycleCount);
    }

    // ----- Isolated vs unreachable (separate categories) -----

    [Fact]
    public void IsolatedComponent_HasNoEdgesAtAll()
    {
        var result = Analyze("app", new[] { "a", "lonely" }, D("app", "a"));

        Assert.Equal(GraphPosition.Isolated, result.Positions["lonely"]);
        Assert.False(result.Depths.ContainsKey("lonely"));
    }

    [Fact]
    public void UnreachableComponents_HaveEdgesButNoPathFromRoot()
    {
        // orphan -> child is declared, but nothing connects the root to orphan.
        var result = Analyze("app", new[] { "a", "orphan", "child" }, D("app", "a"), D("orphan", "child"));

        Assert.Equal(GraphPosition.Unreachable, result.Positions["orphan"]);
        Assert.Equal(GraphPosition.Unreachable, result.Positions["child"]);
        Assert.False(result.Depths.ContainsKey("orphan"));
        Assert.Equal(0, result.CountPosition(GraphPosition.Isolated));
    }

    [Fact]
    public void ComponentThatDependsOnReachableOne_ButIsNotReachableItself_IsUnreachable()
    {
        // outsider -> a, app -> a. "outsider" points INTO the graph, but no path leads TO it.
        var result = Analyze("app", new[] { "a", "outsider" }, D("app", "a"), D("outsider", "a"));

        Assert.Equal(GraphPosition.Direct, result.Positions["a"]);
        Assert.Equal(GraphPosition.Unreachable, result.Positions["outsider"]);
    }

    // ----- Cycles -----

    [Fact]
    public void SimpleCycle_IsDetected_AndDoesNotLoopForever()
    {
        // app -> a -> b -> a
        var result = Analyze("app", new[] { "a", "b" }, D("app", "a"), D("a", "b"), D("b", "a"));

        Assert.Equal(1, result.CycleCount);
        Assert.Equal(new[] { "a", "b", "a" }, result.Cycles.Single());
        Assert.Contains(new GraphEdge("a", "b"), result.CyclicEdges);
        Assert.Contains(new GraphEdge("b", "a"), result.CyclicEdges);
        Assert.DoesNotContain(new GraphEdge("app", "a"), result.CyclicEdges);
        Assert.Equal(1, result.Depths["a"]);
        Assert.Equal(2, result.Depths["b"]);
    }

    [Fact]
    public void LongerCycle_RepresentativeCycleListsAllMembers()
    {
        // app -> a -> b -> c -> a
        var result = Analyze("app", new[] { "a", "b", "c" }, D("app", "a"), D("a", "b"), D("b", "c"), D("c", "a"));

        Assert.Equal(1, result.CycleCount);
        Assert.Equal(new[] { "a", "b", "c", "a" }, result.Cycles.Single());
        Assert.Equal(3, result.Depths["c"]);
    }

    [Fact]
    public void CycleThroughRoot_IsDetected_RootKeepsDepthZero()
    {
        // app -> a -> app
        var result = Analyze("app", new[] { "a" }, D("app", "a"), D("a", "app"));

        Assert.Equal(1, result.CycleCount);
        Assert.Equal(0, result.Depths["app"]);
        Assert.Equal(1, result.Depths["a"]);
        Assert.Equal(GraphPosition.Root, result.Positions["app"]);
    }

    [Fact]
    public void TwoSeparateCycles_AreBothCounted()
    {
        var result = Analyze("app", new[] { "a", "b", "c", "d" },
            D("app", "a", "c"), D("a", "b"), D("b", "a"), D("c", "d"), D("d", "c"));

        Assert.Equal(2, result.CycleCount);
        Assert.Equal(2, result.Cycles.Count);
    }

    [Fact]
    public void CycleNotReachableFromRoot_IsStillDetected()
    {
        var result = Analyze("app", new[] { "a", "x", "y" }, D("app", "a"), D("x", "y"), D("y", "x"));

        Assert.Equal(1, result.CycleCount);
        Assert.Equal(GraphPosition.Unreachable, result.Positions["x"]);
        Assert.Equal(GraphPosition.Unreachable, result.Positions["y"]);
    }

    [Fact]
    public void DiamondWithoutCycle_IsNotReportedAsCycle()
    {
        // app -> a -> c, app -> b -> c: two paths, but no cycle.
        var result = Analyze("app", new[] { "a", "b", "c" }, D("app", "a", "b"), D("a", "c"), D("b", "c"));

        Assert.Equal(0, result.CycleCount);
        Assert.Empty(result.CyclicEdges);
    }

    [Fact]
    public void ManyCycles_TotalIsExact_ButRepresentativeCyclesAreCapped()
    {
        // 150 separate two-node cycles: app -> aI -> bI -> aI.
        var components = new List<string>();
        var deps = new List<(string, string[])>();
        var rootTargets = new List<string>();
        for (var i = 0; i < 150; i++)
        {
            components.Add($"a{i}");
            components.Add($"b{i}");
            rootTargets.Add($"a{i}");
            deps.Add(D($"a{i}", $"b{i}"));
            deps.Add(D($"b{i}", $"a{i}"));
        }

        deps.Add(("app", rootTargets.ToArray()));
        var result = Analyze("app", components.ToArray(), deps.ToArray());

        Assert.Equal(150, result.CycleCount);
        Assert.Equal(DependencyGraphResult.MaxRepresentativeCycles, result.Cycles.Count);
    }

    // ----- Invalid declarations -----

    [Fact]
    public void SelfReference_IsIgnoredAndReported_NotCountedAsCycle()
    {
        var result = Analyze("app", new[] { "a" }, D("app", "a"), D("a", "a"));

        Assert.Equal(new[] { "a" }, result.SelfReferences);
        Assert.DoesNotContain(result.Edges, e => e.Parent == e.Child);
        Assert.Equal(0, result.CycleCount);
        Assert.Equal(GraphPosition.Direct, result.Positions["a"]);
    }

    [Fact]
    public void RootSelfReference_IsIgnored()
    {
        var result = Analyze("app", new[] { "a" }, D("app", "app", "a"));

        Assert.Equal(new[] { "app" }, result.SelfReferences);
        Assert.Single(result.Edges);
    }

    [Fact]
    public void MissingDependsOnTarget_EdgeIsSkipped_ComponentIsNotInvented()
    {
        var result = Analyze("app", new[] { "a" }, D("app", "a", "ghost"));

        Assert.Equal(new MissingDependencyTarget("app", "ghost"), Assert.Single(result.MissingDependsOnTargets));
        Assert.Single(result.Edges);
        Assert.False(result.Positions.ContainsKey("ghost"));
        Assert.Empty(result.MissingRefs);
    }

    [Fact]
    public void MissingRef_EntryIsSkipped_IncludingItsDependsOn()
    {
        // "phantom" is not a component, so "phantom -> a" cannot be attached to anything.
        var result = Analyze("app", new[] { "a" }, D("phantom", "a"));

        Assert.Equal(new[] { "phantom" }, result.MissingRefs);
        Assert.Empty(result.Edges);
        Assert.Equal(GraphPosition.Isolated, result.Positions["a"]);
        Assert.Empty(result.MissingDependsOnTargets);
    }

    [Fact]
    public void MissingRefAndMissingDependsOn_AreCountedSeparately()
    {
        var result = Analyze("app", new[] { "a" }, D("app", "a", "ghost1", "ghost2"), D("phantom", "a"));

        Assert.Single(result.MissingRefs);
        Assert.Equal(2, result.MissingDependsOnTargets.Count);
    }

    [Fact]
    public void SameMissingTargetDeclaredTwice_IsReportedOnce()
    {
        var result = Analyze("app", new[] { "a" }, D("app", "ghost", "ghost"));

        Assert.Single(result.MissingDependsOnTargets);
    }

    [Fact]
    public void ReferencesAreCaseSensitive_LikeCycloneDxBomRefs()
    {
        var result = Analyze("app", new[] { "Lodash" }, D("app", "lodash"));

        Assert.Single(result.MissingDependsOnTargets);
        Assert.Equal(GraphPosition.Isolated, result.Positions["Lodash"]);
    }

    // ----- Duplicates -----

    [Fact]
    public void DuplicateEdgeInSameEntry_IsStoredOnce()
    {
        var result = Analyze("app", new[] { "a" }, D("app", "a", "a", "a"));

        Assert.Single(result.Edges);
        Assert.Equal(2, result.DuplicateEdgeCount);
    }

    [Fact]
    public void TwoEntriesForSameRef_AreMerged()
    {
        var result = Analyze("app", new[] { "a", "b" }, D("app", "a"), D("app", "a", "b"));

        Assert.Equal(2, result.Edges.Count);
        Assert.Equal(1, result.DuplicateEdgeCount);
        Assert.Equal(1, result.DuplicateRefEntryCount);
        Assert.Equal(1, result.Depths["b"]);
    }

    [Fact]
    public void LeafWithEmptyDependsOn_IsValid()
    {
        var result = Analyze("app", new[] { "a" }, D("app", "a"), D("a"));

        Assert.Equal(GraphPosition.Direct, result.Positions["a"]);
        Assert.Empty(result.SelfReferences);
        Assert.Empty(result.MissingRefs);
    }

    [Fact]
    public void Edges_KeepDeclarationOrder()
    {
        var result = Analyze("app", new[] { "c", "a", "b" }, D("app", "c", "a", "b"));

        Assert.Equal(new[] { "c", "a", "b" }, result.Edges.Select(e => e.Child));
    }

    // ----- Performance / robustness -----

    [Fact]
    public void VeryLongChain_DoesNotOverflowTheStack()
    {
        // 50,000 components in one chain: a recursive DFS could overflow the call stack.
        const int length = 50_000;
        var components = Enumerable.Range(0, length).Select(i => $"c{i}").ToArray();
        var deps = new List<(string, string[])> { D("app", "c0") };
        for (var i = 0; i < length - 1; i++)
        {
            deps.Add(D($"c{i}", $"c{i + 1}"));
        }

        deps.Add(D($"c{length - 1}", "c0")); // and a cycle back to the start

        var result = Analyze("app", components, deps.ToArray());

        Assert.Equal(length, result.Depths[$"c{length - 1}"]);
        Assert.Equal(1, result.CycleCount);
    }

    [Fact]
    public void LargeGraph_IsAnalyzedQuickly()
    {
        // 10,000 components (the import limit), each depending on up to 5 later ones: ~50,000 edges.
        const int count = 10_000;
        var components = Enumerable.Range(0, count).Select(i => $"c{i}").ToArray();
        var deps = new List<(string, string[])> { D("app", "c0", "c1", "c2") };
        for (var i = 0; i < count; i++)
        {
            var targets = Enumerable.Range(1, 5).Select(k => i + k * 7).Where(t => t < count).Select(t => $"c{t}").ToArray();
            deps.Add(D($"c{i}", targets));
        }

        var stopwatch = Stopwatch.StartNew();
        var result = Analyze("app", components, deps.ToArray());
        stopwatch.Stop();

        Assert.True(result.Edges.Count > 45_000);
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(5), $"Analysis took {stopwatch.Elapsed}.");
    }

    // ----- Warning messages -----

    [Fact]
    public void DescribeIssues_ReportsEachCategorySeparately()
    {
        var result = Analyze("app", new[] { "a", "b", "orphan", "child", "lonely" },
            D("app", "a", "a", "ghost"), D("a", "a", "b"), D("b", "a"), D("phantom", "a"), D("orphan", "child"));

        var warnings = _analyzer.DescribeIssues(result, includeConnectivity: true);

        Assert.Contains(warnings, w => w.Contains("\"ref\"") && w.Contains("phantom"));
        Assert.Contains(warnings, w => w.Contains("\"dependsOn\"") && w.Contains("ghost"));
        Assert.Contains(warnings, w => w.Contains("same sebe"));
        Assert.Contains(warnings, w => w.Contains("dupliranih veza"));
        Assert.Contains(warnings, w => w.Contains("cikličnih veza"));
        Assert.Contains(warnings, w => w.Contains("(nedostupne)"));
        Assert.Contains(warnings, w => w.Contains("(izolovane)"));
    }

    [Fact]
    public void DescribeIssues_WithoutConnectivity_DoesNotReportIsolated()
    {
        var result = Analyze("app", new[] { "a", "b" });

        Assert.Empty(_analyzer.DescribeIssues(result, includeConnectivity: false));
        Assert.Contains(_analyzer.DescribeIssues(result, includeConnectivity: true), w => w.Contains("(izolovane)"));
    }

    [Fact]
    public void DescribeIssues_ShortensLongValues_AndLimitsExamples()
    {
        var longName = new string('x', 500);
        var targets = Enumerable.Range(0, 20).Select(i => $"ghost{i}").Prepend(longName).ToArray();
        var result = Analyze("app", Array.Empty<string>(), D("app", targets));

        var warning = Assert.Single(_analyzer.DescribeIssues(result, includeConnectivity: false));

        Assert.Contains("i još 16", warning);
        Assert.DoesNotContain(longName, warning);
    }
}
