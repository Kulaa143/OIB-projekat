using System.Globalization;
using System.Text.RegularExpressions;

namespace DependencySecurityAnalyzer.Tests.Ui;

/// <summary>
/// Phase 2: checks WCAG 2.1 contrast of the colour pairs used by the interface.
///
/// The colours are read from the design tokens in wwwroot/css/site.css (copied next to the test DLL),
/// so changing a token to a colour that is too light makes these tests fail.
///
/// WCAG 2.1 AA:
///   - normal text (1.4.3):            at least 4.5 : 1
///   - graphical objects and focus (1.4.11): at least 3 : 1
/// </summary>
public class DesignTokenContrastTests
{
    private const double NormalText = 4.5;
    private const double GraphicalObject = 3.0;

    private static readonly Lazy<IReadOnlyDictionary<string, string>> Tokens = new(LoadTokens);

    private static IReadOnlyDictionary<string, string> LoadTokens()
    {
        var css = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Ui", "site.css"));
        var root = Regex.Match(css, @":root\s*\{(?<body>[^}]*)\}").Groups["body"].Value;

        return Regex.Matches(root, @"(?<name>--[a-z0-9-]+)\s*:\s*(?<value>#[0-9a-fA-F]{6})\b")
            .ToDictionary(m => m.Groups["name"].Value, m => m.Groups["value"].Value);
    }

    private static string Token(string name)
    {
        Assert.True(Tokens.Value.TryGetValue(name, out var value), $"Token {name} is missing from site.css (or is not a #rrggbb colour).");
        return value!;
    }

    // ----- WCAG formulas -----

    /// <summary>Relative luminance as defined by WCAG 2.1 (sRGB).</summary>
    public static double RelativeLuminance(string hex)
    {
        double Channel(int start)
        {
            var value = int.Parse(hex.AsSpan(start, 2), NumberStyles.HexNumber) / 255.0;
            return value <= 0.03928 ? value / 12.92 : Math.Pow((value + 0.055) / 1.055, 2.4);
        }

        return 0.2126 * Channel(1) + 0.7152 * Channel(3) + 0.0722 * Channel(5);
    }

    /// <summary>Contrast ratio (L1 + 0.05) / (L2 + 0.05), where L1 is the lighter colour.</summary>
    public static double ContrastRatio(string foreground, string background)
    {
        var a = RelativeLuminance(foreground);
        var b = RelativeLuminance(background);
        return (Math.Max(a, b) + 0.05) / (Math.Min(a, b) + 0.05);
    }

    [Theory]
    [InlineData("#000000", "#ffffff", 21.0)]
    [InlineData("#ffffff", "#ffffff", 1.0)]
    [InlineData("#767676", "#ffffff", 4.54)] // well-known AA boundary grey
    public void ContrastFormula_MatchesKnownValues(string foreground, string background, double expected)
    {
        Assert.Equal(expected, ContrastRatio(foreground, background), 2);
    }

    // ----- Text -----

    [Theory]
    [InlineData("--app-text", "--app-bg")]
    [InlineData("--app-text", "--app-surface")]
    [InlineData("--app-text-secondary", "--app-surface")]
    [InlineData("--app-text-muted", "--app-surface")]
    [InlineData("--app-sidebar-text", "--app-sidebar-bg")]
    [InlineData("--app-sidebar-muted", "--app-sidebar-bg")]
    [InlineData("--app-accent", "--app-sidebar-bg")]
    [InlineData("--app-sidebar-bg", "--app-accent")] // "DSA" brand mark
    [InlineData("--graph-label", "--app-graph-bg")]
    [InlineData("--app-text-muted", "--app-bg")]
    [InlineData("--app-text-secondary", "--app-surface-2")]  // table headers
    [InlineData("--app-primary", "--app-surface")]           // links, teal text
    [InlineData("--app-primary", "--app-bg")]
    [InlineData("--app-surface", "--app-primary")]           // white text on primary buttons
    [InlineData("--app-surface", "--app-primary-hover")]
    [InlineData("--app-primary-ink", "--app-primary-soft")]  // active filters, selected record
    public void TextColours_MeetWcagAA(string foreground, string background)
    {
        var ratio = ContrastRatio(Token(foreground), Token(background));
        Assert.True(ratio >= NormalText, $"{foreground} on {background}: {ratio:0.00} : 1 (needs {NormalText} : 1)");
    }

    // ----- Graphical objects: graph nodes, edges, selection and focus outlines -----

    [Theory]
    [InlineData("--pos-root", "--app-graph-bg")]
    [InlineData("--pos-direct", "--app-graph-bg")]
    [InlineData("--pos-transitive", "--app-graph-bg")]
    [InlineData("--pos-unreachable", "--app-graph-bg")]
    [InlineData("--pos-isolated", "--app-graph-bg")]
    [InlineData("--graph-edge", "--app-graph-bg")]
    [InlineData("--graph-edge-cyclic", "--app-graph-bg")]
    [InlineData("--graph-selected", "--app-graph-bg")]
    [InlineData("--risk-critical", "--app-graph-bg")] // Phase 5: node colours of the "Graf zavisnosti" page
    [InlineData("--risk-high", "--app-graph-bg")]
    [InlineData("--risk-medium", "--app-graph-bg")]
    [InlineData("--risk-low", "--app-graph-bg")]
    [InlineData("--risk-noscore", "--app-graph-bg")]
    [InlineData("--vuln-none", "--app-graph-bg")]
    [InlineData("--vuln-unknown", "--app-graph-bg")]
    [InlineData("--vuln-rejected", "--app-graph-bg")] // dashed border of "rejected only" nodes
    [InlineData("--risk-critical", "--app-surface")]  // legend dots
    [InlineData("--risk-high", "--app-surface")]
    [InlineData("--risk-medium", "--app-surface")]
    [InlineData("--risk-low", "--app-surface")]
    [InlineData("--risk-noscore", "--app-surface")]
    [InlineData("--vuln-none", "--app-surface")]
    [InlineData("--vuln-unknown", "--app-surface")]
    [InlineData("--vuln-rejected", "--app-surface")]
    [InlineData("--pos-isolated", "--app-surface")] // legend dots and stat card borders
    [InlineData("--pos-unreachable", "--app-surface")]
    [InlineData("--app-focus-light", "--app-surface")]
    [InlineData("--app-focus-light", "--app-bg")]
    [InlineData("--app-focus-dark", "--app-sidebar-bg")]
    [InlineData("--app-primary", "--app-surface")] // checked checkboxes, active pagination
    [InlineData("--pos-direct", "--app-surface")]
    [InlineData("--pos-transitive", "--app-surface")]
    public void GraphicalObjects_MeetWcag3To1(string foreground, string background)
    {
        var ratio = ContrastRatio(Token(foreground), Token(background));
        Assert.True(ratio >= GraphicalObject, $"{foreground} on {background}: {ratio:0.00} : 1 (needs {GraphicalObject} : 1)");
    }

    // ----- Redesign: tinted badges (severity and status), text on its own soft background -----

    [Theory]
    [InlineData("--sev-critical-fg", "--sev-critical-bg")]
    [InlineData("--sev-high-fg", "--sev-high-bg")]
    [InlineData("--sev-medium-fg", "--sev-medium-bg")]
    [InlineData("--sev-low-fg", "--sev-low-bg")]
    [InlineData("--tone-neutral-fg", "--tone-neutral-bg")]
    [InlineData("--tone-ok-fg", "--tone-ok-bg")]
    [InlineData("--tone-warn-fg", "--tone-warn-bg")]
    [InlineData("--tone-danger-fg", "--tone-danger-bg")]
    [InlineData("--tone-dark-fg", "--tone-dark-bg")]
    public void BadgeTones_MeetWcagAA(string foreground, string background)
    {
        var ratio = ContrastRatio(Token(foreground), Token(background));
        Assert.True(ratio >= NormalText, $"{foreground} on {background}: {ratio:0.00} : 1 (needs {NormalText} : 1)");
    }

    [Fact]
    public void SeverityColours_AreNotTheAccent()
    {
        // Teal marks actions and selection; it must never double as a severity colour.
        var accent = new[] { "--app-primary", "--app-accent", "--graph-selected" }.Select(t => Token(t).ToLowerInvariant()).ToHashSet();
        var severity = new[] { "--risk-critical", "--risk-high", "--risk-medium", "--risk-low", "--risk-noscore",
                               "--sev-critical-fg", "--sev-high-fg", "--sev-medium-fg", "--sev-low-fg" };

        Assert.All(severity, t => Assert.DoesNotContain(Token(t).ToLowerInvariant(), accent));
    }

    [Fact]
    public void PositionColours_AreDistinct()
    {
        var colours = new[] { "--pos-root", "--pos-direct", "--pos-transitive", "--pos-unreachable", "--pos-isolated" }
            .Select(t => Token(t).ToLowerInvariant())
            .ToList();

        Assert.Equal(colours.Count, colours.Distinct().Count());
    }

    [Fact]
    public void VulnerabilityStateColours_AreDistinct()
    {
        var colours = new[] { "--risk-critical", "--risk-high", "--risk-medium", "--risk-low", "--risk-noscore", "--vuln-none", "--vuln-unknown", "--vuln-rejected", "--pos-root" }
            .Select(t => Token(t).ToLowerInvariant())
            .ToList();

        Assert.Equal(colours.Count, colours.Distinct().Count());
    }
}
