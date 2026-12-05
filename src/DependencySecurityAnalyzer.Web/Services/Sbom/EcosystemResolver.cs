namespace DependencySecurityAnalyzer.Web.Services.Sbom;

/// <summary>
/// Derives the OSV ecosystem name from a Package URL (PURL).
///
/// A PURL looks like: pkg:TYPE/namespace/name@version?qualifiers#subpath
/// Example: "pkg:npm/lodash@4.17.20" -> type "npm" -> OSV ecosystem "npm".
///
/// Only the PURL type is used because it is explicit, standardized package metadata.
/// We never guess an ecosystem from the package name: an unknown ecosystem stays null.
/// </summary>
public static class EcosystemResolver
{
    // PURL type (lowercase) -> ecosystem name exactly as OSV.dev expects it.
    private static readonly Dictionary<string, string> PurlTypeToOsvEcosystem = new(StringComparer.Ordinal)
    {
        ["npm"] = "npm",
        ["pypi"] = "PyPI",
        ["maven"] = "Maven",
        ["nuget"] = "NuGet",
        ["golang"] = "Go",
        ["cargo"] = "crates.io",
        ["gem"] = "RubyGems",
        ["composer"] = "Packagist",
        ["hex"] = "Hex",
        ["pub"] = "Pub"
    };

    /// <summary>Returns the PURL type in lowercase, or null when the value is not a valid-looking PURL.</summary>
    public static string? GetPurlType(string? purl)
    {
        if (string.IsNullOrWhiteSpace(purl) || !purl.StartsWith("pkg:", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var rest = purl["pkg:".Length..].TrimStart('/');
        var slash = rest.IndexOf('/');
        if (slash <= 0)
        {
            return null; // a PURL must contain "type/name"
        }

        return rest[..slash].ToLowerInvariant();
    }

    /// <summary>Returns the OSV ecosystem for the PURL, or null when it is unknown or unsupported.</summary>
    public static string? FromPurl(string? purl)
    {
        var type = GetPurlType(purl);
        return type is not null && PurlTypeToOsvEcosystem.TryGetValue(type, out var ecosystem) ? ecosystem : null;
    }
}
