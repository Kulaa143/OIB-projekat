namespace DependencySecurityAnalyzer.Web.Services.Sbom;

/// <summary>
/// A parsed Package URL (PURL), following the PURL specification:
///
///     pkg:TYPE/NAMESPACE/NAME@VERSION?QUALIFIERS#SUBPATH
///
/// Examples:
///     pkg:npm/lodash@4.17.20                              -> type npm,      name lodash
///     pkg:npm/%40babel/core@7.0.0                         -> type npm,      namespace @babel, name core
///     pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8?type=jar
///                                                         -> type maven,    namespace com.fasterxml.jackson.core
///     pkg:golang/github.com/gin-gonic/gin@v1.9.0          -> type golang,   namespace github.com/gin-gonic
///
/// Day 4 uses it to build the exact package name that OSV.dev expects (for example
/// "com.fasterxml.jackson.core:jackson-databind" for Maven). Qualifiers and subpath are read
/// past but not used. Parsing is strict: anything that does not look like a PURL is rejected.
/// </summary>
public sealed record PackageUrl(string Type, string? Namespace, string Name, string? Version)
{
    /// <summary>Parses a PURL. Returns false (and null) when the value is not a valid PURL.</summary>
    public static bool TryParse(string? value, out PackageUrl? purl)
    {
        purl = null;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var text = value.Trim();
        if (!text.StartsWith("pkg:", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // 1. Remove the scheme ("pkg:"); the specification tolerates "pkg://" as well.
        text = text["pkg:".Length..].TrimStart('/');

        // 2. Remove the subpath ("#...") and the qualifiers ("?..."): they do not identify the package.
        var hash = text.IndexOf('#');
        if (hash >= 0)
        {
            text = text[..hash];
        }

        var question = text.IndexOf('?');
        if (question >= 0)
        {
            text = text[..question];
        }

        // 3. The version follows the LAST '@', but only if that '@' is after the last '/'.
        //    (A literal "@scope/name" without a version must not be read as version "scope/name".)
        string? version = null;
        var at = text.LastIndexOf('@');
        if (at > text.LastIndexOf('/'))
        {
            version = Decode(text[(at + 1)..]);
            text = text[..at];
            if (string.IsNullOrWhiteSpace(version))
            {
                return false; // "name@" with an empty version is malformed
            }
        }

        // 4. TYPE / NAMESPACE.../ NAME  (empty segments, e.g. from "//", are ignored as the spec says)
        var segments = text.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length < 2)
        {
            return false; // at least type and name are required
        }

        var type = segments[0].ToLowerInvariant();
        if (!IsValidType(type))
        {
            return false;
        }

        var name = Decode(segments[^1]);
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        string? ns = null;
        if (segments.Length > 2)
        {
            var namespaceSegments = segments[1..^1].Select(Decode).ToArray();
            if (namespaceSegments.Any(string.IsNullOrWhiteSpace))
            {
                return false;
            }

            ns = string.Join('/', namespaceSegments);
        }

        purl = new PackageUrl(type, ns, name, version);
        return true;
    }

    /// <summary>The type must start with a letter and contain only letters, digits, '.', '+' or '-'.</summary>
    private static bool IsValidType(string type) =>
        type.Length > 0
        && char.IsAsciiLetter(type[0])
        && type.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '+' or '-');

    /// <summary>Percent-decoding, e.g. "%40babel" -> "@babel".</summary>
    private static string Decode(string segment) => Uri.UnescapeDataString(segment);
}
