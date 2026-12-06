using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Services.Sbom;

namespace DependencySecurityAnalyzer.Web.Services.Osv;

/// <summary>
/// One OSV.dev query: exact package identity (ecosystem + name) and version.
/// Two components with the same identity and version produce the same Key, so the package is
/// queried only once per analysis.
/// </summary>
public sealed record OsvPackageQuery(string Ecosystem, string Name, string Version)
{
    public string Key => $"{Ecosystem}\u001f{Name}\u001f{Version}";

    public override string ToString() => $"{Ecosystem}/{Name}@{Version}";
}

/// <summary>Either a query, or the reason (shown to the user, in Serbian) why no reliable query exists.</summary>
public sealed record OsvQueryBuildResult(OsvPackageQuery? Query, string? NotQueryableReason)
{
    public static OsvQueryBuildResult Ok(OsvPackageQuery query) => new(query, null);
    public static OsvQueryBuildResult NotQueryable(string reason) => new(null, reason);
}

/// <summary>
/// Builds an OSV query from a stored component. The package identity comes from the PURL, because
/// the CycloneDX "name" alone is not enough: for Maven, OSV needs "groupId:artifactId", but the
/// component name is only the artifactId. Querying with the wrong name returns an EMPTY result, which
/// would look like "no vulnerabilities" — so when the identity is not reliable, no query is sent.
///
/// Rules (PURL type -> OSV package name):
///   maven     namespace required (one segment)   -> "namespace:name"
///   npm       optional namespace starting with @  -> "@scope/name" or "name"
///   golang    namespace required                  -> "namespace/name"   (full module path)
///   composer  namespace required (one segment)    -> "namespace/name"   (Packagist vendor/package)
///   others    no namespace allowed                -> "name"             (PyPI, NuGet, crates.io, ...)
/// The ecosystem is the one EcosystemResolver stored on the component at import time.
/// </summary>
public static class OsvPackageQueryBuilder
{
    public static OsvQueryBuildResult Build(Component component)
    {
        ArgumentNullException.ThrowIfNull(component);

        if (string.IsNullOrWhiteSpace(component.Purl))
        {
            return OsvQueryBuildResult.NotQueryable("Komponenta nema PURL, pa paket nije moguće pouzdano identifikovati.");
        }

        if (!PackageUrl.TryParse(component.Purl, out var purl) || purl is null)
        {
            return OsvQueryBuildResult.NotQueryable("PURL nije ispravan, pa paket nije moguće pouzdano identifikovati.");
        }

        // The ecosystem comes from the existing EcosystemResolver (stored during import).
        var ecosystem = component.Ecosystem;
        if (string.IsNullOrEmpty(ecosystem))
        {
            return OsvQueryBuildResult.NotQueryable($"Ekosistem PURL tipa „{Shorten(purl.Type)}“ nije poznat ili ga OSV ne podržava.");
        }

        if (!string.Equals(EcosystemResolver.FromPurl(component.Purl), ecosystem, StringComparison.Ordinal))
        {
            return OsvQueryBuildResult.NotQueryable("Ekosistem komponente ne odgovara tipu PURL-a.");
        }

        var name = PackageName(purl);
        if (name is null)
        {
            return OsvQueryBuildResult.NotQueryable($"Ime paketa nije moguće pouzdano odrediti iz PURL-a za tip „{Shorten(purl.Type)}“.");
        }

        var componentVersion = string.IsNullOrWhiteSpace(component.Version) ? null : component.Version.Trim();
        var purlVersion = string.IsNullOrWhiteSpace(purl.Version) ? null : purl.Version.Trim();

        if (componentVersion is not null && purlVersion is not null
            && !string.Equals(componentVersion, purlVersion, StringComparison.Ordinal))
        {
            return OsvQueryBuildResult.NotQueryable(
                $"Verzija u SBOM-u („{Shorten(componentVersion)}“) i verzija u PURL-u („{Shorten(purlVersion)}“) se razlikuju.");
        }

        var version = componentVersion ?? purlVersion;
        if (version is null)
        {
            return OsvQueryBuildResult.NotQueryable("Komponenta nema verziju, pa nije moguće proveriti da li je pogođena.");
        }

        return OsvQueryBuildResult.Ok(new OsvPackageQuery(ecosystem, name, version));
    }

    /// <summary>The package name in the form OSV expects, or null when it cannot be determined reliably.</summary>
    public static string? PackageName(PackageUrl purl) => purl.Type switch
    {
        "maven" => purl.Namespace is { } groupId && !groupId.Contains('/') ? $"{groupId}:{purl.Name}" : null,
        "npm" => purl.Namespace switch
        {
            null => purl.Name,
            var scope when scope.StartsWith('@') && scope.Length > 1 && !scope.Contains('/') => $"{scope}/{purl.Name}",
            _ => null
        },
        "golang" => purl.Namespace is { } modulePath ? $"{modulePath}/{purl.Name}" : null,
        "composer" => purl.Namespace is { } vendor && !vendor.Contains('/') ? $"{vendor}/{purl.Name}" : null,
        _ => purl.Namespace is null ? purl.Name : null
    };

    private static string Shorten(string value) => value.Length <= 60 ? value : value[..57] + "...";
}
