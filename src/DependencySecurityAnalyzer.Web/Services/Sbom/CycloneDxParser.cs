using System.Text.Json;
using DependencySecurityAnalyzer.Web.Models.Sbom;
using Microsoft.Extensions.Options;

namespace DependencySecurityAnalyzer.Web.Services.Sbom;

/// <summary>
/// CycloneDX JSON parser.
///
/// Steps:
///   1. Parse JSON safely (System.Text.Json, limited nesting depth).
///   2. Check that the document is CycloneDX ("bomFormat") and that "specVersion" is supported.
///   3. Read metadata.component (the application itself = root of the graph).
///   4. Read "components" (nested components are flattened).
///   5. Remove duplicates using a stable identifier (see BuildKey and Deduplicate).
///
/// Any structural problem stops the import with a clear message (SbomFormatException).
/// Problems that do not make the data unreliable are reported as warnings.
/// </summary>
public class CycloneDxParser : ICycloneDxParser
{
    /// <summary>CycloneDX versions this parser has been written and tested for.</summary>
    public static readonly IReadOnlyList<string> SupportedSpecVersions = new[] { "1.4", "1.5", "1.6", "1.7" };

    private const int MaxJsonDepth = 64;

    // Same limits as the database columns of the Component entity.
    private const int MaxKeyLength = 1000;
    private const int MaxNameLength = 300;
    private const int MaxVersionLength = 100;
    private const int MaxTypeLength = 50;
    private const int MaxPurlLength = 1000;

    private readonly SbomUploadOptions _options;

    public CycloneDxParser(IOptions<SbomUploadOptions> options)
    {
        _options = options.Value;
    }

    public SbomParseResult Parse(Stream content)
    {
        ArgumentNullException.ThrowIfNull(content);

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(content, new JsonDocumentOptions { MaxDepth = MaxJsonDepth });
        }
        catch (JsonException ex)
        {
            // Only the line number is reported; the parser's internal message is not shown to users.
            var line = ex.LineNumber is long number ? $" (problem blizu linije {number + 1})" : string.Empty;
            return SbomParseResult.Fail($"Fajl nije ispravan JSON{line}.");
        }

        using (document)
        {
            try
            {
                return ParseDocument(document.RootElement);
            }
            catch (SbomFormatException ex)
            {
                return SbomParseResult.Fail(ex.Message);
            }
            catch (InvalidOperationException ex) when (ex.InnerException is System.Text.DecoderFallbackException)
            {
                // Phase 8 (audit finding S2): JsonDocument accepts invalid UTF-8 bytes inside a string;
                // the error only appears when the string is read. Without this, the upload ended in HTTP 500.
                return SbomParseResult.Fail("Fajl nije ispravno kodiran: očekuje se UTF-8 tekst.");
            }
        }
    }

    private SbomParseResult ParseDocument(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new SbomFormatException("Dokument nije CycloneDX SBOM: vrednost na vrhu JSON dokumenta mora biti objekat.");
        }

        // ----- 1. Is this CycloneDX at all? -----
        var bomFormat = GetOptionalString(root, "bomFormat", "document");
        if (!string.Equals(bomFormat, "CycloneDX", StringComparison.Ordinal))
        {
            throw new SbomFormatException("Dokument nije CycloneDX SBOM: \"bomFormat\" mora biti \"CycloneDX\".");
        }

        // ----- 2. Is the version supported? -----
        var specVersion = GetOptionalString(root, "specVersion", "document");
        if (string.IsNullOrWhiteSpace(specVersion))
        {
            throw new SbomFormatException("CycloneDX dokument nema \"specVersion\".");
        }

        if (!SupportedSpecVersions.Contains(specVersion))
        {
            throw new SbomFormatException(
                $"Nepodržana CycloneDX verzija \"{Shorten(specVersion)}\". Podržane verzije: {string.Join(", ", SupportedSpecVersions)}.");
        }

        var warnings = new List<string>();

        // ----- 3. Root component (metadata.component) -----
        var rootComponent = ReadRootComponent(root, warnings);

        // ----- 4. Components (flattened) -----
        var collected = new List<ParsedComponent>();
        if (root.TryGetProperty("components", out var components) && components.ValueKind != JsonValueKind.Null)
        {
            if (components.ValueKind != JsonValueKind.Array)
            {
                throw new SbomFormatException("Neispravan CycloneDX dokument: \"components\" mora biti niz.");
            }

            CollectComponents(components, "components", collected, warnings);
        }

        var missingBomRefs = collected.Count(c => !c.HasOriginalBomRef);
        if (missingBomRefs > 0)
        {
            warnings.Add($"Broj komponenti bez bom-ref vrednosti: {missingBomRefs}. Kao identifikator im se koristi PURL (ili name@version), " +
                         "pa ne mogu biti povezane sa vezama zavisnosti koje koriste bom-ref.");
        }

        // ----- 5. Duplicates -----
        var unique = Deduplicate(rootComponent, collected, warnings);

        if (unique.Count == 0)
        {
            warnings.Add("SBOM ne sadrži komponente.");
        }

        // ----- 6. Dependency relationships (structure only; matching is done by DependencyGraphAnalyzer) -----
        var hasDependencySection = root.TryGetProperty("dependencies", out var dependencies)
                                   && dependencies.ValueKind != JsonValueKind.Null;
        var parsedDependencies = hasDependencySection
            ? ReadDependencies(dependencies)
            : new List<ParsedDependency>();

        if (!hasDependencySection)
        {
            warnings.Add("SBOM nema sekciju \"dependencies\". Dubina zavisnosti i izloženost ne mogu se odrediti (nepoznato).");
        }

        return SbomParseResult.Ok(
            new ParsedSbom
            {
                SpecVersion = specVersion,
                RootComponent = rootComponent,
                Components = unique,
                HasDependencySection = hasDependencySection,
                Dependencies = parsedDependencies
            },
            warnings);
    }

    /// <summary>
    /// Reads the CycloneDX "dependencies" array:
    ///   [ { "ref": "a", "dependsOn": ["b", "c"] }, ... ]
    /// Only the structure is validated here. Invalid structure rejects the whole SBOM (same rule as for
    /// components). Unknown references are NOT an error here; they are reported later as warnings.
    /// Other properties (e.g. "provides" from CycloneDX 1.6) are ignored.
    /// </summary>
    private List<ParsedDependency> ReadDependencies(JsonElement dependencies)
    {
        if (dependencies.ValueKind != JsonValueKind.Array)
        {
            throw new SbomFormatException("Neispravan CycloneDX dokument: \"dependencies\" mora biti niz.");
        }

        var result = new List<ParsedDependency>();
        var totalReferences = 0;
        var index = 0;

        foreach (var item in dependencies.EnumerateArray())
        {
            var path = $"dependencies[{index}]";
            index++;

            if (item.ValueKind != JsonValueKind.Object)
            {
                throw new SbomFormatException($"Neispravna zavisnost na {path}: svaka stavka mora biti JSON objekat.");
            }

            var reference = GetOptionalString(item, "ref", path);
            if (string.IsNullOrEmpty(reference))
            {
                throw new SbomFormatException($"Neispravna zavisnost na {path}: \"ref\" je obavezan.");
            }

            EnsureMaxLength(reference, MaxKeyLength, "ref", path);

            var dependsOn = new List<string>();
            if (item.TryGetProperty("dependsOn", out var targets) && targets.ValueKind != JsonValueKind.Null)
            {
                if (targets.ValueKind != JsonValueKind.Array)
                {
                    throw new SbomFormatException($"Neispravna zavisnost na {path}: \"dependsOn\" mora biti niz.");
                }

                foreach (var target in targets.EnumerateArray())
                {
                    if (target.ValueKind != JsonValueKind.String || string.IsNullOrEmpty(target.GetString()))
                    {
                        throw new SbomFormatException($"Neispravna zavisnost na {path}: \"dependsOn\" sme da sadrži samo neprazne stringove.");
                    }

                    var value = target.GetString()!;
                    EnsureMaxLength(value, MaxKeyLength, "dependsOn", path);

                    totalReferences++;
                    if (totalReferences > _options.MaxDependencies)
                    {
                        throw new SbomFormatException(
                            $"SBOM sadrži više od {_options.MaxDependencies} referenci zavisnosti, što prelazi podržano ograničenje.");
                    }

                    dependsOn.Add(value);
                }
            }

            result.Add(new ParsedDependency { Ref = reference, DependsOn = dependsOn });
        }

        return result;
    }

    private ParsedComponent? ReadRootComponent(JsonElement root, List<string> warnings)
    {
        if (root.TryGetProperty("metadata", out var metadata) && metadata.ValueKind != JsonValueKind.Null)
        {
            if (metadata.ValueKind != JsonValueKind.Object)
            {
                throw new SbomFormatException("Neispravan CycloneDX dokument: \"metadata\" mora biti objekat.");
            }

            if (metadata.TryGetProperty("component", out var component) && component.ValueKind != JsonValueKind.Null)
            {
                if (component.ValueKind != JsonValueKind.Object)
                {
                    throw new SbomFormatException("Neispravan CycloneDX dokument: \"metadata.component\" mora biti objekat.");
                }

                return ReadComponent(component, "metadata.component", warnings);
            }
        }

        warnings.Add("SBOM nema metadata.component (opis same aplikacije). Bez toga je korenska komponenta grafa zavisnosti nepoznata.");
        return null;
    }

    /// <summary>Reads an array of components and, recursively, their nested "components".</summary>
    private void CollectComponents(JsonElement array, string path, List<ParsedComponent> result, List<string> warnings)
    {
        var index = 0;
        foreach (var item in array.EnumerateArray())
        {
            var itemPath = $"{path}[{index}]";
            index++;

            if (item.ValueKind != JsonValueKind.Object)
            {
                throw new SbomFormatException($"Neispravna komponenta na {itemPath}: svaka komponenta mora biti JSON objekat.");
            }

            if (result.Count >= _options.MaxComponents)
            {
                throw new SbomFormatException(
                    $"SBOM sadrži više od {_options.MaxComponents} komponenti, što prelazi podržano ograničenje.");
            }

            result.Add(ReadComponent(item, itemPath, warnings));

            if (item.TryGetProperty("components", out var nested) && nested.ValueKind != JsonValueKind.Null)
            {
                if (nested.ValueKind != JsonValueKind.Array)
                {
                    throw new SbomFormatException($"Neispravna komponenta na {itemPath}: \"components\" mora biti niz.");
                }

                CollectComponents(nested, $"{itemPath}.components", result, warnings);
            }
        }
    }

    private static ParsedComponent ReadComponent(JsonElement element, string path, List<string> warnings)
    {
        var name = GetOptionalString(element, "name", path)?.Trim();
        if (string.IsNullOrEmpty(name))
        {
            throw new SbomFormatException($"Neispravna komponenta na {path}: \"name\" je obavezan.");
        }

        var version = NullIfBlank(GetOptionalString(element, "version", path)?.Trim());
        var type = NullIfBlank(GetOptionalString(element, "type", path)?.Trim());
        var purl = NullIfBlank(GetOptionalString(element, "purl", path)?.Trim());
        var bomRef = NullIfBlank(GetOptionalString(element, "bom-ref", path)); // identifiers are not trimmed

        EnsureMaxLength(name, MaxNameLength, "name", path);
        EnsureMaxLength(version, MaxVersionLength, "version", path);
        EnsureMaxLength(type, MaxTypeLength, "type", path);
        EnsureMaxLength(purl, MaxPurlLength, "purl", path);
        EnsureMaxLength(bomRef, MaxKeyLength, "bom-ref", path);

        if (purl is not null && EcosystemResolver.GetPurlType(purl) is null)
        {
            warnings.Add($"Komponenta \"{Shorten(name)}\" ima neispravan PURL. PURL je zanemaren.");
            purl = null;
        }

        var key = BuildKey(bomRef, purl, name, version);
        EnsureMaxLength(key, MaxKeyLength, "identifier", path);

        return new ParsedComponent
        {
            Key = key,
            HasOriginalBomRef = bomRef is not null,
            Name = name,
            Version = version,
            Type = type,
            Purl = purl,
            Ecosystem = EcosystemResolver.FromPurl(purl)
        };
    }

    /// <summary>
    /// Stable identifier rule (documented in Documentation/Algoritmi.md):
    ///   1. bom-ref, when present (it is the identifier CycloneDX uses for dependency edges);
    ///   2. otherwise the PURL (globally identifies package + version);
    ///   3. otherwise "name@version" (or just "name" when there is no version).
    /// </summary>
    public static string BuildKey(string? bomRef, string? purl, string name, string? version) =>
        bomRef ?? purl ?? (version is null ? name : $"{name}@{version}");

    /// <summary>
    /// Duplicate rule: two entries with the same identifier are
    ///   - the same package (same name, version and PURL) -> keep the first, ignore the rest (warning);
    ///   - different packages -> the SBOM is ambiguous and is rejected.
    /// </summary>
    private static List<ParsedComponent> Deduplicate(ParsedComponent? root, List<ParsedComponent> components, List<string> warnings)
    {
        var byKey = new Dictionary<string, ParsedComponent>(StringComparer.Ordinal);
        if (root is not null)
        {
            byKey[root.Key] = root;
        }

        var unique = new List<ParsedComponent>(components.Count);
        var duplicates = 0;

        foreach (var component in components)
        {
            if (byKey.TryGetValue(component.Key, out var existing))
            {
                if (IsSamePackage(existing, component))
                {
                    duplicates++;
                    continue;
                }

                throw new SbomFormatException(
                    $"Identifikator \"{Shorten(component.Key)}\" koriste različite komponente " +
                    $"(\"{Shorten(existing.Name)}\" i \"{Shorten(component.Name)}\"). Vrednosti bom-ref moraju biti jedinstvene unutar SBOM-a.");
            }

            byKey.Add(component.Key, component);
            unique.Add(component);
        }

        if (duplicates > 0)
        {
            warnings.Add($"Broj zanemarenih dupliranih komponenti (isti identifikator i isti paket): {duplicates}.");
        }

        return unique;
    }

    private static bool IsSamePackage(ParsedComponent a, ParsedComponent b) =>
        string.Equals(a.Name, b.Name, StringComparison.Ordinal) &&
        string.Equals(a.Version, b.Version, StringComparison.Ordinal) &&
        string.Equals(a.Purl, b.Purl, StringComparison.Ordinal);

    // ----- Small helpers -----

    /// <summary>Returns the string value of an optional property; null when missing or JSON null.</summary>
    private static string? GetOptionalString(JsonElement element, string property, string path)
    {
        if (!element.TryGetProperty(property, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (value.ValueKind != JsonValueKind.String)
        {
            throw new SbomFormatException($"Neispravna vrednost na {path}: \"{property}\" mora biti string.");
        }

        return value.GetString();
    }

    private static void EnsureMaxLength(string? value, int maxLength, string field, string path)
    {
        if (value is not null && value.Length > maxLength)
        {
            throw new SbomFormatException($"Neispravna vrednost na {path}: \"{field}\" je duže od {maxLength} znakova.");
        }
    }

    private static string? NullIfBlank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;

    /// <summary>Limits how much of an untrusted value is repeated back in an error message.</summary>
    private static string Shorten(string value) => value.Length <= 80 ? value : value[..80] + "...";

    /// <summary>Internal signal for "this document is not acceptable"; converted into a safe error result.</summary>
    private sealed class SbomFormatException : Exception
    {
        public SbomFormatException(string message) : base(message)
        {
        }
    }
}
