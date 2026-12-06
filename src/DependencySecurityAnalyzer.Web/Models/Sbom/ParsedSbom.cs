namespace DependencySecurityAnalyzer.Web.Models.Sbom;

/// <summary>
/// The useful content of a validated CycloneDX document, in a simple shape.
/// It is an in-memory object only; SbomImportService turns it into database entities.
/// </summary>
public class ParsedSbom
{
    /// <summary>CycloneDX version declared by the document, e.g. "1.5".</summary>
    public string SpecVersion { get; init; } = string.Empty;

    /// <summary>The application described by the SBOM (metadata.component). Null when missing.</summary>
    public ParsedComponent? RootComponent { get; init; }

    /// <summary>All unique components (nested components are flattened). Does not include the root.</summary>
    public IReadOnlyList<ParsedComponent> Components { get; init; } = Array.Empty<ParsedComponent>();

    /// <summary>
    /// True when the document contains a "dependencies" array (even an empty one).
    /// False means the SBOM gives no information about relationships, so depth/exposure are unknown.
    /// </summary>
    public bool HasDependencySection { get; init; }

    /// <summary>
    /// Entries of the CycloneDX "dependencies" section exactly as declared (ref -> dependsOn).
    /// They are NOT checked against the components here; DependencyGraphAnalyzer does that.
    /// </summary>
    public IReadOnlyList<ParsedDependency> Dependencies { get; init; } = Array.Empty<ParsedDependency>();
}

/// <summary>
/// One entry of the CycloneDX "dependencies" section: the component identified by Ref
/// directly depends on every component listed in DependsOn.
/// Example: { "ref": "my-app", "dependsOn": ["pkg:npm/express@4.17.1"] }.
/// </summary>
public class ParsedDependency
{
    public string Ref { get; init; } = string.Empty;
    public IReadOnlyList<string> DependsOn { get; init; } = Array.Empty<string>();
}

/// <summary>
/// One component read from the SBOM. Optional CycloneDX fields are null when missing.
/// </summary>
public class ParsedComponent
{
    /// <summary>Stable identifier: bom-ref, otherwise PURL, otherwise "name@version".</summary>
    public string Key { get; init; } = string.Empty;

    /// <summary>True when Key comes from a real bom-ref in the file (not a fallback).</summary>
    public bool HasOriginalBomRef { get; init; }

    public string Name { get; init; } = string.Empty;
    public string? Version { get; init; }
    public string? Type { get; init; }
    public string? Purl { get; init; }

    /// <summary>OSV ecosystem derived from the PURL type, or null when it cannot be determined reliably.</summary>
    public string? Ecosystem { get; init; }
}

/// <summary>
/// Outcome of parsing: either a ParsedSbom, or a list of safe error messages.
/// Warnings describe problems that did not stop the import.
/// </summary>
public class SbomParseResult
{
    public ParsedSbom? Sbom { get; private init; }
    public IReadOnlyList<string> Errors { get; private init; } = Array.Empty<string>();
    public IReadOnlyList<string> Warnings { get; private init; } = Array.Empty<string>();

    public bool Success => Sbom is not null && Errors.Count == 0;

    public static SbomParseResult Ok(ParsedSbom sbom, IReadOnlyList<string> warnings) =>
        new() { Sbom = sbom, Warnings = warnings };

    public static SbomParseResult Fail(string error) =>
        new() { Errors = new[] { error } };
}
