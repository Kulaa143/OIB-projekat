using DependencySecurityAnalyzer.Web.Models.Sbom;

namespace DependencySecurityAnalyzer.Web.Services.Sbom;

/// <summary>
/// Reads a CycloneDX JSON document, validates its structure and extracts components.
/// The content is treated purely as data: nothing from the file is ever executed.
/// </summary>
public interface ICycloneDxParser
{
    SbomParseResult Parse(Stream content);
}
