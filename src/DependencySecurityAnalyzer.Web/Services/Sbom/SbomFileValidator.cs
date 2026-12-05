using System.Text;
using Microsoft.Extensions.Options;

namespace DependencySecurityAnalyzer.Web.Services.Sbom;

public class SbomFileValidator : ISbomFileValidator
{
    private const int MaxDisplayNameLength = 255;
    private readonly SbomUploadOptions _options;

    public SbomFileValidator(IOptions<SbomUploadOptions> options)
    {
        _options = options.Value;
    }

    public IReadOnlyList<string> Validate(string? fileName, long length)
    {
        var errors = new List<string>();

        if (string.IsNullOrWhiteSpace(fileName))
        {
            errors.Add("Please select a file to upload.");
            return errors;
        }

        if (length <= 0)
        {
            errors.Add("The selected file is empty.");
        }
        else if (length > _options.MaxFileSizeBytes)
        {
            errors.Add($"The file is too large. Maximum allowed size is {FormatSize(_options.MaxFileSizeBytes)}.");
        }

        // The extension is only a first filter: the content is validated later by the parser.
        if (!string.Equals(Path.GetExtension(SanitizeFileName(fileName)), ".json", StringComparison.OrdinalIgnoreCase))
        {
            errors.Add("Only CycloneDX JSON files (.json) are supported.");
        }

        return errors;
    }

    public string SanitizeFileName(string? fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return "unnamed.json";
        }

        // Keep only the last path segment, for both Windows and Unix separators ("..\..\x.json" -> "x.json").
        var lastSegment = fileName.Replace('\\', '/').Split('/').Last();

        var builder = new StringBuilder(lastSegment.Length);
        foreach (var ch in lastSegment)
        {
            if (!char.IsControl(ch))
            {
                builder.Append(ch);
            }
        }

        var cleaned = builder.ToString().Trim();
        if (cleaned.Length == 0 || cleaned == "." || cleaned == "..")
        {
            return "unnamed.json";
        }

        return cleaned.Length > MaxDisplayNameLength ? cleaned[..MaxDisplayNameLength] : cleaned;
    }

    private static string FormatSize(long bytes) =>
        bytes >= 1024 * 1024 ? $"{bytes / (1024.0 * 1024.0):0.#} MB" : $"{bytes / 1024.0:0.#} KB";
}
