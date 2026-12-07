using System.Text.Json;
using System.Text.Json.Serialization;

namespace DependencySecurityAnalyzer.Web.Models.Osv;

// The JSON shapes of the OSV.dev API (https://google.github.io/osv.dev/post-v1-query/).
// Only the fields we use are declared; unknown fields are ignored. Every field may be missing,
// so everything is nullable — the mapper decides what to do with missing values.

/// <summary>Body of POST /v1/query.</summary>
public sealed class OsvQueryRequest
{
    [JsonPropertyName("package")]
    public OsvPackage Package { get; set; } = new();

    [JsonPropertyName("version")]
    public string Version { get; set; } = string.Empty;

    /// <summary>Only sent when asking for the next page of results.</summary>
    [JsonPropertyName("page_token")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PageToken { get; set; }
}

public sealed class OsvPackage
{
    [JsonPropertyName("ecosystem")]
    public string? Ecosystem { get; set; }

    [JsonPropertyName("name")]
    public string? Name { get; set; }
}

/// <summary>Response of POST /v1/query. A package without known vulnerabilities returns "{}".</summary>
public sealed class OsvQueryResponse
{
    [JsonPropertyName("vulns")]
    public List<OsvVulnerabilityDto>? Vulns { get; set; }

    /// <summary>Present when more results exist; send it back as "page_token" to get the next page.</summary>
    [JsonPropertyName("next_page_token")]
    public string? NextPageToken { get; set; }
}

/// <summary>One OSV vulnerability record (OSV schema).</summary>
public sealed class OsvVulnerabilityDto
{
    [JsonPropertyName("id")]
    public string? Id { get; set; }

    [JsonPropertyName("summary")]
    public string? Summary { get; set; }

    [JsonPropertyName("details")]
    public string? Details { get; set; }

    [JsonPropertyName("aliases")]
    public List<string?>? Aliases { get; set; }

    /// <summary>RFC 3339 timestamp. Kept as text: OSV may use 9 fractional digits, which .NET cannot parse directly.</summary>
    [JsonPropertyName("published")]
    public string? Published { get; set; }

    [JsonPropertyName("modified")]
    public string? Modified { get; set; }

    /// <summary>Set when the record was retracted by its source. Withdrawn records are not stored as findings.</summary>
    [JsonPropertyName("withdrawn")]
    public string? Withdrawn { get; set; }

    [JsonPropertyName("severity")]
    public List<OsvSeverityDto>? Severity { get; set; }

    [JsonPropertyName("affected")]
    public List<OsvAffectedDto>? Affected { get; set; }

    [JsonPropertyName("references")]
    public List<OsvReferenceDto>? References { get; set; }

    /// <summary>Source-specific data, e.g. {"severity": "HIGH"} from the GitHub Advisory Database.</summary>
    [JsonPropertyName("database_specific")]
    public JsonElement? DatabaseSpecific { get; set; }
}

/// <summary>A severity entry. For CVSS types, "score" is the VECTOR string (e.g. "CVSS:3.1/AV:N/..."), not a number.</summary>
public sealed class OsvSeverityDto
{
    [JsonPropertyName("type")]
    public string? Type { get; set; }

    [JsonPropertyName("score")]
    public string? Score { get; set; }
}

public sealed class OsvAffectedDto
{
    [JsonPropertyName("package")]
    public OsvPackage? Package { get; set; }

    [JsonPropertyName("severity")]
    public List<OsvSeverityDto>? Severity { get; set; }

    /// <summary>Affected version ranges; their "fixed" events are the versions that contain a fix.</summary>
    [JsonPropertyName("ranges")]
    public List<OsvRangeDto>? Ranges { get; set; }
}

/// <summary>A version range: type "SEMVER", "ECOSYSTEM" or "GIT" (commit hashes) and its events.</summary>
public sealed class OsvRangeDto
{
    [JsonPropertyName("type")]
    public string? Type { get; set; }

    [JsonPropertyName("events")]
    public List<OsvEventDto>? Events { get; set; }
}

/// <summary>One range event. Only "fixed" is used by this application.</summary>
public sealed class OsvEventDto
{
    [JsonPropertyName("introduced")]
    public string? Introduced { get; set; }

    [JsonPropertyName("fixed")]
    public string? Fixed { get; set; }
}

public sealed class OsvReferenceDto
{
    [JsonPropertyName("type")]
    public string? Type { get; set; }

    [JsonPropertyName("url")]
    public string? Url { get; set; }
}
