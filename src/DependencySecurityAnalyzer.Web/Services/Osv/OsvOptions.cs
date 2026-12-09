namespace DependencySecurityAnalyzer.Web.Services.Osv;

/// <summary>
/// OSV.dev client settings, read from the "Osv" section of appsettings.json.
/// No API key is needed: OSV.dev is a free public API.
/// </summary>
public class OsvOptions
{
    public const string SectionName = "Osv";

    /// <summary>Base address of the OSV API. The query endpoint is POST {BaseUrl}v1/query.</summary>
    public string BaseUrl { get; set; } = "https://api.osv.dev/";

    /// <summary>Timeout for ONE HTTP request, in seconds.</summary>
    public int TimeoutSeconds { get; set; } = 15;

    /// <summary>How many package queries may run at the same time (be polite to the public API).</summary>
    public int MaxConcurrency { get; set; } = 4;

    /// <summary>
    /// Upper limit of result pages per package. When OSV still offers a next page after this many,
    /// the check is marked Incomplete — partial results are never presented as a complete check.
    /// </summary>
    public int MaxPages { get; set; } = 10;

    /// <summary>Largest accepted response body (protects memory against an unexpected huge response).</summary>
    public int MaxResponseBytes { get; set; } = 10 * 1024 * 1024;

    /// <summary>
    /// Phase 8: after this many network failures in a row (no connection or timeout), the remaining
    /// packages are not queried; they are marked as failed ("not checked"). Without it, a check of
    /// 1,000 packages without internet waited for every single timeout (measured: 510 s).
    /// 0 or less turns the early stop off.
    /// </summary>
    public int MaxConsecutiveNetworkFailures { get; set; } = 10;
}
