namespace DependencySecurityAnalyzer.Web.Models.Osv;

/// <summary>How a query for one package ended.</summary>
public enum OsvQueryOutcome
{
    /// <summary>All result pages were received. An empty list means "no known vulnerabilities".</summary>
    Success,

    /// <summary>Results were received, but OSV offered more pages than the limit allows. The list is partial.</summary>
    Incomplete,

    /// <summary>Nothing usable was received. This says NOTHING about vulnerabilities.</summary>
    Failed
}

/// <summary>Why a query failed.</summary>
public enum OsvErrorKind
{
    None,
    Unavailable,     // network error, DNS, connection refused, ...
    Timeout,         // no answer within the configured time
    HttpError,       // OSV answered with a non-success HTTP status (400, 429, 500, ...)
    InvalidResponse, // the answer was not valid JSON or did not have the expected structure
    NotSent          // Phase 8: the query was not sent, because the check stopped after repeated network failures
}

/// <summary>Result of OsvClient.QueryAsync. The client never throws for OSV problems; it returns this.</summary>
public sealed class OsvQueryResult
{
    public OsvQueryOutcome Outcome { get; init; }
    public IReadOnlyList<OsvVulnerabilityDto> Vulnerabilities { get; init; } = Array.Empty<OsvVulnerabilityDto>();
    public OsvErrorKind ErrorKind { get; init; } = OsvErrorKind.None;

    /// <summary>HTTP status code for HttpError, otherwise null.</summary>
    public int? HttpStatusCode { get; init; }

    /// <summary>Number of result pages that were read.</summary>
    public int PagesRead { get; init; }

    public static OsvQueryResult Succeeded(IReadOnlyList<OsvVulnerabilityDto> vulns, int pages) =>
        new() { Outcome = OsvQueryOutcome.Success, Vulnerabilities = vulns, PagesRead = pages };

    public static OsvQueryResult Partial(IReadOnlyList<OsvVulnerabilityDto> vulns, int pages) =>
        new() { Outcome = OsvQueryOutcome.Incomplete, Vulnerabilities = vulns, PagesRead = pages };

    public static OsvQueryResult Failure(OsvErrorKind kind, int? httpStatusCode = null) =>
        new() { Outcome = OsvQueryOutcome.Failed, ErrorKind = kind, HttpStatusCode = httpStatusCode };
}
