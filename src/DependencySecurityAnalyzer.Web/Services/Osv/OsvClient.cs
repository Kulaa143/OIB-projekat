using System.Net.Http.Json;
using System.Text.Json;
using DependencySecurityAnalyzer.Web.Models.Osv;
using Microsoft.Extensions.Options;

namespace DependencySecurityAnalyzer.Web.Services.Osv;

/// <summary>Talks to the OSV.dev API. Knows nothing about the database or the UI.</summary>
public interface IOsvClient
{
    /// <summary>
    /// Queries OSV for one package version, reading up to OsvOptions.MaxPages result pages.
    /// Never throws for OSV problems (network, timeout, HTTP error, bad JSON): the problem is
    /// returned as OsvQueryOutcome.Failed. Only the caller's own cancellation is re-thrown.
    /// </summary>
    Task<OsvQueryResult> QueryAsync(OsvPackageQuery query, CancellationToken cancellationToken = default);
}

/// <summary>
/// Typed HttpClient for POST https://api.osv.dev/v1/query.
/// The HttpClient (base address, timeout) is created by IHttpClientFactory, see Program.cs.
/// </summary>
public class OsvClient : IOsvClient
{
    private const string QueryPath = "v1/query";

    private readonly HttpClient _http;
    private readonly OsvOptions _options;
    private readonly ILogger<OsvClient> _logger;

    public OsvClient(HttpClient http, IOptions<OsvOptions> options, ILogger<OsvClient> logger)
    {
        _http = http;
        _options = options.Value;
        _logger = logger;
    }

    public async Task<OsvQueryResult> QueryAsync(OsvPackageQuery query, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);

        var maxPages = Math.Max(1, _options.MaxPages);
        var vulns = new List<OsvVulnerabilityDto>();
        string? pageToken = null;

        for (var page = 1; page <= maxPages; page++)
        {
            var request = new OsvQueryRequest
            {
                Package = new OsvPackage { Ecosystem = query.Ecosystem, Name = query.Name },
                Version = query.Version,
                PageToken = pageToken
            };

            var (response, failure) = await SendAsync(request, query, cancellationToken);
            if (failure is not null)
            {
                return failure; // one failed page makes the whole answer unusable
            }

            vulns.AddRange(response!.Vulns ?? new List<OsvVulnerabilityDto>());
            pageToken = string.IsNullOrWhiteSpace(response.NextPageToken) ? null : response.NextPageToken;

            if (pageToken is null)
            {
                return OsvQueryResult.Succeeded(vulns, page);
            }
        }

        // OSV still has more pages, but the limit is reached: the results are only PARTIAL.
        _logger.LogWarning("OSV query for {Package} stopped after {MaxPages} pages; results are incomplete.", query, maxPages);
        return OsvQueryResult.Partial(vulns, maxPages);
    }

    private async Task<(OsvQueryResponse? Response, OsvQueryResult? Failure)> SendAsync(
        OsvQueryRequest request, OsvPackageQuery query, CancellationToken cancellationToken)
    {
        // Phase 8 (audit finding R2): HttpClient.Timeout covers only the time until the response headers
        // arrive (ResponseHeadersRead below), so the whole request, body included, gets its own time limit.
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(Math.Max(1, _options.TimeoutSeconds)));

        try
        {
            // ResponseHeadersRead: the body is NOT buffered by HttpClient first. ReadLimitedAsync reads it
            // and stops at MaxResponseBytes, so a huge response never fills the memory.
            using var message = new HttpRequestMessage(HttpMethod.Post, QueryPath) { Content = JsonContent.Create(request) };
            using var httpResponse = await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, timeout.Token);

            if (!httpResponse.IsSuccessStatusCode)
            {
                _logger.LogWarning("OSV returned HTTP {StatusCode} for {Package}.", (int)httpResponse.StatusCode, query);
                return (null, OsvQueryResult.Failure(OsvErrorKind.HttpError, (int)httpResponse.StatusCode));
            }

            var body = await ReadLimitedAsync(httpResponse.Content, timeout.Token);
            if (body is null)
            {
                _logger.LogWarning("OSV response for {Package} is larger than {Max} bytes.", query, _options.MaxResponseBytes);
                return (null, OsvQueryResult.Failure(OsvErrorKind.InvalidResponse));
            }

            var parsed = JsonSerializer.Deserialize<OsvQueryResponse>(body);
            if (parsed is null || !IsValid(parsed))
            {
                _logger.LogWarning("OSV response for {Package} does not have the expected structure.", query);
                return (null, OsvQueryResult.Failure(OsvErrorKind.InvalidResponse));
            }

            return (parsed, null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw; // the user (HTTP request) was cancelled: stop everything, nothing is saved
        }
        catch (OperationCanceledException)
        {
            // HttpClient.Timeout or our own time limit elapsed (the caller did not cancel).
            _logger.LogWarning("OSV query for {Package} timed out after {Seconds} s.", query, _options.TimeoutSeconds);
            return (null, OsvQueryResult.Failure(OsvErrorKind.Timeout));
        }
        catch (HttpRequestException ex)
        {
            _logger.LogWarning("OSV is not reachable for {Package}: {Error}", query, ex.Message);
            return (null, OsvQueryResult.Failure(OsvErrorKind.Unavailable));
        }
        catch (JsonException)
        {
            _logger.LogWarning("OSV response for {Package} is not valid JSON.", query);
            return (null, OsvQueryResult.Failure(OsvErrorKind.InvalidResponse));
        }
    }

    /// <summary>
    /// Every vulnerability must have a usable identifier (non-empty, at most 100 characters);
    /// otherwise the answer cannot be trusted. An identifier is never shortened.
    /// </summary>
    private static bool IsValid(OsvQueryResponse response) =>
        response.Vulns is null || response.Vulns.All(v =>
            v is not null
            && !string.IsNullOrWhiteSpace(v.Id)
            && v.Id.Trim().Length <= OsvVulnerabilityMapper.MaxIdLength);

    /// <summary>Reads the body, but at most MaxResponseBytes. Returns null when the body is larger.</summary>
    private async Task<byte[]?> ReadLimitedAsync(HttpContent content, CancellationToken cancellationToken)
    {
        var max = Math.Max(1, _options.MaxResponseBytes);
        if (content.Headers.ContentLength is long length && length > max)
        {
            return null;
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken);
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken)) > 0)
        {
            if (buffer.Length + read > max)
            {
                return null;
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }
}
