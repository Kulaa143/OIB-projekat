using System.Net;
using System.Text.Json;
using DependencySecurityAnalyzer.Web.Models.Osv;
using DependencySecurityAnalyzer.Web.Services.Osv;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace DependencySecurityAnalyzer.Tests.Osv;

// Every response here is a mocked OSV answer with synthetic identifiers.
public class OsvClientTests
{
    private static readonly OsvPackageQuery Query = new("Maven", "com.example:demo", "1.0.0");

    private static OsvClient CreateClient(FakeHttpMessageHandler handler, OsvOptions? options = null, TimeSpan? timeout = null)
    {
        var http = new HttpClient(handler)
        {
            BaseAddress = new Uri("https://osv.test/"),
            Timeout = timeout ?? TimeSpan.FromSeconds(5)
        };
        return new OsvClient(http, Options.Create(options ?? new OsvOptions()), NullLogger<OsvClient>.Instance);
    }

    [Fact]
    public async Task OneVulnerability_Success()
    {
        var handler = FakeHttpMessageHandler.Json("""{"vulns": [{"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2099-0001"]}]}""");
        var result = await CreateClient(handler).QueryAsync(Query);

        Assert.Equal(OsvQueryOutcome.Success, result.Outcome);
        var vuln = Assert.Single(result.Vulnerabilities);
        Assert.Equal("GHSA-aaaa-bbbb-cccc", vuln.Id);
        Assert.Equal(1, result.PagesRead);
    }

    [Fact]
    public async Task ManyVulnerabilities_Success()
    {
        var handler = FakeHttpMessageHandler.Json("""{"vulns": [{"id": "X-1"}, {"id": "X-2"}, {"id": "X-3"}]}""");
        var result = await CreateClient(handler).QueryAsync(Query);

        Assert.Equal(OsvQueryOutcome.Success, result.Outcome);
        Assert.Equal(new[] { "X-1", "X-2", "X-3" }, result.Vulnerabilities.Select(v => v.Id));
    }

    [Fact]
    public async Task EmptyObject_MeansNoKnownVulnerabilities()
    {
        var result = await CreateClient(FakeHttpMessageHandler.Json("{}")).QueryAsync(Query);

        Assert.Equal(OsvQueryOutcome.Success, result.Outcome);
        Assert.Empty(result.Vulnerabilities);
    }

    [Fact]
    public async Task RequestBody_ContainsPackageAndVersion()
    {
        var handler = FakeHttpMessageHandler.Json("{}");
        await CreateClient(handler).QueryAsync(Query);

        Assert.Equal(new Uri("https://osv.test/v1/query"), Assert.Single(handler.RequestUris));
        using var body = JsonDocument.Parse(Assert.Single(handler.RequestBodies));
        Assert.Equal("Maven", body.RootElement.GetProperty("package").GetProperty("ecosystem").GetString());
        Assert.Equal("com.example:demo", body.RootElement.GetProperty("package").GetProperty("name").GetString());
        Assert.Equal("1.0.0", body.RootElement.GetProperty("version").GetString());
        Assert.False(body.RootElement.TryGetProperty("page_token", out _)); // not sent on the first page
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("""{"vulns": "text"}""")]
    [InlineData("""{"vulns": [{"summary": "no id"}]}""")]
    [InlineData("""{"vulns": [{"id": "  "}]}""")]
    [InlineData("""{"vulns": [null]}""")]
    [InlineData("null")]
    public async Task InvalidResponse_IsFailed(string body)
    {
        var result = await CreateClient(FakeHttpMessageHandler.Json(body)).QueryAsync(Query);

        Assert.Equal(OsvQueryOutcome.Failed, result.Outcome);
        Assert.Equal(OsvErrorKind.InvalidResponse, result.ErrorKind);
        Assert.Empty(result.Vulnerabilities);
    }

    [Fact]
    public async Task TooLongId_IsInvalidResponse_NeverShortened()
    {
        var id = new string('A', OsvVulnerabilityMapper.MaxIdLength + 1);
        var result = await CreateClient(FakeHttpMessageHandler.Json($$"""{"vulns": [{"id": "{{id}}"}]}""")).QueryAsync(Query);
        Assert.Equal(OsvErrorKind.InvalidResponse, result.ErrorKind);
    }

    [Fact]
    public async Task TooLargeResponse_IsInvalidResponse()
    {
        var options = new OsvOptions { MaxResponseBytes = 100 };
        var body = $$"""{"vulns": [{"id": "X-1", "details": "{{new string('d', 500)}}"}]}""";
        var result = await CreateClient(FakeHttpMessageHandler.Json(body), options).QueryAsync(Query);
        Assert.Equal(OsvErrorKind.InvalidResponse, result.ErrorKind);
    }

    /// <summary>A body without Content-Length that never ends; counts how many bytes were read from it.</summary>
    private sealed class EndlessStream : Stream
    {
        private readonly TimeSpan _delayPerRead;
        public long BytesRead { get; private set; }

        public EndlessStream(TimeSpan delayPerRead = default) => _delayPerRead = delayPerRead;

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_delayPerRead > TimeSpan.Zero)
            {
                await Task.Delay(_delayPerRead, cancellationToken);
            }

            buffer.Span.Fill((byte)' ');
            BytesRead += buffer.Length;
            return buffer.Length;
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>
    /// Phase 8 (audit finding R2): without Content-Length the limit must stop reading early. Before the fix,
    /// HttpClient first buffered the whole body in memory and only then the limit was checked.
    /// </summary>
    [Fact]
    public async Task EndlessResponseWithoutLength_StopsAtLimit_WithoutBufferingEverything()
    {
        var stream = new EndlessStream();
        var handler = new FakeHttpMessageHandler((_, _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(stream) }));
        var options = new OsvOptions { MaxResponseBytes = 1024 * 1024 };

        var result = await CreateClient(handler, options).QueryAsync(Query);

        Assert.Equal(OsvErrorKind.InvalidResponse, result.ErrorKind);
        Assert.True(stream.BytesRead < 2 * options.MaxResponseBytes, $"Read {stream.BytesRead} bytes.");
    }

    /// <summary>Phase 8: HttpClient.Timeout no longer covers the body, so a body that never ends is our own timeout.</summary>
    [Fact]
    public async Task BodyThatNeverFinishes_IsTimeout()
    {
        var handler = new FakeHttpMessageHandler((_, _) => Task.FromResult(
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new EndlessStream(TimeSpan.FromMilliseconds(200))) }));

        var result = await CreateClient(handler, new OsvOptions { TimeoutSeconds = 1, MaxResponseBytes = int.MaxValue }).QueryAsync(Query);

        Assert.Equal(OsvQueryOutcome.Failed, result.Outcome);
        Assert.Equal(OsvErrorKind.Timeout, result.ErrorKind);
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task HttpError_IsFailed_WithStatusCode(HttpStatusCode status)
    {
        var result = await CreateClient(FakeHttpMessageHandler.Json("""{"code":3}""", status)).QueryAsync(Query);

        Assert.Equal(OsvQueryOutcome.Failed, result.Outcome);
        Assert.Equal(OsvErrorKind.HttpError, result.ErrorKind);
        Assert.Equal((int)status, result.HttpStatusCode);
    }

    [Fact]
    public async Task NetworkError_IsUnavailable()
    {
        var handler = new FakeHttpMessageHandler((_, _) => throw new HttpRequestException("connection refused"));
        var result = await CreateClient(handler).QueryAsync(Query);

        Assert.Equal(OsvQueryOutcome.Failed, result.Outcome);
        Assert.Equal(OsvErrorKind.Unavailable, result.ErrorKind);
    }

    [Fact]
    public async Task SlowAnswer_IsTimeout()
    {
        var handler = new FakeHttpMessageHandler(async (_, ct) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, ct); // never answers; HttpClient.Timeout cancels it
            return FakeHttpMessageHandler.JsonResponse("{}");
        });
        var result = await CreateClient(handler, timeout: TimeSpan.FromMilliseconds(100)).QueryAsync(Query);

        Assert.Equal(OsvQueryOutcome.Failed, result.Outcome);
        Assert.Equal(OsvErrorKind.Timeout, result.ErrorKind);
    }

    [Fact]
    public async Task CallerCancellation_IsRethrown()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var client = CreateClient(FakeHttpMessageHandler.Json("{}"));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.QueryAsync(Query, cts.Token));
    }

    [Fact]
    public async Task TwoPages_AreCombined_AndPageTokenIsSent()
    {
        var call = 0;
        var handler = new FakeHttpMessageHandler((_, _) => Task.FromResult(FakeHttpMessageHandler.JsonResponse(
            ++call == 1
                ? """{"vulns": [{"id": "X-1"}], "next_page_token": "tok-1"}"""
                : """{"vulns": [{"id": "X-2"}]}""")));

        var result = await CreateClient(handler).QueryAsync(Query);

        Assert.Equal(OsvQueryOutcome.Success, result.Outcome);
        Assert.Equal(2, result.PagesRead);
        Assert.Equal(new[] { "X-1", "X-2" }, result.Vulnerabilities.Select(v => v.Id));
        using var second = JsonDocument.Parse(handler.RequestBodies[1]);
        Assert.Equal("tok-1", second.RootElement.GetProperty("page_token").GetString());
    }

    [Fact]
    public async Task PageLimitReached_IsIncomplete_NotSuccess()
    {
        var page = 0;
        var handler = new FakeHttpMessageHandler((_, _) => Task.FromResult(FakeHttpMessageHandler.JsonResponse(
            $$"""{"vulns": [{"id": "X-{{++page}}"}], "next_page_token": "more"}""")));

        var result = await CreateClient(handler, new OsvOptions { MaxPages = 3 }).QueryAsync(Query);

        Assert.Equal(OsvQueryOutcome.Incomplete, result.Outcome);
        Assert.Equal(3, result.PagesRead);
        Assert.Equal(3, handler.RequestBodies.Count); // stops at the limit
        Assert.Equal(3, result.Vulnerabilities.Count);
    }

    [Fact]
    public async Task FailureOnLaterPage_FailsWholeQuery()
    {
        var call = 0;
        var handler = new FakeHttpMessageHandler((_, _) => Task.FromResult(++call == 1
            ? FakeHttpMessageHandler.JsonResponse("""{"vulns": [{"id": "X-1"}], "next_page_token": "t"}""")
            : FakeHttpMessageHandler.JsonResponse("oops", HttpStatusCode.InternalServerError)));

        var result = await CreateClient(handler).QueryAsync(Query);

        Assert.Equal(OsvQueryOutcome.Failed, result.Outcome);
        Assert.Empty(result.Vulnerabilities); // partial data from page 1 is not presented as a result
    }
}
