using System.Text.RegularExpressions;
using DependencySecurityAnalyzer.Web.Services;
using Microsoft.AspNetCore.Http;

namespace DependencySecurityAnalyzer.Tests.Ui;

/// <summary>
/// Phase 8 (audit finding S3): security headers and the Content-Security-Policy.
/// The policy allows only our own script files, so the views must not contain inline JavaScript.
/// The Razor views are copied next to the test DLL (see the test .csproj).
/// </summary>
public class SecurityHeadersTests
{
    [Fact]
    public void Apply_SetsAllSecurityHeaders()
    {
        var headers = new HeaderDictionary();

        SecurityHeaders.Apply(headers);

        Assert.Equal(SecurityHeaders.ContentSecurityPolicy, headers["Content-Security-Policy"]);
        Assert.Equal("nosniff", headers["X-Content-Type-Options"]);
        Assert.Equal("DENY", headers["X-Frame-Options"]);
        Assert.Equal("no-referrer", headers["Referrer-Policy"]);
    }

    [Fact]
    public void Policy_AllowsOnlyOwnScripts()
    {
        var directives = SecurityHeaders.ContentSecurityPolicy
            .Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .ToDictionary(d => d.Split(' ')[0], d => d);

        Assert.Equal("script-src 'self'", directives["script-src"]);
        Assert.Equal("object-src 'none'", directives["object-src"]);
        Assert.Equal("frame-ancestors 'none'", directives["frame-ancestors"]);
        Assert.DoesNotContain("unsafe-eval", SecurityHeaders.ContentSecurityPolicy);
        Assert.DoesNotContain("*", SecurityHeaders.ContentSecurityPolicy);
    }

    public static IEnumerable<object[]> Views() =>
        Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "Ui", "Views"), "*.cshtml", SearchOption.AllDirectories)
            .Select(f => new object[] { Path.GetRelativePath(Path.Combine(AppContext.BaseDirectory, "Ui", "Views"), f) });

    [Theory]
    [MemberData(nameof(Views))]
    public void View_HasNoInlineJavaScript(string view)
    {
        var html = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Ui", "Views", view));

        // Every <script> must load a file (src=...) or be a JSON data block, which is never executed.
        foreach (Match script in Regex.Matches(html, @"<script\b[^>]*>", RegexOptions.IgnoreCase))
        {
            Assert.True(script.Value.Contains("src=", StringComparison.OrdinalIgnoreCase)
                        || script.Value.Contains("type=\"application/json\"", StringComparison.OrdinalIgnoreCase),
                $"{view}: inline script would be blocked by the CSP: {script.Value}");
        }

        Assert.DoesNotMatch(new Regex(@"\son[a-z]+\s*=\s*[""']", RegexOptions.IgnoreCase), html); // onclick="..." etc.
        Assert.DoesNotContain("javascript:", html, StringComparison.OrdinalIgnoreCase);
    }
}
