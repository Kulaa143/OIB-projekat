namespace DependencySecurityAnalyzer.Web.Services;

/// <summary>
/// Phase 8 (audit finding S3): HTTP security headers added to every response (pages, JSON and static files).
///
/// Content-Security-Policy tells the browser where scripts, styles and images may come from:
///   - script-src 'self': only our own JS files from wwwroot. There are no inline scripts; the dashboard
///     data block is &lt;script type="application/json"&gt;, which the browser never executes.
///   - style-src 'self' 'unsafe-inline': needed only for a few style="..." attributes (chart heights,
///     pre-wrap text). Inline styles cannot run code.
///   - img-src 'self' data:: Bootstrap draws some icons (e.g. the select arrow) as data: SVG images.
///   - connect-src 'self': fetch() may load graph data only from this application.
///   - object-src 'none', base-uri 'self', form-action 'self', frame-ancestors 'none': no plugins, no
///     changed base address, forms post only to this application, and the app cannot be framed.
/// Even if an external value (package name, OSV description) ever slipped through HTML encoding,
/// the browser would refuse to run it.
/// </summary>
public static class SecurityHeaders
{
    public const string ContentSecurityPolicy =
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
        "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; " +
        "frame-ancestors 'none'";

    public static void Apply(IHeaderDictionary headers)
    {
        headers["Content-Security-Policy"] = ContentSecurityPolicy;
        headers["X-Content-Type-Options"] = "nosniff";   // the browser must not guess a different file type
        headers["X-Frame-Options"] = "DENY";             // older browsers: no framing (clickjacking)
        headers["Referrer-Policy"] = "no-referrer";      // links to OSV/GitHub do not reveal local URLs
    }
}
