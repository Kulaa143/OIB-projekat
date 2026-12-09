using DependencySecurityAnalyzer.Web.Data;
using DependencySecurityAnalyzer.Web.Services;
using DependencySecurityAnalyzer.Web.Services.Graph;
using DependencySecurityAnalyzer.Web.Services.History;
using DependencySecurityAnalyzer.Web.Services.Osv;
using DependencySecurityAnalyzer.Web.Services.Recommendations;
using DependencySecurityAnalyzer.Web.Services.Risk;
using DependencySecurityAnalyzer.Web.Services.Sbom;
using DependencySecurityAnalyzer.Web.Services.Vulnerabilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);

// Phase 8: do not announce the web server name ("Server: Kestrel") in every response.
builder.WebHost.ConfigureKestrel(kestrel => kestrel.AddServerHeader = false);

// ----- Dependency injection (services the application can ask for) -----

builder.Services.AddControllersWithViews();

// SQLite database. The connection string lives in appsettings.json (no secrets in code).
var connectionString = builder.Configuration.GetConnectionString("DefaultConnection")
    ?? throw new InvalidOperationException("Connection string 'DefaultConnection' is not configured.");
builder.Services.AddDbContext<AppDbContext>(options => options.UseSqlite(connectionString));

// SBOM upload limits from appsettings.json ("SbomUpload" section).
builder.Services.Configure<SbomUploadOptions>(builder.Configuration.GetSection(SbomUploadOptions.SectionName));

// Application services. "Scoped" = one instance per HTTP request (same lifetime as the DbContext).
builder.Services.AddScoped<IDashboardService, DashboardService>();
builder.Services.AddScoped<IProjectService, ProjectService>();
builder.Services.AddScoped<ISbomImportService, SbomImportService>();
builder.Services.AddScoped<IComponentGraphService, ComponentGraphService>();

// OSV.dev integration ("Osv" section). IHttpClientFactory creates and reuses the HttpClient
// for the typed client OsvClient (base address and timeout from configuration).
builder.Services.Configure<OsvOptions>(builder.Configuration.GetSection(OsvOptions.SectionName));
builder.Services.AddHttpClient<IOsvClient, OsvClient>((serviceProvider, http) =>
{
    var osv = serviceProvider.GetRequiredService<IOptions<OsvOptions>>().Value;
    http.BaseAddress = new Uri(osv.BaseUrl);
    http.Timeout = TimeSpan.FromSeconds(Math.Max(1, osv.TimeoutSeconds));
});
builder.Services.AddScoped<IVulnerabilityScanService, VulnerabilityScanService>();

// Risk scoring factors ("RiskScoring" section). Invalid factors stop the application at startup
// instead of silently producing wrong scores.
builder.Services.AddOptions<RiskScoringOptions>()
    .Bind(builder.Configuration.GetSection(RiskScoringOptions.SectionName))
    .Validate(o => o.IsValid(), "RiskScoring factors must be greater than 0 and at most 1.")
    .ValidateOnStart();
builder.Services.AddSingleton<IRiskScoringService, RiskScoringService>();

// Vulnerabilities pages and manual verification (Phase 4A).
builder.Services.AddScoped<IVulnerabilityReportService, VulnerabilityReportService>();
builder.Services.AddScoped<IFindingVerificationService, FindingVerificationService>();
builder.Services.AddScoped<IRecommendationService, RecommendationService>();
builder.Services.AddScoped<IAnalysisHistoryService, AnalysisHistoryService>();

// Stateless helpers: one shared instance is enough.
builder.Services.AddSingleton<ISbomFileValidator, SbomFileValidator>();
builder.Services.AddSingleton<ICycloneDxParser, CycloneDxParser>();
builder.Services.AddSingleton<IDependencyGraphAnalyzer, DependencyGraphAnalyzer>();

var app = builder.Build();

// Create the database / apply pending migrations at startup,
// so the app runs locally with a single "dotnet run".
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    db.Database.Migrate();
}

// ----- HTTP request pipeline -----

if (!app.Environment.IsDevelopment())
{
    // Users see a generic error page; stack traces are never shown outside Development.
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

// Friendly pages for 400/404/413 and similar responses without a body.
app.UseStatusCodePagesWithReExecute("/Home/Status", "?code={0}");

// Phase 8: security headers on every response, including error pages and static files.
// It runs AFTER the error handlers: the exception handler clears all headers and then re-executes
// the request for /Home/Error, which passes through this middleware again.
app.Use(async (context, next) =>
{
    SecurityHeaders.Apply(context.Response.Headers);
    await next();
});

app.UseHttpsRedirection();

// Serves files from wwwroot (CSS, JavaScript, Bootstrap).
app.UseStaticFiles();

app.UseRouting();

app.UseAuthorization();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

app.Run();

// Makes the Program class visible to integration tests.
public partial class Program { }
