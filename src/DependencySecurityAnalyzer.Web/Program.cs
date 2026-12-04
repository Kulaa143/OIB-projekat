using DependencySecurityAnalyzer.Web.Data;
using DependencySecurityAnalyzer.Web.Services;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

// ----- Dependency injection (services the application can ask for) -----

builder.Services.AddControllersWithViews();

// SQLite database. The connection string lives in appsettings.json (no secrets in code).
var connectionString = builder.Configuration.GetConnectionString("DefaultConnection")
    ?? throw new InvalidOperationException("Connection string 'DefaultConnection' is not configured.");
builder.Services.AddDbContext<AppDbContext>(options => options.UseSqlite(connectionString));

// Application services. "Scoped" = one instance per HTTP request (same lifetime as the DbContext).
builder.Services.AddScoped<IDashboardService, DashboardService>();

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

app.UseHttpsRedirection();
app.UseRouting();

app.UseAuthorization();

app.MapStaticAssets();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}")
    .WithStaticAssets();

app.Run();

// Makes the Program class visible to integration tests.
public partial class Program { }
