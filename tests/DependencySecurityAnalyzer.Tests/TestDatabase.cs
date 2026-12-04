using DependencySecurityAnalyzer.Web.Data;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace DependencySecurityAnalyzer.Tests;

/// <summary>
/// A real SQLite database that lives only in memory for the duration of one test.
/// Using real SQLite (instead of EF's InMemory provider) means foreign keys,
/// unique indexes and migrations are tested exactly as in the application.
/// </summary>
public sealed class TestDatabase : IDisposable
{
    private readonly SqliteConnection _connection;

    public TestDatabase()
    {
        // The in-memory database exists as long as this connection stays open.
        _connection = new SqliteConnection("Data Source=:memory:");
        _connection.Open();

        using var context = CreateContext();
        context.Database.Migrate();
    }

    /// <summary>Creates a new context (like a new HTTP request) on the same database.</summary>
    public AppDbContext CreateContext()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite(_connection)
            .Options;
        return new AppDbContext(options);
    }

    public void Dispose()
    {
        _connection.Dispose();
    }
}
