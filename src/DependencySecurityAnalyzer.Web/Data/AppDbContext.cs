using DependencySecurityAnalyzer.Web.Models;
using Microsoft.EntityFrameworkCore;

namespace DependencySecurityAnalyzer.Web.Data;

/// <summary>
/// Entity Framework Core database context. Each DbSet becomes one SQLite table.
/// Relationship and index rules are configured in OnModelCreating.
/// </summary>
public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options)
    {
    }

    public DbSet<Project> Projects => Set<Project>();
    public DbSet<AnalysisRun> AnalysisRuns => Set<AnalysisRun>();
    public DbSet<Component> Components => Set<Component>();
    public DbSet<Dependency> Dependencies => Set<Dependency>();
    public DbSet<Vulnerability> Vulnerabilities => Set<Vulnerability>();
    public DbSet<Finding> Findings => Set<Finding>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        // Project 1 -> N AnalysisRun. Deleting a project deletes its history.
        modelBuilder.Entity<AnalysisRun>()
            .HasOne(r => r.Project)
            .WithMany(p => p.AnalysisRuns)
            .HasForeignKey(r => r.ProjectId)
            .OnDelete(DeleteBehavior.Cascade);

        modelBuilder.Entity<AnalysisRun>()
            .Property(r => r.Status)
            .HasConversion<string>()
            .HasMaxLength(20);

        // AnalysisRun 1 -> N Component. A bom-ref is unique inside one SBOM.
        modelBuilder.Entity<Component>()
            .HasOne(c => c.AnalysisRun)
            .WithMany(r => r.Components)
            .HasForeignKey(c => c.AnalysisRunId)
            .OnDelete(DeleteBehavior.Cascade);

        modelBuilder.Entity<Component>()
            .HasIndex(c => new { c.AnalysisRunId, c.BomRef })
            .IsUnique();

        // Day 4: OSV check status stored as readable text ("NoKnownVulnerabilities", "Failed", ...).
        modelBuilder.Entity<Component>()
            .Property(c => c.VulnerabilityCheckStatus)
            .HasConversion<string>()
            .HasMaxLength(30);

        // Dependency = edge Parent -> Child. Both ends point to Component.
        modelBuilder.Entity<Dependency>()
            .HasOne(d => d.ParentComponent)
            .WithMany(c => c.DependsOn)
            .HasForeignKey(d => d.ParentComponentId)
            .OnDelete(DeleteBehavior.Cascade);

        modelBuilder.Entity<Dependency>()
            .HasOne(d => d.ChildComponent)
            .WithMany(c => c.RequiredBy)
            .HasForeignKey(d => d.ChildComponentId)
            .OnDelete(DeleteBehavior.Cascade);

        modelBuilder.Entity<Dependency>()
            .HasIndex(d => new { d.ParentComponentId, d.ChildComponentId })
            .IsUnique();

        // OSV identifiers are globally unique, so each vulnerability is stored once.
        modelBuilder.Entity<Vulnerability>()
            .HasIndex(v => v.OsvId)
            .IsUnique();

        // Finding links a component to a vulnerability.
        modelBuilder.Entity<Finding>()
            .HasOne(f => f.Component)
            .WithMany(c => c.Findings)
            .HasForeignKey(f => f.ComponentId)
            .OnDelete(DeleteBehavior.Cascade);

        // Restrict: deleting a finding/project must never delete shared OSV data.
        modelBuilder.Entity<Finding>()
            .HasOne(f => f.Vulnerability)
            .WithMany(v => v.Findings)
            .HasForeignKey(f => f.VulnerabilityId)
            .OnDelete(DeleteBehavior.Restrict);

        modelBuilder.Entity<Finding>()
            .HasIndex(f => new { f.ComponentId, f.VulnerabilityId })
            .IsUnique();

        modelBuilder.Entity<Finding>()
            .Property(f => f.ExposureStatus)
            .HasConversion<string>()
            .HasMaxLength(20);

        modelBuilder.Entity<Finding>()
            .Property(f => f.VerificationStatus)
            .HasConversion<string>()
            .HasMaxLength(20);
    }
}
