using DependencySecurityAnalyzer.Web.Data;
using DependencySecurityAnalyzer.Web.Models;
using Microsoft.EntityFrameworkCore;

namespace DependencySecurityAnalyzer.Web.Services.Vulnerabilities;

public sealed class VerificationResult
{
    /// <summary>False when the finding does not exist.</summary>
    public bool Found { get; init; }

    public bool Success => Found && Errors.Count == 0;

    /// <summary>Serbian validation messages; empty on success.</summary>
    public IReadOnlyList<string> Errors { get; init; } = Array.Empty<string>();
}

/// <summary>Stores the user's manual review of ONE finding.</summary>
public interface IFindingVerificationService
{
    Task<VerificationResult> UpdateAsync(int findingId, VerificationStatus status, string? note,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Manual verification (Phase 4A). Only three fields of Finding are written:
/// VerificationStatus, VerificationNote and VerifiedAt. The OSV record (Vulnerability), the OSV
/// detection dates and the fixed versions are never loaded for writing, so they cannot change.
///
/// Rules:
///   * Verified ("Potvrđeno") and Rejected ("Odbačeno") need a reason (1–2000 characters after trimming).
///   * Unverified ("Neverifikovano") resets the decision; a note is optional.
///   * VerifiedAt = time of the latest manual decision (UTC), also when resetting to Unverified, so the
///     UI can tell "never reviewed" (null) from "reviewed and reset".
///   * A later OSV check never changes these fields (VulnerabilityScanService does not touch them).
/// </summary>
public sealed class FindingVerificationService : IFindingVerificationService
{
    public const int MaxNoteLength = 2000;

    private readonly AppDbContext _db;
    private readonly TimeProvider _time;

    public FindingVerificationService(AppDbContext db, TimeProvider? time = null)
    {
        _db = db;
        _time = time ?? TimeProvider.System;
    }

    public async Task<VerificationResult> UpdateAsync(int findingId, VerificationStatus status, string? note,
        CancellationToken cancellationToken = default)
    {
        var errors = Validate(status, note);
        var finding = await _db.Findings.FirstOrDefaultAsync(f => f.Id == findingId, cancellationToken);
        if (finding is null)
        {
            return new VerificationResult { Found = false };
        }
        if (errors.Count > 0)
        {
            return new VerificationResult { Found = true, Errors = errors };
        }

        var trimmed = string.IsNullOrWhiteSpace(note) ? null : note.Trim();
        finding.VerificationStatus = status;
        finding.VerificationNote = trimmed;
        finding.VerifiedAt = _time.GetUtcNow().UtcDateTime;

        await _db.SaveChangesAsync(cancellationToken);
        return new VerificationResult { Found = true };
    }

    public static List<string> Validate(VerificationStatus status, string? note)
    {
        var errors = new List<string>();
        if (!Enum.IsDefined(status))
        {
            errors.Add("Nepoznat status verifikacije.");
            return errors;
        }

        var trimmed = note?.Trim() ?? string.Empty;
        if (status != VerificationStatus.Unverified && trimmed.Length == 0)
        {
            errors.Add("Obrazloženje je obavezno kada se nalaz potvrđuje ili odbacuje.");
        }
        if (trimmed.Length > MaxNoteLength)
        {
            errors.Add($"Obrazloženje može imati najviše {MaxNoteLength} znakova.");
        }
        return errors;
    }
}
