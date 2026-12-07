using System.Globalization;
using DependencySecurityAnalyzer.Web.Data;
using DependencySecurityAnalyzer.Web.Models;
using DependencySecurityAnalyzer.Web.Models.Graph;
using DependencySecurityAnalyzer.Web.Services.Graph;
using DependencySecurityAnalyzer.Web.Services.Risk;
using DependencySecurityAnalyzer.Web.Services.Vulnerabilities;
using Microsoft.EntityFrameworkCore;

namespace DependencySecurityAnalyzer.Web.Services.Recommendations;

public interface IRecommendationService
{
    /// <summary>Recommendations for one import (newest import when RunId is null), highest risk first, paginated.</summary>
    Task<RecommendationsViewModel> GetAsync(RecommendationFilter filter, CancellationToken cancellationToken = default);
}

/// <summary>
/// Phase 5A: builds remediation recommendations from data that already exists. Nothing is stored and nothing is changed.
///   * findings, OSV "fixed" versions and risk come from IVulnerabilityReportService (the same rows as the Vulnerabilities page),
///   * depth, paths and parents come from IComponentGraphService.
/// Rules (Algoritmi.md, section 10):
///   * only a version that OSV lists as "fixed" is ever shown; no version is invented or calculated;
///   * the application never claims that an update is safe;
///   * OSV-based recommendations and heuristic suggestions are labelled differently.
/// </summary>
public sealed class RecommendationService : IRecommendationService
{
    public const int PageSize = 25;

    private readonly AppDbContext _db;
    private readonly IComponentGraphService _graphService;
    private readonly IVulnerabilityReportService _reportService;

    public RecommendationService(AppDbContext db, IComponentGraphService graphService, IVulnerabilityReportService reportService)
    {
        _db = db;
        _graphService = graphService;
        _reportService = reportService;
    }

    public async Task<RecommendationsViewModel> GetAsync(RecommendationFilter filter, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(filter);

        var runs = await _graphService.GetAnalysisRunsAsync(cancellationToken);
        var selected = filter.RunId is int id ? runs.FirstOrDefault(r => r.Id == id) : runs.FirstOrDefault();
        if (selected is null)
        {
            return new RecommendationsViewModel { Runs = runs, Filter = filter };
        }

        var graph = await _graphService.GetGraphAsync(selected.Id, cancellationToken);
        if (graph is null)
        {
            return new RecommendationsViewModel { Runs = runs, Filter = filter };
        }

        var rows = await _reportService.GetFindingRowsAsync(selected.Id, graph.HasDependencyData, cancellationToken);
        var nodes = graph.Nodes.ToDictionary(n => n.Id);

        var perComponent = rows.GroupBy(r => r.Component.Id).ToList();
        var items = perComponent
            .Select(g => Build(g.First().Component, nodes.GetValueOrDefault(g.Key), graph.HasDependencyData, g.ToList()))
            .OfType<ComponentRecommendation>()
            .ToList();
        var rejectedOnly = perComponent.Count - items.Count;

        var sorted = Sort(items);
        var filtered = sorted.Where(i => filter.Fix switch
        {
            RecommendationFixFilter.WithOsvFix => i.HasOsvFix,
            RecommendationFixFilter.WithoutOsvFix => !i.HasOsvFix,
            _ => true
        }).ToList();
        var paging = PageInfo.Create(filter.Page, PageSize, filtered.Count);

        // Check status of the import's components, so the page can warn that the list may be incomplete.
        var statusCounts = await _db.Components
            .AsNoTracking()
            .Where(c => c.AnalysisRunId == selected.Id && !c.IsRoot)
            .GroupBy(c => c.VulnerabilityCheckStatus)
            .Select(g => new { Status = g.Key, Count = g.Count() })
            .ToDictionaryAsync(x => x.Status, x => x.Count, cancellationToken);
        var scanCompletedAt = await _db.AnalysisRuns
            .AsNoTracking()
            .Where(r => r.Id == selected.Id)
            .Select(r => r.VulnerabilityScanCompletedAt)
            .SingleAsync(cancellationToken);

        return new RecommendationsViewModel
        {
            Runs = runs,
            SelectedRun = selected,
            Filter = filter,
            HasDependencyData = graph.HasDependencyData,
            ScanCompletedAt = scanCompletedAt,
            NotCheckedComponents = statusCounts.GetValueOrDefault(VulnerabilityCheckStatus.NotChecked),
            FailedComponents = statusCounts.GetValueOrDefault(VulnerabilityCheckStatus.Failed),
            IncompleteComponents = statusCounts.GetValueOrDefault(VulnerabilityCheckStatus.Incomplete),
            TotalComponents = items.Count,
            RejectedOnlyComponents = rejectedOnly,
            FilteredComponents = filtered.Count,
            Paging = paging,
            Items = paging.Slice(filtered)
        };
    }

    /// <summary>Highest risk first; components without any risk score after all scored ones (never hidden).</summary>
    public static List<ComponentRecommendation> Sort(IEnumerable<ComponentRecommendation> items) =>
        items.OrderBy(i => i.MaxRisk is null)
            .ThenByDescending(i => i.MaxRisk)
            .ThenByDescending(i => i.MaxCvss)
            .ThenByDescending(i => i.Findings.Count)
            .ThenBy(i => i.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(i => i.ComponentId)
            .ToList();

    /// <summary>
    /// Recommendation for one component. Returns null when every finding of the component was manually rejected.
    /// <paramref name="node"/> is the component in the dependency graph (null only if the graph could not be built).
    /// </summary>
    public static ComponentRecommendation? Build(Component component, GraphNodeView? node, bool hasDependencyData,
        IReadOnlyCollection<FindingReportRow> rows)
    {
        ArgumentNullException.ThrowIfNull(component);
        ArgumentNullException.ThrowIfNull(rows);

        var active = rows
            .Where(r => r.Finding.VerificationStatus != VerificationStatus.Rejected)
            .OrderByDescending(r => r.Risk.RiskScore ?? -1)
            .ThenByDescending(r => r.Risk.Cvss.Score ?? -1)
            .ThenBy(r => r.Vulnerability.OsvId, StringComparer.Ordinal)
            .ToList();
        if (active.Count == 0)
        {
            return null;
        }

        var depth = node?.Depth ?? component.Depth;
        var path = node?.ShortestPath ?? Array.Empty<string>();
        var actions = new List<RecommendationAction>();
        var count = active.Count;

        // 1. OSV-based: a fixed version from the OSV record (never invented).
        var withFix = active.Count(r => !string.IsNullOrWhiteSpace(r.Finding.FixedVersion));
        if (withFix > 0)
        {
            var coverage = withFix == count
                ? $"OSV navodi verziju sa ispravkom za sve aktivne nalaze ({count})."
                : $"OSV navodi verziju sa ispravkom za {withFix} od {count} aktivnih nalaza. Za ostale ispravka nije navedena, pa samo ažuriranje možda ne rešava sve.";
            var branches = active.Any(r => r.Finding.FixedVersion?.Contains(',') == true)
                ? " Za neke nalaze OSV navodi više verzija (za različite grane razvoja); izaberite onu koja odgovara vašoj grani."
                : string.Empty;
            actions.Add(new RecommendationAction(RecommendationKind.Upgrade, RecommendationSource.Osv,
                "Ažurirajte paket na verziju sa ispravkom koju navodi OSV",
                coverage + branches +
                " Verzije su navedene uz svaki nalaz. Aplikacija ne tvrdi da je novija verzija bez drugih ranjivosti: posle ažuriranja ponovo uvezite SBOM i pokrenite OSV proveru."));
        }
        else
        {
            actions.Add(new RecommendationAction(RecommendationKind.ConsiderReplacement, RecommendationSource.Heuristic,
                "Pratite izvorni OSV zapis; razmotrite zamenu ili ublažavanje",
                "OSV ne navodi verziju sa ispravkom ni za jedan aktivni nalaz. Pratite reference u OSV zapisu. Dok ispravka ne bude dostupna, " +
                "razmotrite zamenu paketa drugim, održavanim paketom ili ublažavanje (npr. da se ranjiva funkcionalnost ne koristi)."));
        }

        // 2. Heuristic: transitive dependency -> the direct dependency on the shortest declared path.
        if (depth is >= 2 && path.Count >= 3)
        {
            var parents = node?.ParentCount ?? 0;
            var more = parents > 1
                ? $" Ovaj paket zahteva više komponenti ({parents.ToString(CultureInfo.InvariantCulture)}); proverite svaku od njih."
                : string.Empty;
            actions.Add(new RecommendationAction(RecommendationKind.ReviewParentDependency, RecommendationSource.Heuristic,
                $"Ispitajte direktnu zavisnost {path[1]}",
                $"Paket je tranzitivna zavisnost (dubina {depth.Value.ToString(CultureInfo.InvariantCulture)}) i uvučen je preko {path[1]} (najkraća deklarisana putanja: {string.Join(" → ", path)}). " +
                "Novija verzija te direktne zavisnosti možda koristi ispravljenu verziju ovog paketa; to treba proveriti u njenoj dokumentaciji ili ponovnim uvozom SBOM-a." + more));
        }

        // 3. Heuristic: depth unknown -> review how the package is included.
        if (depth is null)
        {
            actions.Add(new RecommendationAction(RecommendationKind.ReviewDependencyPath, RecommendationSource.Heuristic,
                "Pregledajte kako je paket uključen u projekat",
                hasDependencyData
                    ? "SBOM ne sadrži deklarisanu putanju od korenske komponente do ovog paketa, pa je izloženost nepoznata. Proverite da li se paket zaista koristi i da li je SBOM potpun."
                    : "SBOM nema podatke o zavisnostima, pa su dubina i izloženost nepoznate. Proverite kako je paket uključen u projekat."));
        }

        // 4. Heuristic: findings without a risk score need a manual assessment.
        var unscored = active.Count(r => r.Risk.RiskScore is null);
        if (unscored > 0)
        {
            actions.Add(new RecommendationAction(RecommendationKind.AssessUnscored, RecommendationSource.Heuristic,
                "Ručno procenite nalaze bez skora rizika",
                $"Za {unscored.ToString(CultureInfo.InvariantCulture)} od {count.ToString(CultureInfo.InvariantCulture)} nalaza rizik nije izračunat (nema CVSS v2/v3 vektora ili je izloženost nepoznata). " +
                "Pročitajte ozbiljnost u izvornom OSV zapisu; aplikacija ne izmišlja broj."));
        }

        // 5. Heuristic: high or critical findings that nobody has verified yet.
        var unverifiedHigh = active.Count(r => r.Finding.VerificationStatus == VerificationStatus.Unverified
            && r.Risk.Category is RiskCategory.Critical or RiskCategory.High);
        if (unverifiedHigh > 0)
        {
            actions.Add(new RecommendationAction(RecommendationKind.VerifyManually, RecommendationSource.Heuristic,
                "Ručno verifikujte nalaze visokog rizika",
                $"{unverifiedHigh.ToString(CultureInfo.InvariantCulture)} nalaz(a) kritičnog ili visokog rizika još nije verifikovano. " +
                "Procena izloženosti iz grafa nije dokaz da se ranjivi kod izvršava; proverite da li aplikacija koristi ranjivu funkcionalnost i zabeležite odluku na stranici Detalji ranjivosti."));
        }

        // 6. Heuristic: findings from an earlier check that the latest check did not return.
        var earlier = active.Count(r => !r.ConfirmedByLatestCheck);
        if (earlier > 0)
        {
            actions.Add(new RecommendationAction(RecommendationKind.RecheckEarlierFinding, RecommendationSource.Heuristic,
                "Proverite nalaze koje poslednja OSV provera nije potvrdila",
                $"{earlier.ToString(CultureInfo.InvariantCulture)} nalaz(a) potiče iz ranije provere, a poslednja provera ih nije ponovo vratila. " +
                "Moguće je da je OSV zapis izmenjen ili povučen; nalazi se ne brišu automatski. Proverite izvorni zapis i po potrebi označite nalaz ručno."));
        }

        return new ComponentRecommendation
        {
            ComponentId = component.Id,
            Name = component.Name,
            Version = component.Version,
            Purl = component.Purl,
            Ecosystem = component.Ecosystem,
            Depth = depth,
            ShortestPath = path,
            Findings = active,
            RejectedCount = rows.Count - active.Count,
            Actions = actions
        };
    }
}
