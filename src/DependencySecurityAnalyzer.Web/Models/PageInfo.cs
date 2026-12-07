namespace DependencySecurityAnalyzer.Web.Models;

/// <summary>
/// Phase 3: simple page arithmetic for long lists (e.g. 10,000 components on the Details page).
/// Measurements showed that rendering all rows at once makes the page slow (6.4 MB of HTML,
/// about 100,000 DOM elements, ~0.75 s per layout), so the list is shown one page at a time.
///
/// An invalid page number from the URL (0, negative, too large) is clamped to a valid page;
/// it never causes an error.
/// </summary>
public sealed class PageInfo
{
    private PageInfo(int page, int pageSize, int totalItems, int totalPages)
    {
        Page = page;
        PageSize = pageSize;
        TotalItems = totalItems;
        TotalPages = totalPages;
    }

    /// <summary>Current page, 1-based.</summary>
    public int Page { get; }
    public int PageSize { get; }
    public int TotalItems { get; }

    /// <summary>At least 1, so an empty list still has one (empty) page.</summary>
    public int TotalPages { get; }

    /// <summary>Number of items before the current page.</summary>
    public int Skip => (Page - 1) * PageSize;

    /// <summary>1-based number of the first item on the page (0 for an empty list).</summary>
    public int FirstItem => TotalItems == 0 ? 0 : Skip + 1;

    /// <summary>1-based number of the last item on the page (0 for an empty list).</summary>
    public int LastItem => Math.Min(Skip + PageSize, TotalItems);

    public bool HasPrevious => Page > 1;
    public bool HasNext => Page < TotalPages;

    public static PageInfo Create(int requestedPage, int pageSize, int totalItems)
    {
        if (pageSize < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(pageSize), "Page size must be at least 1.");
        }

        if (totalItems < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(totalItems), "Item count cannot be negative.");
        }

        var totalPages = Math.Max(1, (int)Math.Ceiling(totalItems / (double)pageSize));
        var page = Math.Clamp(requestedPage, 1, totalPages);
        return new PageInfo(page, pageSize, totalItems, totalPages);
    }

    /// <summary>Returns the items of the current page.</summary>
    public IReadOnlyList<T> Slice<T>(IReadOnlyList<T> items) =>
        items.Skip(Skip).Take(PageSize).ToList();
}
