using DependencySecurityAnalyzer.Web.Models;

namespace DependencySecurityAnalyzer.Tests.Ui;

/// <summary>
/// Phase 3: pagination of the component table on the "Detalji uvoza" page.
/// </summary>
public class PaginationTests
{
    // ----- PageInfo arithmetic -----

    [Theory]
    [InlineData(1, 100, 10_000, 1, 100, 1, 100)]       // first page
    [InlineData(2, 100, 10_000, 2, 100, 101, 200)]     // second page
    [InlineData(100, 100, 10_000, 100, 100, 9_901, 10_000)] // last page, full
    [InlineData(3, 100, 250, 3, 3, 201, 250)]          // last page, partial
    [InlineData(1, 100, 100, 1, 1, 1, 100)]            // exactly one page
    public void Create_ComputesPageBoundaries(int requested, int pageSize, int total,
        int expectedPage, int expectedPages, int expectedFirst, int expectedLast)
    {
        var paging = PageInfo.Create(requested, pageSize, total);

        Assert.Equal(expectedPage, paging.Page);
        Assert.Equal(expectedPages, paging.TotalPages);
        Assert.Equal(expectedFirst, paging.FirstItem);
        Assert.Equal(expectedLast, paging.LastItem);
    }

    [Theory]
    [InlineData(0, 1)]
    [InlineData(-5, 1)]
    [InlineData(int.MinValue, 1)]
    [InlineData(999, 3)]
    [InlineData(int.MaxValue, 3)]
    public void InvalidPageNumber_IsClampedToValidPage(int requested, int expected)
    {
        Assert.Equal(expected, PageInfo.Create(requested, 100, 250).Page);
    }

    [Fact]
    public void EmptyList_HasOneEmptyPage()
    {
        var paging = PageInfo.Create(5, 100, 0);

        Assert.Equal(1, paging.Page);
        Assert.Equal(1, paging.TotalPages);
        Assert.Equal(0, paging.FirstItem);
        Assert.Equal(0, paging.LastItem);
        Assert.False(paging.HasPrevious);
        Assert.False(paging.HasNext);
    }

    [Fact]
    public void PreviousAndNext_AreAvailableOnlyInsideTheRange()
    {
        Assert.False(PageInfo.Create(1, 100, 250).HasPrevious);
        Assert.True(PageInfo.Create(1, 100, 250).HasNext);
        Assert.True(PageInfo.Create(3, 100, 250).HasPrevious);
        Assert.False(PageInfo.Create(3, 100, 250).HasNext);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void InvalidPageSize_Throws(int pageSize)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => PageInfo.Create(1, pageSize, 10));
    }

    [Fact]
    public void Slice_ReturnsOnlyTheCurrentPage()
    {
        var items = Enumerable.Range(1, 250).ToList();

        Assert.Equal(Enumerable.Range(201, 50), PageInfo.Create(3, 100, items.Count).Slice(items));
    }

    // ----- ImportDetailsViewModel -----

    private static AnalysisRun CreateRun(int componentCount)
    {
        var run = new AnalysisRun { Id = 7 };
        run.Components.Add(new Component { Name = "app", IsRoot = true });
        for (var i = 0; i < componentCount; i++)
        {
            run.Components.Add(new Component
            {
                Name = $"pkg-{i:D5}",
                // Every 10th component has vulnerabilities, the rest are not checked.
                VulnerabilityCheckStatus = i % 10 == 0 ? VulnerabilityCheckStatus.VulnerabilitiesFound : VulnerabilityCheckStatus.NotChecked
            });
        }
        return run;
    }

    [Fact]
    public void DetailsViewModel_ShowsOnePageButSummaryCountsAllComponents()
    {
        var model = ImportDetailsViewModel.Create(CreateRun(250), requestedPage: 2);

        Assert.Equal(250, model.ComponentCount);
        Assert.Equal(100, model.PageComponents.Count);
        Assert.Equal("pkg-00100", model.PageComponents[0].Name);
        Assert.DoesNotContain(model.PageComponents, c => c.IsRoot);
        Assert.Equal("app", model.Root!.Name);

        // The summary is independent of the page: 25 of 250 components have vulnerabilities.
        Assert.Equal(250, model.Scan.ComponentCount);
        Assert.Equal(25, model.Scan.VulnerabilitiesFound);
        Assert.Equal(225, model.Scan.NotChecked);
    }

    [Fact]
    public void DetailsViewModel_WithFewComponents_HasSinglePage()
    {
        var model = ImportDetailsViewModel.Create(CreateRun(6), requestedPage: 1);

        Assert.Equal(1, model.Paging.TotalPages);
        Assert.Equal(6, model.PageComponents.Count);
    }

    [Fact]
    public void DetailsViewModel_WithoutComponents_HasNoRowsAndNoError()
    {
        var run = new AnalysisRun();
        var model = ImportDetailsViewModel.Create(run, requestedPage: 3);

        Assert.Null(model.Root);
        Assert.Equal(0, model.ComponentCount);
        Assert.Empty(model.PageComponents);
        Assert.Equal(1, model.Paging.Page);
    }
}
