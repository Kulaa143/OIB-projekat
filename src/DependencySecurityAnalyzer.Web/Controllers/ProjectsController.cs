using DependencySecurityAnalyzer.Web.Services;
using Microsoft.AspNetCore.Mvc;

namespace DependencySecurityAnalyzer.Web.Controllers;

/// <summary>Lists projects. Projects are created automatically by the SBOM import.</summary>
public class ProjectsController : Controller
{
    private readonly IProjectService _projectService;

    public ProjectsController(IProjectService projectService)
    {
        _projectService = projectService;
    }

    public async Task<IActionResult> Index(CancellationToken cancellationToken)
    {
        var projects = await _projectService.GetProjectsAsync(cancellationToken);
        return View(projects);
    }
}
