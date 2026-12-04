namespace DependencySecurityAnalyzer.Web.Models;

/// <summary>
/// A directed edge in the dependency graph: Parent depends on Child.
/// Example: "my-app" (parent) depends on "express" (child).
/// </summary>
public class Dependency
{
    public int Id { get; set; }

    public int ParentComponentId { get; set; }
    public Component? ParentComponent { get; set; }

    public int ChildComponentId { get; set; }
    public Component? ChildComponent { get; set; }
}
