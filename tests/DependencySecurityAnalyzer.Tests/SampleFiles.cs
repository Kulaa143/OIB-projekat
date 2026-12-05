using System.Text;

namespace DependencySecurityAnalyzer.Tests;

/// <summary>Helpers to read the sample SBOM files copied from the Samples folder.</summary>
public static class SampleFiles
{
    public static string PathOf(string fileName) =>
        Path.Combine(AppContext.BaseDirectory, "Samples", fileName);

    public static Stream Open(string fileName) => File.OpenRead(PathOf(fileName));

    public static long LengthOf(string fileName) => new FileInfo(PathOf(fileName)).Length;

    /// <summary>Wraps an inline JSON string as a stream (for small, focused test cases).</summary>
    public static Stream FromString(string json) => new MemoryStream(Encoding.UTF8.GetBytes(json));
}
