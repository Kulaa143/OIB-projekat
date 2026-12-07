namespace DependencySecurityAnalyzer.Tests;

/// <summary>
/// A test clock: it shows a fixed time and moves only when the test calls Advance.
/// Services that take a TimeProvider use it instead of the real system clock, so tests
/// never have to wait (Task.Delay) to get a later timestamp.
/// </summary>
public sealed class TestClock : TimeProvider
{
    private DateTimeOffset _now;

    public TestClock(DateTimeOffset start) => _now = start;

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan by) => _now = _now.Add(by);
}
