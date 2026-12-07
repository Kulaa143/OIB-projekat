namespace DependencySecurityAnalyzer.Web.Services.Risk;

/// <summary>Result of calculating a CVSS base score from a vector string.</summary>
/// <param name="Score">Base score 0.0–10.0, or null when it could not be calculated.</param>
/// <param name="Version">"3.1", "3.0", "2.0" or "4.0"; null when the version is not recognised.</param>
/// <param name="Problem">Short Serbian explanation when Score is null (shown in the UI); null on success.</param>
public sealed record CvssResult(double? Score, string? Version, string? Problem)
{
    public bool HasScore => Score is not null;
}

/// <summary>
/// Calculates the CVSS BASE score from a CVSS vector, using the official formulas published by FIRST:
///   * CVSS v3.1 specification, section 7 (https://www.first.org/cvss/v3.1/specification-document)
///   * CVSS v3.0 specification, section 8 (https://www.first.org/cvss/v3.0/specification-document)
///   * CVSS v2 guide, section 3.2.1 (https://www.first.org/cvss/v2/guide)
///
/// Why: OSV gives only the vector (e.g. "CVSS:3.1/AV:N/AC:L/..."), not a number. The vector fully
/// determines the base score, so calculating it is not guessing. Anything we cannot calculate exactly
/// (CVSS v4, which has no simple formula; a broken vector) returns Score = null — never an estimate.
///
/// Only BASE metrics are used. Temporal/environmental metrics in a vector are accepted but ignored,
/// because their values describe a specific environment we do not know.
/// Pure and stateless: no I/O, safe to use as a singleton or as a static helper.
/// </summary>
public static class CvssCalculator
{
    private static readonly string[] V3BaseMetrics = { "AV", "AC", "PR", "UI", "S", "C", "I", "A" };
    private static readonly HashSet<string> V3OptionalMetrics = new(StringComparer.Ordinal)
    {
        "E", "RL", "RC", "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"
    };

    private static readonly string[] V2BaseMetrics = { "AV", "AC", "Au", "C", "I", "A" };
    private static readonly HashSet<string> V2OptionalMetrics = new(StringComparer.Ordinal)
    {
        "E", "RL", "RC", "CDP", "TD", "CR", "IR", "AR"
    };

    public static CvssResult Calculate(string? vector)
    {
        if (string.IsNullOrWhiteSpace(vector))
        {
            return new CvssResult(null, null, "CVSS vektor nije dostupan.");
        }

        var text = vector.Trim();
        if (text.StartsWith("CVSS:3.1/", StringComparison.Ordinal))
        {
            return CalculateV3(text["CVSS:3.1/".Length..], "3.1");
        }
        if (text.StartsWith("CVSS:3.0/", StringComparison.Ordinal))
        {
            return CalculateV3(text["CVSS:3.0/".Length..], "3.0");
        }
        if (text.StartsWith("CVSS:4.0/", StringComparison.Ordinal))
        {
            return new CvssResult(null, "4.0", "CVSS v4 skor se ne računa u ovoj aplikaciji (nema jednostavne zvanične formule).");
        }
        if (text.StartsWith("CVSS:", StringComparison.Ordinal))
        {
            return new CvssResult(null, null, "Nepodržana verzija CVSS vektora.");
        }

        // CVSS v2 vectors have no "CVSS:" prefix; NVD sometimes wraps them in parentheses.
        if (text.StartsWith('(') && text.EndsWith(')'))
        {
            text = text[1..^1];
        }
        return CalculateV2(text);
    }

    // ---------------------------------------------------------------- CVSS v3.0 / v3.1

    private static CvssResult CalculateV3(string metricsText, string version)
    {
        var metrics = ParseMetrics(metricsText, V3BaseMetrics, V3OptionalMetrics);
        if (metrics is null)
        {
            return Invalid(version);
        }

        var scopeChanged = metrics["S"] switch { "U" => false, "C" => true, _ => (bool?)null };
        double? av = metrics["AV"] switch { "N" => 0.85, "A" => 0.62, "L" => 0.55, "P" => 0.2, _ => null };
        double? ac = metrics["AC"] switch { "L" => 0.77, "H" => 0.44, _ => null };
        double? pr = metrics["PR"] switch
        {
            "N" => 0.85,
            "L" => scopeChanged == true ? 0.68 : 0.62,
            "H" => scopeChanged == true ? 0.50 : 0.27,
            _ => null
        };
        double? ui = metrics["UI"] switch { "N" => 0.85, "R" => 0.62, _ => null };
        var c = V3Cia(metrics["C"]);
        var i = V3Cia(metrics["I"]);
        var a = V3Cia(metrics["A"]);

        if (scopeChanged is null || av is null || ac is null || pr is null || ui is null || c is null || i is null || a is null)
        {
            return Invalid(version);
        }

        var iss = 1 - (1 - c.Value) * (1 - i.Value) * (1 - a.Value);
        var impact = scopeChanged.Value
            ? 7.52 * (iss - 0.029) - 3.25 * Math.Pow(iss - 0.02, 15)
            : 6.42 * iss;
        var exploitability = 8.22 * av.Value * ac.Value * pr.Value * ui.Value;

        double score;
        if (impact <= 0)
        {
            score = 0.0;
        }
        else
        {
            var raw = scopeChanged.Value
                ? Math.Min(1.08 * (impact + exploitability), 10)
                : Math.Min(impact + exploitability, 10);
            score = version == "3.1" ? RoundUpV31(raw) : RoundUpV30(raw);
        }

        return new CvssResult(score, version, null);
    }

    private static double? V3Cia(string value) => value switch { "H" => 0.56, "L" => 0.22, "N" => 0.0, _ => null };

    /// <summary>
    /// CVSS v3.1 "Roundup" (Appendix A of the v3.1 specification): the smallest number with one decimal
    /// that is >= input, computed with integers so floating-point noise (e.g. 4.000000000001) does not
    /// turn 4.0 into 4.1.
    /// </summary>
    public static double RoundUpV31(double input)
    {
        var intInput = (long)Math.Round(input * 100000);
        return intInput % 10000 == 0
            ? intInput / 100000.0
            : (Math.Floor(intInput / 10000.0) + 1) / 10.0;
    }

    /// <summary>CVSS v3.0 "Round up": ceil(input * 10) / 10, exactly as the v3.0 specification defines it.</summary>
    public static double RoundUpV30(double input) => Math.Ceiling(input * 10) / 10.0;

    // ---------------------------------------------------------------- CVSS v2

    private static CvssResult CalculateV2(string metricsText)
    {
        var metrics = ParseMetrics(metricsText, V2BaseMetrics, V2OptionalMetrics);
        if (metrics is null)
        {
            return new CvssResult(null, null, "CVSS vektor nije ispravan ili verzija nije prepoznata.");
        }

        double? av = metrics["AV"] switch { "L" => 0.395, "A" => 0.646, "N" => 1.0, _ => null };
        double? ac = metrics["AC"] switch { "H" => 0.35, "M" => 0.61, "L" => 0.71, _ => null };
        double? au = metrics["Au"] switch { "M" => 0.45, "S" => 0.56, "N" => 0.704, _ => null };
        var c = V2Cia(metrics["C"]);
        var i = V2Cia(metrics["I"]);
        var a = V2Cia(metrics["A"]);

        if (av is null || ac is null || au is null || c is null || i is null || a is null)
        {
            return Invalid("2.0");
        }

        var impact = 10.41 * (1 - (1 - c.Value) * (1 - i.Value) * (1 - a.Value));
        var exploitability = 20 * av.Value * ac.Value * au.Value;
        var f = impact == 0 ? 0 : 1.176;
        var raw = (0.6 * impact + 0.4 * exploitability - 1.5) * f;

        // v2 rounds to one decimal ("round_to_1_decimal"), done the same way as the NVD v2 calculator:
        // round(raw * 10) / 10 with halves rounded up.
        var score = Math.Round(raw * 10, MidpointRounding.AwayFromZero) / 10.0;
        return new CvssResult(Math.Clamp(score, 0.0, 10.0), "2.0", null);
    }

    private static double? V2Cia(string value) => value switch { "N" => 0.0, "P" => 0.275, "C" => 0.660, _ => null };

    // ---------------------------------------------------------------- shared

    /// <summary>
    /// Splits "AV:N/AC:L/..." into a dictionary. Returns null when the vector is malformed:
    /// an empty part, a part without ':', an unknown metric, a repeated metric or a missing base metric.
    /// </summary>
    private static Dictionary<string, string>? ParseMetrics(string text, string[] baseMetrics, HashSet<string> optionalMetrics)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var part in text.Split('/'))
        {
            var colon = part.IndexOf(':');
            if (colon <= 0 || colon == part.Length - 1)
            {
                return null;
            }

            var key = part[..colon];
            var value = part[(colon + 1)..];
            if (!baseMetrics.Contains(key) && !optionalMetrics.Contains(key))
            {
                return null;
            }
            if (!result.TryAdd(key, value))
            {
                return null; // the specification forbids repeating a metric
            }
        }

        return baseMetrics.All(result.ContainsKey) ? result : null;
    }

    private static CvssResult Invalid(string version) =>
        new(null, version, $"CVSS v{version} vektor nije ispravan; skor nije izračunat.");
}
