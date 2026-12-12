using System.Text;
using System.Text.RegularExpressions;

namespace LocalThreat.Core;

/// <summary>Decides whether copied text is a list of capsuleer names.</summary>
public static partial class LocalList
{
    // The server's defaults (docs/desktop-api.md in eve-threat-server).
    public const int MaxLines = 5000;
    public const int MaxBytes = 256 * 1024;

    // The server's own rule, so both sides agree on what a name is.
    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9 '\-.]{1,35}\z")]
    private static partial Regex NameRule();

    /// <summary>The names, or null when any line is not a name or the text is too large.</summary>
    public static IReadOnlyList<string>? Parse(string? text)
    {
        if (string.IsNullOrEmpty(text) || text.Length > MaxBytes || Encoding.UTF8.GetByteCount(text) > MaxBytes)
            return null;
        var lines = text.ReplaceLineEndings("\n").Split('\n');
        if (lines.Length > MaxLines + 1 || (lines.Length == MaxLines + 1 && lines[^1].Length > 0))
            return null;
        var names = new List<string>(lines.Length);
        foreach (var raw in lines)
        {
            var line = raw.Trim(' ', '\t', '\u00a0');
            if (line.Length == 0) continue;
            if (!NameRule().IsMatch(line)) return null;
            names.Add(line);
        }
        return names.Count > 0 ? names : null;
    }

    /// <summary>The logged-in capsuleer found in the list; the one last in front wins.</summary>
    public static string? Pick(IReadOnlyList<string> names, IEnumerable<string> loggedInRecentFirst)
    {
        var set = new HashSet<string>(names, StringComparer.OrdinalIgnoreCase);
        return loggedInRecentFirst.FirstOrDefault(set.Contains);
    }
}
