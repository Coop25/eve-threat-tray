using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace LocalThreat.Core;

/// <summary>A "Channel changed to Local" line. EVE stamps it in UTC, to the second.</summary>
public sealed record SystemChange(string System, DateTime Utc);

public interface ISystemSource
{
    /// <summary>Where the capsuleer is, or null when the logs do not say.</summary>
    SystemChange? Current(string character, DateTime clientStartUtc);
}

/// <summary>Reads each capsuleer's current system from EVE's Local chat logs.</summary>
public sealed partial class ChatLogs(string folder) : ISystemSource
{
    private const int HeaderBytes = 4096;

    [GeneratedRegex(@"\ALocal_(\d{8}_\d{6})(?:_\d+)?\.txt\z", RegexOptions.IgnoreCase)]
    private static partial Regex FileName();

    [GeneratedRegex(@"^\s*Listener:\s*(.+?)\s*$", RegexOptions.Multiline)]
    private static partial Regex ListenerLine();

    // "EVE System >" must follow the timestamp directly: a capsuleer typing the
    // same words has their own name there.
    [GeneratedRegex(@"\A\[ (\d{4}\.\d\d\.\d\d \d\d:\d\d:\d\d) \] EVE System > Channel changed to Local : (.+?)\s*\z")]
    private static partial Regex ChangeLine();

    private sealed class LogFile
    {
        public string? Listener;
        public long Offset;
        public SystemChange? Last;
    }

    private readonly Dictionary<string, LogFile> _files = new(StringComparer.OrdinalIgnoreCase);

    public string Folder => folder;
    public bool Found => Directory.Exists(folder);

    public SystemChange? Current(string character, DateTime clientStartUtc)
    {
        lock (_files)
        {
            try
            {
                foreach (var path in Candidates(clientStartUtc))
                {
                    var file = _files.TryGetValue(path, out var known) ? known : _files[path] = new LogFile();
                    try
                    {
                        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                            FileShare.ReadWrite | FileShare.Delete);
                        file.Listener ??= ReadListener(stream);
                        if (!string.Equals(file.Listener, character, StringComparison.OrdinalIgnoreCase)) continue;
                        ReadNew(stream, file);
                        return file.Last;
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                    {
                        // This could be the live log: an older one might name the wrong system.
                        if (file.Listener is null || string.Equals(file.Listener, character, StringComparison.OrdinalIgnoreCase))
                            return null;
                    }
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
            }
            return null;
        }
    }

    /// <summary>Logs started since the client did, newest first.</summary>
    private IEnumerable<string> Candidates(DateTime sinceUtc)
    {
        if (!Directory.Exists(folder)) return [];
        var found = new List<(DateTime At, string Path)>();
        foreach (var path in Directory.EnumerateFiles(folder, "Local_*.txt"))
        {
            var m = FileName().Match(Path.GetFileName(path));
            if (m.Success && DateTime.TryParseExact(m.Groups[1].Value, "yyyyMMdd_HHmmss", CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var at) && at >= sinceUtc)
                found.Add((at, path));
        }
        return found.OrderByDescending(f => f.At).Select(f => f.Path);
    }

    private static string? ReadListener(FileStream stream)
    {
        var buffer = new byte[HeaderBytes];
        stream.Position = 0;
        var n = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
        var m = ListenerLine().Match(Encoding.Unicode.GetString(buffer, 0, n & ~1).Replace("\ufeff", ""));
        return m.Success ? m.Groups[1].Value : null;
    }

    /// <summary>Reads complete lines added since last time; a half-written one waits.</summary>
    private static void ReadNew(FileStream stream, LogFile file)
    {
        if (stream.Length < file.Offset) { file.Offset = 0; file.Last = null; }
        stream.Position = file.Offset;
        var buffer = new byte[(int)Math.Min(stream.Length - file.Offset, 64 * 1024 * 1024)];
        var n = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
        var text = Encoding.Unicode.GetString(buffer, 0, n & ~1);
        var end = text.LastIndexOf('\n') + 1;
        if (end == 0) return;
        file.Offset += end * 2L;
        foreach (var raw in text[..end].Split('\n'))
        {
            var m = ChangeLine().Match(raw.Trim('\ufeff', '\r'));
            if (m.Success && DateTime.TryParseExact(m.Groups[1].Value, "yyyy.MM.dd HH:mm:ss", CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var at))
                file.Last = new SystemChange(m.Groups[2].Value, at);
        }
    }
}
