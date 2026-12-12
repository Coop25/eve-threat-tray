using LocalThreat.Core;

namespace LocalThreat.App;

/// <summary>Finds logged-in capsuleers from EVE's window titles ("EVE - Name").</summary>
internal sealed class EveWindows : IEveClients
{
    private const string TitlePrefix = "EVE - ";
    private const string ClientFile = "exefile.exe";

    private readonly Dictionary<(nint Hwnd, uint Pid), DateTime> _started = [];
    private readonly Dictionary<string, long> _lastFront = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Call every few seconds too, so it knows which client was last in front.</summary>
    public IReadOnlyList<EveClient> Snapshot()
    {
        var front = Native.GetForegroundWindow();
        var found = new List<EveClient>();
        var seen = new HashSet<(nint, uint)>();
        Native.EnumWindows((hwnd, _) =>
        {
            var title = Native.WindowTitle(hwnd);
            if (!title.StartsWith(TitlePrefix, StringComparison.Ordinal)) return true;
            var name = title[TitlePrefix.Length..].Trim();
            Native.GetWindowThreadProcessId(hwnd, out var pid);
            if (name.Length == 0 || ClientStart((hwnd, pid)) is not { } started) return true;
            seen.Add((hwnd, pid));
            found.Add(new EveClient(name, started));
            if (hwnd == front) _lastFront[name] = Environment.TickCount64;
            return true;
        }, 0);
        foreach (var gone in _started.Keys.Where(k => !seen.Contains(k)).ToList()) _started.Remove(gone);
        return [.. found.DistinctBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
            .OrderByDescending(c => _lastFront.GetValueOrDefault(c.Name, long.MinValue))
            .ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>When that EVE client started, or null when the window is another program's.</summary>
    private DateTime? ClientStart((nint, uint Pid) window)
    {
        if (_started.TryGetValue(window, out var known)) return known;
        if (Native.ProcessInfo(window.Pid) is not { } info || !info.File.Equals(ClientFile, StringComparison.OrdinalIgnoreCase)) return null;
        return _started[window] = info.StartedUtc;
    }
}
