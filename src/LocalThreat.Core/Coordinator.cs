using System.Security.Cryptography;
using System.Text;

namespace LocalThreat.Core;

public sealed record EveClient(string Name, DateTime StartedUtc);

public interface IEveClients
{
    /// <summary>Logged-in capsuleers, the one last in front first.</summary>
    IReadOnlyList<EveClient> Snapshot();
}

public sealed record RecentScan(DateTimeOffset At, int Names, string? System, string? Character, string? Error);

/// <summary>
/// Decides what is sent, with which capsuleer and system, and what the user is
/// told. Use from one thread (the UI's).
/// </summary>
public sealed class Coordinator
{
    private const int MaxRecent = 5;
    private static readonly TimeSpan DedupFor = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan CorrectFor = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan CorrectEvery = TimeSpan.FromMilliseconds(500);
    private static readonly TimeSpan ReopenAfter = TimeSpan.FromMinutes(10);

    private readonly AppConfig _config;
    private readonly IEveClients _clients;
    private readonly Func<ISystemSource> _systems;
    private readonly TimeProvider _time;
    private readonly SendQueue _queue;
    private readonly List<RecentScan> _recent = [];
    private readonly Dictionary<string, DateTimeOffset> _sent = [];
    private DateTimeOffset? _openedAt;
    private readonly Dictionary<string, object> _watched = new(StringComparer.OrdinalIgnoreCase); // capsuleer -> their newest copy

    public Coordinator(AppConfig config, IEveClients clients, Func<ISystemSource> systems, IScanSender sender, TimeProvider time)
    {
        (_config, _clients, _systems, _time) = (config, clients, systems, time);
        _queue = new SendQueue(sender, time);
        _queue.Finished += OnFinished;
        _queue.Replaced += r => _sent.Remove(Key(r));
    }

    public IReadOnlyList<RecentScan> Recent => _recent;
    /// <summary>The last send failed to reach the server.</summary>
    public bool Unreachable { get; private set; }

    /// <summary>State shown in the window changed.</summary>
    public event Action? Changed;
    /// <summary>The config changed and should be saved.</summary>
    public event Action? ConfigChanged;
    public event Action<string>? Notify;
    public event Action<Uri>? OpenPage;
    /// <summary>This text reached the server.</summary>
    public event Action<string>? Sent;

    public void Connect(Connection connection)
    {
        _config.Connection = connection;
        Reset();
    }

    public void Disconnect()
    {
        _config.Connection = null;
        Reset();
    }

    private void Reset()
    {
        _config.Paused = null;
        Unreachable = false;
        _openedAt = null;
        _watched.Clear();
        _sent.Clear();
        _queue.Clear();
        ConfigChanged?.Invoke();
        Changed?.Invoke();
    }

    /// <summary>The clipboard changed.</summary>
    public void OnCopy(string? text)
    {
        if (!_config.AutoSend || _config.Connection is null || _config.Paused is not null) return;
        if (LocalList.Parse(text) is not { Count: >= 2 } names) return;
        var clients = _clients.Snapshot();
        if (LocalList.Pick(names, clients.Select(c => c.Name)) is not { } name) return;
        Send(text!, names.Count, clients.First(c => c.Name == name), dedup: true);
    }

    /// <summary>The send hotkey was pressed.</summary>
    public void OnHotkey(string? text)
    {
        if (!_config.HotkeySend) return;
        if (_config.Connection is null) { Notify?.Invoke("Not connected. Open Local Threat to connect."); return; }
        if (_config.Paused is { } why) { Notify?.Invoke($"Paused: {why}. Open Local Threat to reconnect."); return; }
        if (string.IsNullOrWhiteSpace(text)) { Notify?.Invoke("The clipboard has no text to send."); return; }
        if (LocalList.Parse(text) is not { } names) { Notify?.Invoke("The clipboard is not a list of names, so nothing was sent."); return; }
        var clients = _clients.Snapshot();
        var name = LocalList.Pick(names, clients.Select(c => c.Name));
        Send(text, names.Count, clients.FirstOrDefault(c => c.Name == name) ?? clients.FirstOrDefault(), dedup: false);
    }

    private void Send(string text, int names, EveClient? client, bool dedup)
    {
        var at = _time.GetUtcNow();
        var system = client is null ? null : _systems().Current(client.Name, client.StartedUtc)?.System;
        var request = new ScanRequest(text, names, system, client?.Name);
        foreach (var old in _sent.Where(s => at - s.Value >= DedupFor).Select(s => s.Key).ToList()) _sent.Remove(old);
        if (!dedup || !_sent.ContainsKey(Key(request))) Enqueue(request, at);
        // A repeat is watched too: the same list copied right after a jump only
        // looks like a repeat until the log catches up.
        if (client is not null) _ = CorrectAsync(request, client, at);
    }

    private void Enqueue(ScanRequest request, DateTimeOffset at)
    {
        _sent[Key(request)] = at;
        _queue.Enqueue(_config.Connection!, request);
    }

    /// <summary>
    /// EVE can log a jump late. If a system line turns up that is older than the
    /// copy, the list went out with the old system: send it again. Log times are
    /// whole seconds, so a jump in the same second as the copy does not count.
    /// </summary>
    private async Task CorrectAsync(ScanRequest sent, EveClient client, DateTimeOffset copied)
    {
        var watch = _watched[client.Name] = new object();
        var copiedSecond = copied.UtcDateTime.AddTicks(-(copied.UtcTicks % TimeSpan.TicksPerSecond));
        while (_time.GetUtcNow() - copied < CorrectFor)
        {
            await Task.Delay(CorrectEvery, _time);
            if (_watched.GetValueOrDefault(client.Name) != watch || _config.Connection is null || _config.Paused is not null) return;
            if (_systems().Current(client.Name, client.StartedUtc) is not { } now || now.System == sent.System) continue;
            var corrected = sent with { System = now.System };
            if (now.Utc < copiedSecond && !_sent.ContainsKey(Key(corrected))) Enqueue(corrected, copied);
            return;
        }
    }

    private void OnFinished(Connection connection, ScanRequest request, SendResult result)
    {
        if (!ReferenceEquals(connection, _config.Connection)) return; // disconnected or reconnected meanwhile
        var now = _time.GetUtcNow();
        _recent.Insert(0, new RecentScan(now, request.Names, request.System, request.Character, result.Ok ? null : result.Message));
        if (_recent.Count > MaxRecent) _recent.RemoveAt(MaxRecent);
        if (result.Ok) Sent?.Invoke(request.Text);
        else _sent.Remove(Key(request));

        var wasUnreachable = Unreachable;
        Unreachable = result.Status == SendStatus.Unreachable;
        switch (result.Status)
        {
            case SendStatus.Delivered:
                _openedAt = null;
                break;
            case SendStatus.NoPageOpen when _config.OpenPage && result.Url is not null
                    && (_openedAt is not { } opened || now - opened >= ReopenAfter):
                _openedAt = now;
                OpenPage?.Invoke(result.Url);
                break;
            case SendStatus.Unauthorized or SendStatus.Forbidden:
                _config.Paused = result.Message;
                _queue.Clear();
                ConfigChanged?.Invoke();
                Notify?.Invoke($"{result.Message}. Sending is paused until you reconnect.");
                break;
            case SendStatus.Rejected or SendStatus.Busy:
                Notify?.Invoke(result.Message);
                break;
            case SendStatus.Unreachable when !wasUnreachable:
                Notify?.Invoke(result.Message);
                break;
        }
        if (result.Ok && _config.NotifyEverySend)
            Notify?.Invoke($"Sent: {request.System ?? "unknown system"}, {request.Names} names");
        Changed?.Invoke();
    }

    /// <summary>Identifies a scan without keeping the copied text.</summary>
    private static string Key(ScanRequest r) =>
        $"{r.Character}\n{r.System}\n{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(r.Text)))}";
}
