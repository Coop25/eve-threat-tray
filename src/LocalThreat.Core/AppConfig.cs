using System.Text.Json;

namespace LocalThreat.Core;

public interface ISecretProtector
{
    byte[] Protect(byte[] plain);
    byte[] Unprotect(byte[] secret);
}

public sealed class AppConfig
{
    public Connection? Connection { get; set; }
    /// <summary>Why sending is paused, or null. Cleared by reconnecting.</summary>
    public string? Paused { get; set; }
    public bool AutoSend { get; set; } = true;
    public bool HotkeySend { get; set; } = true;
    public string Hotkey { get; set; } = "Ctrl+Alt+L";
    public bool CloseToTray { get; set; } = true;
    public bool OpenPage { get; set; } = true;
    public bool NotifyEverySend { get; set; }
    /// <summary>Empty the clipboard once its list was sent.</summary>
    public bool ClearClipboard { get; set; }
    /// <summary>Chosen chat log folder; null means EVE's default.</summary>
    public string? ChatLogFolder { get; set; }
}

/// <summary>Loads and saves config.json, with the token encrypted.</summary>
public sealed class ConfigStore(string dir, ISecretProtector protector)
{
    private sealed record Stored(string? Endpoint, string? Token, string? Paused, bool? AutoSend, bool? HotkeySend,
        string? Hotkey, bool? CloseToTray, bool? OpenPage, bool? NotifyEverySend, bool? ClearClipboard, string? ChatLogFolder);

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        WriteIndented = true,
    };

    private string FilePath => Path.Combine(dir, "config.json");

    /// <summary>Anything unreadable falls back to its default instead of failing.</summary>
    public AppConfig Load()
    {
        var c = new AppConfig();
        Stored? s;
        try { s = JsonSerializer.Deserialize<Stored>(ReadFile(), Json); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { return c; }
        if (s is null) return c;
        c.AutoSend = s.AutoSend ?? c.AutoSend;
        c.HotkeySend = s.HotkeySend ?? c.HotkeySend;
        c.Hotkey = s.Hotkey ?? c.Hotkey;
        c.CloseToTray = s.CloseToTray ?? c.CloseToTray;
        c.OpenPage = s.OpenPage ?? c.OpenPage;
        c.NotifyEverySend = s.NotifyEverySend ?? c.NotifyEverySend;
        c.ClearClipboard = s.ClearClipboard ?? c.ClearClipboard;
        c.ChatLogFolder = s.ChatLogFolder;
        if (s.Token is null) return c;
        try
        {
            var token = System.Text.Encoding.UTF8.GetString(protector.Unprotect(Convert.FromBase64String(s.Token)));
            if (Connection.TryCreate(s.Endpoint, token, out var connection))
            {
                c.Connection = connection;
                c.Paused = s.Paused;
            }
        }
        catch (Exception e) when (e is FormatException or System.Security.Cryptography.CryptographicException)
        {
            // Encrypted by another Windows user or PC: connect again.
        }
        return c;
    }

    /// <summary>Waits out a short lock (antivirus, backup), so the token is not lost to it.</summary>
    private string ReadFile()
    {
        for (var attempt = 1; ; attempt++)
        {
            try { return File.ReadAllText(FilePath); }
            catch (IOException e) when (e is not (FileNotFoundException or DirectoryNotFoundException) && attempt < 20) { Thread.Sleep(100); }
        }
    }

    public void Save(AppConfig c)
    {
        Directory.CreateDirectory(dir);
        var token = c.Connection is null ? null
            : Convert.ToBase64String(protector.Protect(System.Text.Encoding.UTF8.GetBytes(c.Connection.Token)));
        var s = new Stored(c.Connection?.Endpoint.AbsoluteUri, token, c.Paused, c.AutoSend, c.HotkeySend, c.Hotkey,
            c.CloseToTray, c.OpenPage, c.NotifyEverySend, c.ClearClipboard, c.ChatLogFolder);
        var tmp = FilePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(s, Json));
        File.Move(tmp, FilePath, overwrite: true);
    }
}
