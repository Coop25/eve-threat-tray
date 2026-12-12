using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Threading;
using LocalThreat.Core;

namespace LocalThreat.App;

/// <summary>Wires the window, tray, clipboard and hotkey to the coordinator.</summary>
public partial class App : Application
{
    private static readonly TimeSpan PollEvery = TimeSpan.FromSeconds(2);

    private Mutex? _single;
    private EventWaitHandle? _showSignal;
    private ConfigStore _store = null!;
    private AppLog _log = null!;
    private MessageWindow? _messages;
    private Tray? _tray;
    private MainWindow? _window;
    private RecentScan? _logged;

    internal static string Version { get; } =
        typeof(App).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0";

    internal AppConfig Config { get; private set; } = null!;
    internal Coordinator Coordinator { get; private set; } = null!;
    internal EveWindows Eve { get; } = new();
    internal ChatLogs ChatLogs { get; private set; } = null!;
    internal string DataDir { get; private set; } = "";
    /// <summary>Windows refused the hotkey, usually because another program has it.</summary>
    internal bool HotkeyUnavailable { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // --data <dir> runs a separate copy with its own settings, for testing.
        var data = Array.IndexOf(e.Args, "--data");
        var normal = data < 0 || data + 1 >= e.Args.Length;
        DataDir = normal
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "eve-threat-tray")
            : Path.GetFullPath(e.Args[data + 1]);

        var id = "eve-threat-tray-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(DataDir.ToUpperInvariant())))[..16];
        _showSignal = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\" + id + "-show");
        _single = new Mutex(true, @"Local\" + id, out var first);
        if (!first)
        {
            Native.AllowSetForegroundWindow(Native.AnyProcess);
            _showSignal.Set(); // the running one comes to the front
            Shutdown();
            return;
        }

        _log = new AppLog(DataDir);
        DispatcherUnhandledException += (_, x) =>
        {
            _log.Write("error: " + x.Exception);
            x.Handled = true;
        };
        _store = new ConfigStore(DataDir, new Dpapi());
        Config = _store.Load();
        ChatLogs = new ChatLogs(Config.ChatLogFolder ?? DefaultChatLogFolder);
        Coordinator = new Coordinator(Config, Eve, () => ChatLogs, new ScanSender(Version), TimeProvider.System);

        _messages = new MessageWindow();
        _messages.ClipboardChanged += async () =>
        {
            // Not even read unless it could be sent.
            if (Config.AutoSend && Config.Connection is not null && Config.Paused is null)
                Coordinator.OnCopy(await ReadClipboardAsync());
        };
        _messages.HotkeyPressed += async () => Coordinator.OnHotkey(await ReadClipboardAsync());

        _tray = new Tray();
        _tray.Open += ShowWindow;
        _tray.OpenPage += OpenScanPage;
        _tray.AutoSend += SetAutoSend;
        _tray.HotkeySend += SetHotkeySend;
        _tray.Quit += Shutdown;

        Coordinator.Notify += m =>
        {
            _log.Write("notice: " + m);
            _tray.Notify(m);
        };
        Coordinator.Sent += async text =>
        {
            if (Config.ClearClipboard) await ClipboardText.ClearIfAsync(text);
        };
        Coordinator.OpenPage += u => Shell.Open(u.AbsoluteUri);
        Coordinator.ConfigChanged += Save;
        Coordinator.Changed += () =>
        {
            if (Coordinator.Recent.FirstOrDefault() is { } r && !ReferenceEquals(r, _logged))
                _log.Write($"scan: {r.Names} names, {r.System ?? "no system"}, {r.Error ?? "ok"}");
            _logged = Coordinator.Recent.FirstOrDefault();
            Refresh();
        };

        _window = new MainWindow(this);
        if (!ApplyHotkey()) _tray.Notify($"{Config.Hotkey} is used by another program. Pick other keys in Settings.");
        if (normal) RunAtLogon.Refresh();
        Refresh();
        _log.Write("started " + Version);

        var poll = new DispatcherTimer { Interval = PollEvery };
        poll.Tick += (_, _) =>
        {
            Eve.Snapshot(); // always: it tracks which client was last in front
            if (_window.IsVisible) _window.Render();
        };
        poll.Start();
        ThreadPool.RegisterWaitForSingleObject(_showSignal, (_, _) => Dispatcher.BeginInvoke(ShowWindow), null, Timeout.Infinite, false);

        if (!e.Args.Contains("--hidden")) ShowWindow();
    }

    private async Task<string?> ReadClipboardAsync()
    {
        var read = await ClipboardText.ReadAsync();
        if (read.Busy) _log.Write("another program kept the clipboard open; a copy was missed");
        return read.Text;
    }

    private static string DefaultChatLogFolder =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "EVE", "logs", "Chatlogs");

    internal void ShowWindow()
    {
        _window!.Render();
        _window.Show();
        if (_window.WindowState == WindowState.Minimized) _window.WindowState = WindowState.Normal;
        _window.Activate();
    }

    /// <summary>Connects to a typed address and token; returns what is wrong with them, or null.</summary>
    internal string? Connect(string address, string token)
    {
        if (Connection.FromInput(address, token, out var error) is not { } connection) return error;
        Coordinator.Connect(connection);
        return null;
    }

    /// <summary>Connects from the clipboard; returns what went wrong, or null.</summary>
    internal async Task<string?> ConnectFromClipboardAsync()
    {
        var text = await ReadClipboardAsync();
        if (!Connection.TryParse(text, out var connection))
            return text?.TrimStart().StartsWith(Connection.Prefix, StringComparison.Ordinal) == true
                ? "That connection string can't be used. The server's address must start with https://."
                : "The clipboard has no connection string. On your server's Profile page, press Copy for desktop app next to a new token, or fill in the address and token here.";
        Coordinator.Connect(connection);
        await ClipboardText.ClearIfAsync(text!);
        return null;
    }

    internal void OpenScanPage()
    {
        if (Config.Connection is { } c) Shell.Open(c.Page.AbsoluteUri);
    }

    internal void SetAutoSend(bool on)
    {
        Config.AutoSend = on;
        SaveAndRefresh();
    }

    internal void SetHotkeySend(bool on)
    {
        Config.HotkeySend = on;
        ApplyHotkey();
        SaveAndRefresh();
    }

    /// <summary>Lets go of the hotkey while new keys are being picked.</summary>
    internal void SuspendHotkey() => _messages!.SetHotkey(null);

    /// <summary>Registers the configured hotkey if it is switched on.</summary>
    internal bool ApplyHotkey()
    {
        var ok = _messages!.SetHotkey(Config.HotkeySend ? Hotkey.Parse(Config.Hotkey) : null);
        HotkeyUnavailable = !ok;
        return ok;
    }

    /// <summary>Switches to new keys; keeps the old ones when Windows refuses.</summary>
    internal bool ChangeHotkey(Hotkey hotkey)
    {
        var ok = _messages!.SetHotkey(hotkey);
        if (ok) Config.Hotkey = hotkey.ToString();
        ApplyHotkey();
        SaveAndRefresh();
        return ok;
    }

    internal void SetChatLogFolder(string folder)
    {
        Config.ChatLogFolder = folder;
        ChatLogs = new ChatLogs(folder);
        SaveAndRefresh();
    }

    internal void SaveAndRefresh()
    {
        Save();
        Refresh();
    }

    private void Save()
    {
        try
        {
            _store.Save(Config);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            _log.Write("could not save settings: " + e.Message);
            _tray?.Notify("Could not save your settings.");
        }
    }

    private void Refresh()
    {
        _window?.Render();
        var connected = Config.Connection is not null;
        _tray?.Update(connected && Config.Paused is null, connected, Config.AutoSend, Config.HotkeySend,
            !connected ? "not connected" : Config.Paused is not null ? "paused" : "connected to " + Config.Connection!.Host);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _tray?.Dispose();
        _messages?.Dispose();
        base.OnExit(e);
    }
}
