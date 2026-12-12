using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using LocalThreat.Core;

namespace LocalThreat.App;

public partial class MainWindow : Window
{
    private readonly App _app;
    private bool _picking;
    private bool _changingServer;

    public MainWindow(App app)
    {
        _app = app;
        InitializeComponent();
        MaxHeight = SystemParameters.WorkArea.Height;
        VersionText.Text = "Version " + App.Version;
        Deactivated += (_, _) => StopPicking();
    }

    /// <summary>Shows the app's current state. Cheap enough to call every poll.</summary>
    internal void Render()
    {
        var config = _app.Config;
        var connected = config.Connection is not null;
        var settings = SettingsTab.IsChecked == true;
        var form = !connected || _changingServer;
        Show(Tabs, !form);
        Show(ConnectPage, form);
        Show(CancelButton, connected);
        Show(HomePage, !form && !settings);
        Show(SettingsPage, !form && settings);
        if (form) return;

        var host = config.Connection!.Host;
        var (status, color) = config.Paused is { } why ? ("Paused: " + char.ToLowerInvariant(why[0]) + why[1..], "Danger")
            : _app.Coordinator.Unreachable ? ("Can't reach server", "Caution") : ("Connected", "Quiet");
        StatusText.Text = status;
        StatusDot.Fill = Brush(color);
        StatusHost.Text = host;
        Show(Reconnect, config.Paused is not null);

        AutoSwitch.IsChecked = config.AutoSend;
        HotkeySwitch.IsChecked = config.HotkeySend;
        HomeKeys.Text = SettingsKeys.Text = Hotkey.Parse(config.Hotkey).ToString().Replace("+", " + ");
        Show(HomeKeysError, _app.HotkeyUnavailable);

        if (settings) RenderSettings(config, host);
        else RenderLists();
    }

    private void RenderSettings(AppConfig config, string host)
    {
        SettingsHost.Text = host;
        StartupSwitch.IsChecked = RunAtLogon.Enabled;
        CloseSwitch.IsChecked = config.CloseToTray;
        PageSwitch.IsChecked = config.OpenPage;
        NotifySwitch.IsChecked = config.NotifyEverySend;
        ClearSwitch.IsChecked = config.ClearClipboard;
        LogsStatus.Text = _app.ChatLogs.Found ? "Found" : "Not found";
        LogsStatus.Foreground = Brush(_app.ChatLogs.Found ? "Text" : "Caution");
        LogsFolder.Text = _app.ChatLogs.Folder;
        LogsFolder.ToolTip = _app.ChatLogs.Folder;
    }

    private void RenderLists()
    {
        var clients = _app.Eve.Snapshot().OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
            .Select(c => (c.Name, System: _app.ChatLogs.Current(c.Name, c.StartedUtc)?.System)).ToList();
        ClientCount.Text = clients.Count.ToString();
        Clients.Children.Clear();
        foreach (var (name, system) in clients)
            Clients.Children.Add(Line(name, null, system ?? "Unknown system", system is null ? "Faint" : "Accent", dot: true));
        if (clients.Count == 0)
            Clients.Children.Add(Note("No EVE clients found"));
        else if (clients.Any(c => c.System is null))
            Clients.Children.Add(Note("To get the system, turn on \"Log chat to file\" in EVE's chat settings."));

        var now = DateTimeOffset.UtcNow;
        Recent.Children.Clear();
        foreach (var scan in _app.Coordinator.Recent)
        {
            var detail = $"{scan.Names} {(scan.Names == 1 ? "name" : "names")}" + (scan.Character is null ? "" : " · " + scan.Character);
            Recent.Children.Add(Line(scan.System ?? "Unknown system", detail, Age(now - scan.At), "Faint", error: scan.Error));
        }
        if (_app.Coordinator.Recent.Count == 0)
            Recent.Children.Add(Note("Nothing sent yet. In EVE, click Local, then press Ctrl+A and Ctrl+C."));
    }

    private Border Line(string title, string? detail, string right, string rightColor, bool dot = false, string? error = null)
    {
        var text = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        text.Children.Add(new TextBlock { Text = title, TextTrimming = TextTrimming.CharacterEllipsis });
        if (detail is not null) text.Children.Add(new TextBlock { Text = detail, Style = (Style)FindResource("Small") });
        if (error is not null) text.Children.Add(new TextBlock { Text = "Not sent: " + error, Style = (Style)FindResource("Error") });
        var side = new TextBlock
        {
            Text = right,
            Foreground = Brush(rightColor),
            Margin = new Thickness(10, 0, 0, 0),
            VerticalAlignment = VerticalAlignment.Center,
            FontSize = dot ? 15 : 13,
            FontWeight = rightColor == "Accent" ? FontWeights.SemiBold : FontWeights.Normal,
        };
        DockPanel.SetDock(side, Dock.Right);
        var row = new DockPanel();
        row.Children.Add(side);
        if (dot) row.Children.Add(new Ellipse { Width = 8, Height = 8, Margin = new Thickness(0, 0, 10, 0), Fill = Brush("Quiet") });
        row.Children.Add(text);
        return new Border { Style = (Style)FindResource("Row"), Child = row };
    }

    private Border Note(string text) => new()
    {
        Style = (Style)FindResource("Row"),
        Child = new TextBlock { Text = text, Style = (Style)FindResource("Small") },
    };

    private static string Age(TimeSpan t) =>
        t.TotalSeconds < 10 ? "just now"
        : t.TotalMinutes < 1 ? $"{(int)t.TotalSeconds} s ago"
        : t.TotalHours < 1 ? $"{(int)t.TotalMinutes} min ago"
        : $"{(int)t.TotalHours} h ago";

    private Brush Brush(string key) => (Brush)FindResource(key);

    private static void Show(UIElement e, bool visible) => e.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;

    private void OnTab(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        StopPicking();
        Show(KeysError, false);
        Render();
        Scroll.ScrollToTop();
    }

    private void OnConnect(object sender, RoutedEventArgs e) => AfterConnect(_app.Connect(AddressBox.Text, TokenBox.Password));

    private async void OnConnectFromClipboard(object sender, RoutedEventArgs e) => AfterConnect(await _app.ConnectFromClipboardAsync());

    private void AfterConnect(string? error)
    {
        ConnectError.Text = error ?? "";
        Show(ConnectError, error is not null);
        if (error is not null) return;
        HomeTab.IsChecked = true;
        CloseForm();
    }

    /// <summary>Opens the form for another server or a new token; the current one stays until Connect.</summary>
    private void OnChangeServer(object sender, RoutedEventArgs e)
    {
        _changingServer = true;
        AddressBox.Text = _app.Config.Connection!.Page.GetLeftPart(UriPartial.Authority);
        Render();
        TokenBox.Focus();
    }

    private void OnCancelConnect(object sender, RoutedEventArgs e) => CloseForm();

    private void CloseForm()
    {
        _changingServer = false;
        AddressBox.Clear();
        TokenBox.Clear();
        Show(ConnectError, false);
        Render();
    }

    private void OnDisconnect(object sender, RoutedEventArgs e)
    {
        HomeTab.IsChecked = true;
        _app.Coordinator.Disconnect();
    }

    private void OnOpenPage(object sender, RoutedEventArgs e) => _app.OpenScanPage();
    private void OnAuto(object sender, RoutedEventArgs e) => _app.SetAutoSend(AutoSwitch.IsChecked == true);
    private void OnHotkeySwitch(object sender, RoutedEventArgs e) => _app.SetHotkeySend(HotkeySwitch.IsChecked == true);
    private void OnOpenLogs(object sender, RoutedEventArgs e) => Shell.Open(_app.DataDir);

    private void OnAppSetting(object sender, RoutedEventArgs e)
    {
        if (sender == StartupSwitch) RunAtLogon.Enabled = StartupSwitch.IsChecked == true;
        _app.Config.CloseToTray = CloseSwitch.IsChecked == true;
        _app.Config.OpenPage = PageSwitch.IsChecked == true;
        _app.Config.NotifyEverySend = NotifySwitch.IsChecked == true;
        _app.Config.ClearClipboard = ClearSwitch.IsChecked == true;
        _app.SaveAndRefresh();
    }

    private void OnChangeFolder(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFolderDialog { Title = "EVE chat log folder (EVE\\logs\\Chatlogs)" };
        if (_app.ChatLogs.Found) dialog.InitialDirectory = _app.ChatLogs.Folder;
        if (dialog.ShowDialog(this) == true) _app.SetChatLogFolder(dialog.FolderName);
    }

    // ---------- picking a hotkey ----------

    private void OnPickKeys(object sender, RoutedEventArgs e)
    {
        if (_picking)
        {
            StopPicking();
            return;
        }
        _picking = true;
        _app.SuspendHotkey(); // so the current keys can be pressed too
        KeysButton.Content = "Press keys, Esc cancels";
        Show(KeysError, false);
        KeysButton.Focus();
    }

    private void StopPicking()
    {
        if (!_picking) return;
        _picking = false;
        KeysButton.Content = "Press new keys…";
        _app.ApplyHotkey();
    }

    private void OnKeysFocusLost(object sender, KeyboardFocusChangedEventArgs e) => StopPicking();

    protected override void OnPreviewKeyDown(KeyEventArgs e)
    {
        if (!_picking)
        {
            base.OnPreviewKeyDown(e);
            return;
        }
        e.Handled = true;
        var key = e.Key == Key.System ? e.SystemKey : e.Key;
        if (Hotkey.IsModifier(key)) return;
        if (key == Key.Escape && Keyboard.Modifiers == ModifierKeys.None)
        {
            StopPicking();
            return;
        }
        var hotkey = new Hotkey(Keyboard.Modifiers, key);
        if (!hotkey.Valid)
        {
            KeysError.Text = "Use Ctrl, Alt or Shift with another key, or a function key.";
            Show(KeysError, true);
            return;
        }
        var ok = _app.ChangeHotkey(hotkey);
        StopPicking();
        KeysError.Text = $"{hotkey} is used by another program, so the old keys stay.";
        Show(KeysError, !ok);
    }

    // ---------- window ----------

    private void OnMinimize(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void OnClose(object sender, RoutedEventArgs e) => Close();

    protected override void OnClosing(CancelEventArgs e)
    {
        base.OnClosing(e);
        if (_app.Config.CloseToTray)
        {
            e.Cancel = true; // ignored while the app itself is quitting
            StopPicking();
            Hide();
        }
        else _app.Shutdown();
    }
}
