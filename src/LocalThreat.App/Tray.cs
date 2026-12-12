using System.Windows;
using Forms = System.Windows.Forms;

namespace LocalThreat.App;

/// <summary>The tray icon and its menu.</summary>
internal sealed class Tray : IDisposable
{
    private readonly Forms.NotifyIcon _icon;
    private readonly System.Drawing.Icon _on = Load("app.ico"), _off = Load("app-off.ico");
    private readonly Forms.ToolStripMenuItem _auto, _hotkey, _page;

    public event Action? Open, OpenPage, Quit;
    public event Action<bool>? AutoSend, HotkeySend;

    public Tray()
    {
        _auto = new Forms.ToolStripMenuItem("Send when I copy Local") { CheckOnClick = true };
        _hotkey = new Forms.ToolStripMenuItem("Send with a hotkey") { CheckOnClick = true };
        _page = new Forms.ToolStripMenuItem("Open scan page");
        _auto.Click += (_, _) => AutoSend?.Invoke(_auto.Checked);
        _hotkey.Click += (_, _) => HotkeySend?.Invoke(_hotkey.Checked);
        _page.Click += (_, _) => OpenPage?.Invoke();

        var open = new Forms.ToolStripMenuItem("Open Local Threat");
        open.Font = new System.Drawing.Font(open.Font, System.Drawing.FontStyle.Bold);
        open.Click += (_, _) => Open?.Invoke();
        var quit = new Forms.ToolStripMenuItem("Quit");
        quit.Click += (_, _) => Quit?.Invoke();

        var menu = new Forms.ContextMenuStrip();
        menu.Items.AddRange([open, new Forms.ToolStripSeparator(), _auto, _hotkey, new Forms.ToolStripSeparator(), _page, quit]);
        _icon = new Forms.NotifyIcon { Icon = _off, Text = "Local Threat", ContextMenuStrip = menu, Visible = true };
        _icon.MouseClick += (_, e) => { if (e.Button == Forms.MouseButtons.Left) Open?.Invoke(); };
        _icon.BalloonTipClicked += (_, _) => Open?.Invoke();
    }

    public void Update(bool active, bool connected, bool auto, bool hotkey, string status)
    {
        _icon.Icon = active ? _on : _off;
        var text = "Local Threat: " + status;
        _icon.Text = text.Length > 127 ? text[..127] : text;
        _auto.Checked = auto;
        _hotkey.Checked = hotkey;
        _page.Enabled = connected;
    }

    public void Notify(string message) => _icon.ShowBalloonTip(4000, "Local Threat", message, Forms.ToolTipIcon.None);

    private static System.Drawing.Icon Load(string name)
    {
        using var stream = Application.GetResourceStream(new Uri("pack://application:,,,/" + name)).Stream;
        return new System.Drawing.Icon(stream, Forms.SystemInformation.SmallIconSize);
    }

    public void Dispose()
    {
        _icon.Visible = false;
        _icon.Dispose();
        _on.Dispose();
        _off.Dispose();
    }
}
