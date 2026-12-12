using System.Runtime.InteropServices;
using System.Windows.Input;
using System.Windows.Interop;

namespace LocalThreat.App;

/// <summary>A hidden window that hears about clipboard changes and the hotkey.</summary>
internal sealed class MessageWindow : IDisposable
{
    private const int HotkeyId = 1;
    private static readonly nint MessageOnly = -3;

    // Password managers mark what they copy with these.
    private static readonly string[] PrivateFormats = ["ExcludeClipboardContentFromMonitorProcessing", "Clipboard Viewer Ignore"];

    private readonly HwndSource _source;
    private bool _hotkeyOn;

    public event Action? ClipboardChanged;
    public event Action? HotkeyPressed;

    public MessageWindow()
    {
        _source = new HwndSource(new HwndSourceParameters("Local Threat messages") { ParentWindow = MessageOnly, WindowStyle = 0 });
        _source.AddHook(Hook);
        Native.AddClipboardFormatListener(_source.Handle);
    }

    /// <summary>False when Windows refuses, usually because another app has the keys.</summary>
    public bool SetHotkey(Hotkey? hotkey)
    {
        if (_hotkeyOn) Native.UnregisterHotKey(_source.Handle, HotkeyId);
        _hotkeyOn = false;
        if (hotkey is null) return true;
        var mods = Native.ModNoRepeat;
        if (hotkey.Modifiers.HasFlag(ModifierKeys.Alt)) mods |= 1;
        if (hotkey.Modifiers.HasFlag(ModifierKeys.Control)) mods |= 2;
        if (hotkey.Modifiers.HasFlag(ModifierKeys.Shift)) mods |= 4;
        return _hotkeyOn = Native.RegisterHotKey(_source.Handle, HotkeyId, mods, (uint)KeyInterop.VirtualKeyFromKey(hotkey.Key));
    }

    /// <summary>The clipboard's text; null when there is none, it is marked private, or it stays locked.</summary>
    public static async Task<string?> ReadTextAsync()
    {
        // WPF itself already retries for about a second, blocking; don't stack many of those.
        for (var attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                var data = System.Windows.Clipboard.GetDataObject();
                if (data is null || PrivateFormats.Any(f => data.GetDataPresent(f, false))) return null;
                return data.GetData(System.Windows.DataFormats.UnicodeText) as string;
            }
            catch (Exception e) when (e is ExternalException or OutOfMemoryException)
            {
                await Task.Delay(250); // another program has it open
            }
        }
        return null;
    }

    private nint Hook(nint hwnd, int msg, nint wParam, nint lParam, ref bool handled)
    {
        if (msg == Native.WmClipboardUpdate) ClipboardChanged?.Invoke();
        else if (msg == Native.WmHotkey && wParam == HotkeyId) HotkeyPressed?.Invoke();
        return 0;
    }

    public void Dispose()
    {
        SetHotkey(null);
        Native.RemoveClipboardFormatListener(_source.Handle);
        _source.Dispose();
    }
}
