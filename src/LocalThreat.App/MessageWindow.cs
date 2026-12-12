using System.Windows.Input;
using System.Windows.Interop;

namespace LocalThreat.App;

/// <summary>A hidden window that hears about clipboard changes and the hotkey.</summary>
internal sealed class MessageWindow : IDisposable
{
    private const int HotkeyId = 1;
    private static readonly nint MessageOnly = -3;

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
