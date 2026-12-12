using System.Windows.Input;

namespace LocalThreat.App;

/// <summary>A key combination: a modifier plus a key, or a function key alone.</summary>
internal sealed record Hotkey(ModifierKeys Modifiers, Key Key)
{
    private static readonly Key[] ModifierOnly =
    [
        Key.None, Key.LeftCtrl, Key.RightCtrl, Key.LeftAlt, Key.RightAlt, Key.LeftShift, Key.RightShift, Key.LWin, Key.RWin,
        Key.System, Key.ImeProcessed, Key.DeadCharProcessed, Key.CapsLock, Key.NumLock, Key.Scroll,
    ];

    public static readonly Hotkey Default = new(ModifierKeys.Control | ModifierKeys.Alt, Key.L);

    public bool Valid => !IsModifier(Key) && !Modifiers.HasFlag(ModifierKeys.Windows)
        && KeyInterop.VirtualKeyFromKey(Key) != 0 && (Modifiers != ModifierKeys.None || Key is >= Key.F1 and <= Key.F24);

    /// <summary>Not a key of its own yet: the user is still holding modifiers.</summary>
    public static bool IsModifier(Key key) => ModifierOnly.Contains(key);

    public static Hotkey Parse(string text)
    {
        var mods = ModifierKeys.None;
        var parts = text.Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var part in parts.SkipLast(1))
        {
            if (part == "Ctrl") mods |= ModifierKeys.Control;
            else if (part == "Alt") mods |= ModifierKeys.Alt;
            else if (part == "Shift") mods |= ModifierKeys.Shift;
            else return Default;
        }
        var last = parts.LastOrDefault() ?? "";
        if (last.Length == 1 && char.IsAsciiDigit(last[0])) last = "D" + last;
        return Enum.TryParse<Key>(last, out var key) && new Hotkey(mods, key) is { Valid: true } parsed ? parsed : Default;
    }

    public override string ToString()
    {
        var parts = new List<string>();
        if (Modifiers.HasFlag(ModifierKeys.Control)) parts.Add("Ctrl");
        if (Modifiers.HasFlag(ModifierKeys.Alt)) parts.Add("Alt");
        if (Modifiers.HasFlag(ModifierKeys.Shift)) parts.Add("Shift");
        parts.Add(Key is >= Key.D0 and <= Key.D9 ? Key.ToString()[1..] : Key.ToString());
        return string.Join("+", parts);
    }
}
