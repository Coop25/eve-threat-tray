using System.Runtime.InteropServices;

namespace LocalThreat.App;

/// <summary>
/// Reads the clipboard directly. WPF's Clipboard returns null both when there is
/// no text and when another clipboard program has it open at that moment, which
/// happens often right after a copy.
/// </summary>
internal static partial class ClipboardText
{
    private const uint UnicodeText = 13;
    private const int Attempts = 60;
    private const int RetryMs = 25;

    // Password managers mark what they copy with these.
    private static readonly uint[] PrivateFormats =
    [
        RegisterClipboardFormat("ExcludeClipboardContentFromMonitorProcessing"),
        RegisterClipboardFormat("Clipboard Viewer Ignore"),
    ];

    /// <summary>Busy means another program kept the clipboard open the whole time.</summary>
    public readonly record struct Result(string? Text, bool Busy = false);

    /// <summary>The text; null when there is none or it is marked private.</summary>
    public static async Task<Result> ReadAsync()
    {
        for (var attempt = 0; attempt < Attempts; attempt++)
        {
            if (PrivateFormats.Any(IsClipboardFormatAvailable) || !IsClipboardFormatAvailable(UnicodeText)) return new(null);
            if (OpenClipboard(0))
            {
                try
                {
                    // Checked again now that it can't change under us.
                    if (PrivateFormats.Any(IsClipboardFormatAvailable)) return new(null);
                    return new(Copy(GetClipboardData(UnicodeText)));
                }
                finally
                {
                    CloseClipboard();
                }
            }
            await Task.Delay(RetryMs);
        }
        return new(null, Busy: true);
    }

    /// <summary>Empties the clipboard if it still holds this text.</summary>
    public static async Task ClearIfAsync(string text)
    {
        for (var attempt = 0; attempt < Attempts; attempt++)
        {
            if (OpenClipboard(0))
            {
                try
                {
                    if (Copy(GetClipboardData(UnicodeText)) == text) EmptyClipboard();
                    return;
                }
                finally
                {
                    CloseClipboard();
                }
            }
            await Task.Delay(RetryMs);
        }
    }

    private static unsafe string? Copy(nint handle)
    {
        if (handle == 0) return null;
        var text = (char*)GlobalLock(handle);
        if (text is null) return null;
        try
        {
            var span = new ReadOnlySpan<char>(text, (int)Math.Min(GlobalSize(handle) / sizeof(char), int.MaxValue));
            var end = span.IndexOf('\0');
            return new string(end < 0 ? span : span[..end]);
        }
        finally
        {
            GlobalUnlock(handle);
        }
    }

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenClipboard(nint owner);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseClipboard();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EmptyClipboard();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsClipboardFormatAvailable(uint format);

    [LibraryImport("user32.dll")]
    private static partial nint GetClipboardData(uint format);

    [LibraryImport("user32.dll", EntryPoint = "RegisterClipboardFormatW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint RegisterClipboardFormat(string name);

    [LibraryImport("kernel32.dll")]
    private static partial nint GlobalLock(nint handle);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalUnlock(nint handle);

    [LibraryImport("kernel32.dll")]
    private static partial nuint GlobalSize(nint handle);
}
