using System.Runtime.InteropServices;

namespace LocalThreat.App;

internal static partial class Native
{
    public const int WmClipboardUpdate = 0x031D;
    public const int WmHotkey = 0x0312;
    public const uint ModNoRepeat = 0x4000;
    public const int AnyProcess = -1;
    private const uint ProcessQueryLimitedInformation = 0x1000;

    public delegate bool EnumWindowsProc(nint hwnd, nint lParam);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool EnumWindows(EnumWindowsProc callback, nint lParam);

    [LibraryImport("user32.dll", EntryPoint = "GetWindowTextW")]
    private static unsafe partial int GetWindowText(nint hwnd, char* text, int max);

    [LibraryImport("user32.dll")]
    public static partial nint GetForegroundWindow();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool AllowSetForegroundWindow(int processId);

    [LibraryImport("user32.dll")]
    public static partial uint GetWindowThreadProcessId(nint hwnd, out uint pid);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool AddClipboardFormatListener(nint hwnd);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool RemoveClipboardFormatListener(nint hwnd);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool RegisterHotKey(nint hwnd, int id, uint modifiers, uint vk);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool UnregisterHotKey(nint hwnd, int id);

    [LibraryImport("kernel32.dll")]
    private static partial nint OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint handle);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryFullProcessImageName(nint process, uint flags, char* name, ref uint size);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessTimes(nint process, out long created, out long exited, out long kernel, out long user);

    public static unsafe string WindowTitle(nint hwnd)
    {
        const int max = 256;
        var buffer = stackalloc char[max];
        return new string(buffer, 0, GetWindowText(hwnd, buffer, max));
    }

    /// <summary>The process's file name and start time; works for elevated processes too.</summary>
    public static unsafe (string File, DateTime StartedUtc)? ProcessInfo(uint pid)
    {
        var process = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (process == 0) return null;
        try
        {
            const int max = 1024;
            var buffer = stackalloc char[max];
            uint size = max;
            if (!QueryFullProcessImageName(process, 0, buffer, ref size) || !GetProcessTimes(process, out var created, out _, out _, out _))
                return null;
            return (Path.GetFileName(new string(buffer, 0, (int)size)), DateTime.FromFileTimeUtc(created));
        }
        finally
        {
            CloseHandle(process);
        }
    }
}
