using System.Diagnostics;
using System.Security.Cryptography;
using LocalThreat.Core;
using Microsoft.Win32;

namespace LocalThreat.App;

/// <summary>Encrypts for the current Windows user.</summary>
internal sealed class Dpapi : ISecretProtector
{
    public byte[] Protect(byte[] plain) => ProtectedData.Protect(plain, null, DataProtectionScope.CurrentUser);
    public byte[] Unprotect(byte[] secret) => ProtectedData.Unprotect(secret, null, DataProtectionScope.CurrentUser);
}

/// <summary>The "Start with Windows" registry value.</summary>
internal static class RunAtLogon
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "eve-threat-tray";

    public static bool Enabled
    {
        get
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKey);
            return key?.GetValue(ValueName) is string;
        }
        set
        {
            using var key = Registry.CurrentUser.CreateSubKey(RunKey);
            if (value) key.SetValue(ValueName, $"\"{Environment.ProcessPath}\" --hidden");
            else key.DeleteValue(ValueName, throwOnMissingValue: false);
        }
    }

    /// <summary>Points the entry at this .exe if it was moved or replaced by a newer one.</summary>
    public static void Refresh()
    {
        if (Enabled) Enabled = true;
    }
}

/// <summary>app.log: outcomes only, never clipboard text or the token.</summary>
internal sealed class AppLog(string dir)
{
    private const long MaxBytes = 1024 * 1024;
    private readonly string _path = Path.Combine(dir, "app.log");

    public void Write(string line)
    {
        try
        {
            Directory.CreateDirectory(dir);
            if (File.Exists(_path) && new FileInfo(_path).Length > MaxBytes) File.Move(_path, _path + ".old", overwrite: true);
            File.AppendAllText(_path, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {line}{Environment.NewLine}");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }
    }
}

internal static class Shell
{
    public static void Open(string target)
    {
        try { Process.Start(new ProcessStartInfo(target) { UseShellExecute = true })?.Dispose(); }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or FileNotFoundException) { }
    }
}
