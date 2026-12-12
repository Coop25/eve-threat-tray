using System.Text;
using LocalThreat.Core;

namespace LocalThreat.Core.Tests;

public sealed class ChatLogsTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("chatlogs").FullName;
    private static readonly DateTime Start = new(2026, 12, 12, 14, 0, 0, DateTimeKind.Utc);

    public void Dispose() => Directory.Delete(_dir, true);

    // The real format: UTF-16 LE, with U+FEFF in front of every message line.
    private string Log(string stamp, string listener, params string[] lines)
    {
        var path = Path.Combine(_dir, $"Local_{stamp}_2124131912.txt");
        var header = $"\ufeff\r\n\r\n        ---------------------------------------------------------------\r\n\r\n" +
                     $"          Channel ID:      local\r\n          Channel Name:    Local\r\n" +
                     $"          Listener:        {listener}\r\n          Session started: 2026.12.12 14:23:50\r\n" +
                     "        ---------------------------------------------------------------\r\n\r\n\r\n";
        File.WriteAllText(path, header, new UnicodeEncoding(false, false));
        Append(path, string.Concat(lines.Select(l => "\ufeff" + l + "\r\n")));
        return path;
    }

    private static void Append(string path, string text) => File.AppendAllText(path, text, new UnicodeEncoding(false, false));
    private static string Changed(string time, string system) => $"[ 2026.12.12 {time} ] EVE System > Channel changed to Local : {system}";

    [Fact]
    public void Last_change_wins_and_is_utc()
    {
        Log("20261212_142350", "Vexa Morrow", Changed("14:23:55", "Fricoure"), Changed("14:40:01", "Vittenyn"));
        Assert.Equal(new SystemChange("Vittenyn", new DateTime(2026, 12, 12, 14, 40, 1, DateTimeKind.Utc)),
            new ChatLogs(_dir).Current("vexa morrow", Start));
    }

    [Fact]
    public void A_capsuleer_typing_the_line_is_ignored()
    {
        Log("20261212_142350", "Vexa Morrow", Changed("14:23:55", "Fricoure"),
            "[ 2026.12.12 14:41:00 ] Ashen Kirov > Channel changed to Local : Jita",
            "[ 2026.12.12 14:41:01 ] Ashen Kirov > [ 2026.12.12 14:41:01 ] EVE System > Channel changed to Local : Jita");
        Assert.Equal("Fricoure", new ChatLogs(_dir).Current("Vexa Morrow", Start)!.System);
    }

    [Fact]
    public void Uses_the_newest_file_of_that_capsuleer()
    {
        Log("20261212_142350", "Vexa Morrow", Changed("14:23:55", "Fricoure"));
        Log("20261212_150000", "Vexa Morrow", Changed("15:00:05", "Tama"));
        Log("20261212_160000", "Korrin Thale", Changed("16:00:05", "Nourvukaiken"));
        var logs = new ChatLogs(_dir);
        Assert.Equal("Tama", logs.Current("Vexa Morrow", Start)!.System);
        Assert.Equal("Nourvukaiken", logs.Current("Korrin Thale", Start)!.System);
        Assert.Null(logs.Current("Ashen Kirov", Start));
    }

    [Fact]
    public void A_log_older_than_the_client_does_not_count()
    {
        Log("20261212_135959", "Vexa Morrow", Changed("13:59:59", "Fricoure"));
        Assert.Null(new ChatLogs(_dir).Current("Vexa Morrow", Start));
    }

    [Fact]
    public void Follows_new_lines_and_waits_for_half_written_ones()
    {
        var path = Log("20261212_142350", "Vexa Morrow", Changed("14:23:55", "Fricoure"));
        var logs = new ChatLogs(_dir);
        Assert.Equal("Fricoure", logs.Current("Vexa Morrow", Start)!.System);
        Append(path, "\ufeff" + Changed("14:50:00", "Nourvu"));
        Assert.Equal("Fricoure", logs.Current("Vexa Morrow", Start)!.System);
        Append(path, "kaiken\r\n");
        Assert.Equal("Nourvukaiken", logs.Current("Vexa Morrow", Start)!.System);
    }

    [Fact]
    public void Reads_while_eve_holds_the_file_open()
    {
        var path = Log("20261212_142350", "Vexa Morrow", Changed("14:23:55", "Fricoure"));
        using var writer = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read);
        Assert.Equal("Fricoure", new ChatLogs(_dir).Current("Vexa Morrow", Start)!.System);
    }

    [Fact]
    public void A_missing_folder_means_unknown()
    {
        var logs = new ChatLogs(Path.Combine(_dir, "nope"));
        Assert.False(logs.Found);
        Assert.Null(logs.Current("Vexa Morrow", Start));
    }
}
