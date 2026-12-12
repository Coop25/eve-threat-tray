using LocalThreat.Core;
using Microsoft.Extensions.Time.Testing;

namespace LocalThreat.Core.Tests;

public class CoordinatorTests
{
    private sealed class World : IEveClients, ISystemSource, IScanSender
    {
        public readonly FakeTimeProvider Time = new(new DateTimeOffset(2026, 12, 12, 15, 0, 0, TimeSpan.Zero));
        public readonly AppConfig Config = new();
        public List<EveClient> Clients = [new("Vexa Morrow", default), new("Korrin Thale", default)];
        public readonly Dictionary<string, SystemChange> Systems = new()
        {
            ["Vexa Morrow"] = new("Tama", default), ["Korrin Thale"] = new("Nourvukaiken", default),
        };
        public readonly List<ScanRequest> Sent = [];
        public readonly Queue<SendResult> Answers = new();
        public TaskCompletionSource<SendResult>? Hold;
        public readonly List<string> Notes = [];
        public int Opened;
        public readonly Coordinator C;

        public World()
        {
            C = new Coordinator(Config, this, () => this, this, Time);
            C.Connect(new Connection(new Uri("https://threat.example.com/api/v1/scans"), "tok"));
            C.Notify += Notes.Add;
            C.OpenPage += _ => Opened++;
        }

        public IReadOnlyList<EveClient> Snapshot() => Clients;
        public SystemChange? Current(string character, DateTime start) => Systems.GetValueOrDefault(character);
        public Task<SendResult> SendAsync(Connection c, ScanRequest r)
        {
            Sent.Add(r);
            return Hold?.Task ?? Task.FromResult(Answers.TryDequeue(out var a) ? a : new(SendStatus.Delivered));
        }
        public void Pass(double seconds)
        {
            for (var t = 0.0; t < seconds; t += 0.5) Time.Advance(TimeSpan.FromSeconds(0.5));
        }
    }

    private const string VexasLocal = "Ashen Kirov\r\nvexa morrow\r\nSael Orvane";
    private static readonly Uri Page = new("https://threat.example.com/");

    [Fact]
    public void Sends_a_copied_local_with_that_capsuleers_system()
    {
        var w = new World();
        w.Clients.Reverse(); // Korrin is in front, but is not in the list
        w.C.OnCopy(VexasLocal);
        var r = Assert.Single(w.Sent);
        Assert.Equal(("Tama", "Vexa Morrow", VexasLocal), (r.System, r.Character, r.Text));
        Assert.Equal((3, "Tama", null), (w.C.Recent[0].Names, w.C.Recent[0].System, w.C.Recent[0].Error));
    }

    [Theory]
    [InlineData("Ashen Kirov\nSael Orvane")]
    [InlineData("Vexa Morrow")]
    [InlineData("Vexa Morrow\nsecret: p@ss")]
    public void Auto_send_ignores_everything_else(string text)
    {
        var w = new World();
        w.C.OnCopy(text);
        Assert.Empty(w.Sent);
        Assert.Empty(w.Notes);
    }

    [Fact]
    public void The_switches_work()
    {
        var w = new World();
        (w.Config.AutoSend, w.Config.HotkeySend) = (false, false);
        w.C.OnCopy(VexasLocal);
        w.C.OnHotkey(VexasLocal);
        Assert.Empty(w.Sent);
    }

    [Fact]
    public void An_unknown_system_is_left_out()
    {
        var w = new World();
        w.Systems.Clear();
        w.C.OnCopy(VexasLocal);
        Assert.Null(Assert.Single(w.Sent).System);
    }

    [Fact]
    public void The_same_copy_goes_out_once_in_5_seconds_unless_the_system_changed()
    {
        var w = new World();
        w.C.OnCopy(VexasLocal);
        w.C.OnCopy(VexasLocal);
        Assert.Single(w.Sent);
        w.Pass(2);
        w.Systems["Vexa Morrow"] = new("Kedama", default);
        w.C.OnCopy(VexasLocal);
        Assert.Equal(2, w.Sent.Count);
        w.Pass(5);
        w.C.OnCopy(VexasLocal);
        Assert.Equal(3, w.Sent.Count);
    }

    [Fact]
    public void A_failed_copy_can_be_sent_again()
    {
        var w = new World();
        w.Answers.Enqueue(new(SendStatus.Unreachable, "Can't reach the server"));
        w.C.OnCopy(VexasLocal);
        Assert.True(w.C.Unreachable);
        w.C.OnCopy(VexasLocal);
        Assert.Equal(2, w.Sent.Count);
        Assert.False(w.C.Unreachable);
    }

    [Fact]
    public void Reports_the_text_only_once_it_was_sent()
    {
        var w = new World();
        var sent = new List<string>();
        w.C.Sent += sent.Add;
        w.Answers.Enqueue(new(SendStatus.Unreachable, "Can't reach the server"));
        w.C.OnCopy(VexasLocal);
        Assert.Empty(sent);
        w.C.OnCopy(VexasLocal);
        Assert.Equal([VexasLocal], sent);
    }

    [Fact]
    public void The_hotkey_sends_any_list_of_names()
    {
        var w = new World();
        w.C.OnHotkey("Ashen Kirov");
        w.C.OnHotkey("Ashen Kirov");
        Assert.Equal(2, w.Sent.Count);
        Assert.Equal(("Vexa Morrow", "Tama"), (w.Sent[0].Character, w.Sent[0].System));
        w.C.OnHotkey("https://example.com");
        w.C.OnHotkey(null);
        Assert.Equal(2, w.Sent.Count);
        Assert.Equal(2, w.Notes.Count);
    }

    [Fact]
    public void The_hotkey_works_with_no_client_running()
    {
        var w = new World { Clients = [] };
        w.C.OnHotkey("Ashen Kirov");
        Assert.Equal((null, null), (w.Sent[0].Character, w.Sent[0].System));
    }

    [Fact]
    public void A_jump_logged_late_is_corrected_once()
    {
        var w = new World();
        w.C.OnCopy(VexasLocal);
        w.Pass(1);
        w.Systems["Vexa Morrow"] = new("Kedama", w.Time.GetUtcNow().UtcDateTime.AddSeconds(-2)); // before the copy
        w.Pass(10);
        Assert.Equal(["Tama", "Kedama"], w.Sent.Select(s => s.System));
    }

    [Fact]
    public void A_jump_after_the_copy_is_not_a_correction()
    {
        var w = new World();
        w.C.OnCopy(VexasLocal);
        w.Pass(2);
        w.Systems["Vexa Morrow"] = new("Kedama", w.Time.GetUtcNow().UtcDateTime);
        w.Pass(10);
        Assert.Single(w.Sent);
    }

    [Fact]
    public void A_jump_in_the_same_second_as_the_copy_is_left_alone()
    {
        var w = new World();
        w.Time.Advance(TimeSpan.FromMilliseconds(200));
        w.C.OnCopy(VexasLocal);
        w.Systems["Vexa Morrow"] = new("Kedama", new DateTime(2026, 12, 12, 15, 0, 0, DateTimeKind.Utc));
        w.Pass(10);
        Assert.Single(w.Sent);
    }

    [Fact]
    public void Another_capsuleers_copy_does_not_stop_the_correction()
    {
        var w = new World();
        w.C.OnCopy(VexasLocal);
        w.Pass(1);
        w.C.OnCopy("Korrin Thale\nRusk Tannen");
        w.Systems["Vexa Morrow"] = new("Kedama", w.Time.GetUtcNow().UtcDateTime.AddSeconds(-3));
        w.Pass(10);
        Assert.Equal(["Tama", "Nourvukaiken", "Kedama"], w.Sent.Select(s => s.System));
    }

    [Fact]
    public void The_same_list_copied_after_a_jump_gets_the_new_system()
    {
        var w = new World();
        w.C.OnCopy(VexasLocal);
        w.Pass(4);
        w.C.OnCopy(VexasLocal); // in Kedama by now, but the log still says Tama
        Assert.Single(w.Sent);
        w.Pass(1);
        w.Systems["Vexa Morrow"] = new("Kedama", w.Time.GetUtcNow().UtcDateTime.AddSeconds(-3));
        w.Pass(10);
        Assert.Equal(["Tama", "Kedama"], w.Sent.Select(s => s.System));
    }

    [Fact]
    public void Disconnecting_drops_a_scan_waiting_for_its_retry()
    {
        var w = new World();
        w.Answers.Enqueue(new(SendStatus.Busy, "Server busy, scan dropped", RetryAfter: TimeSpan.FromSeconds(5)));
        w.C.OnHotkey("One One");
        w.C.Disconnect();
        w.Pass(10);
        Assert.Single(w.Sent);
    }

    [Theory]
    [InlineData(SendStatus.Unauthorized)]
    [InlineData(SendStatus.Forbidden)]
    public void A_rejected_token_pauses_until_reconnected(SendStatus status)
    {
        var w = new World();
        w.Answers.Enqueue(new(status, "Token rejected"));
        w.C.OnCopy(VexasLocal);
        Assert.Equal("Token rejected", w.Config.Paused);
        w.C.OnCopy("Vexa Morrow\nRusk Tannen");
        w.C.OnHotkey("Rusk Tannen");
        w.Pass(10);
        Assert.Single(w.Sent);
        w.C.Connect(new Connection(new Uri("https://threat.example.com/api/v1/scans"), "new"));
        w.C.OnHotkey("Rusk Tannen");
        Assert.Equal(2, w.Sent.Count);
    }

    [Fact]
    public void An_answer_for_the_old_connection_does_not_pause_the_new_one()
    {
        var w = new World { Hold = new() };
        w.C.OnCopy(VexasLocal);
        w.C.Connect(new Connection(new Uri("https://threat.example.com/api/v1/scans"), "new"));
        w.Hold.SetResult(new(SendStatus.Unauthorized, "Token rejected"));
        Assert.Null(w.Config.Paused);
    }

    [Fact]
    public void The_page_opens_once_then_waits_for_it_to_connect()
    {
        var w = new World();
        void Copy(string other, SendStatus s) { w.Answers.Enqueue(new(s, Url: Page)); w.C.OnCopy("Vexa Morrow\n" + other); }
        Copy("One One", SendStatus.NoPageOpen);
        Copy("Two Two", SendStatus.NoPageOpen);
        Assert.Equal(1, w.Opened);
        Copy("Three Three", SendStatus.Delivered);
        Copy("Four Four", SendStatus.NoPageOpen);
        Assert.Equal(2, w.Opened);
        w.Pass(601);
        Copy("Five Five", SendStatus.NoPageOpen);
        Assert.Equal(3, w.Opened);
        w.Config.OpenPage = false;
        w.Pass(601);
        Copy("Six Six", SendStatus.NoPageOpen);
        Assert.Equal(3, w.Opened);
    }

    [Fact]
    public void One_notice_per_outage()
    {
        var w = new World();
        for (var i = 0; i < 3; i++) w.Answers.Enqueue(new(SendStatus.Unreachable, "Can't reach the server"));
        for (var i = 0; i < 3; i++) w.C.OnHotkey("Ashen Kirov");
        Assert.Single(w.Notes);
        Assert.Equal("Can't reach the server", w.C.Recent[0].Error);
    }

    [Fact]
    public void While_one_is_in_flight_only_the_newest_waits()
    {
        var w = new World { Hold = new() };
        var hold = w.Hold;
        w.C.OnHotkey("One One");
        w.C.OnHotkey("Two Two");
        w.C.OnHotkey("Three Three");
        w.Hold = null;
        hold.SetResult(new(SendStatus.Delivered));
        Assert.Equal(["One One", "Three Three"], w.Sent.Select(s => s.Text));
    }

    [Fact]
    public void Waiting_scans_of_two_capsuleers_are_both_sent()
    {
        var w = new World { Hold = new() };
        var hold = w.Hold;
        w.C.OnHotkey("One One");
        w.C.OnCopy(VexasLocal);
        w.C.OnCopy("Korrin Thale\nRusk Tannen");
        w.Hold = null;
        hold.SetResult(new(SendStatus.Delivered));
        Assert.Equal([null, "Vexa Morrow", "Korrin Thale"], w.Sent.Select((s, i) => i == 0 ? null : s.Character));
    }

    [Fact]
    public void Busy_is_retried_once_then_dropped()
    {
        var w = new World();
        var busy = new SendResult(SendStatus.Busy, "Server busy, scan dropped", RetryAfter: TimeSpan.FromSeconds(2));
        w.Answers.Enqueue(busy);
        w.Answers.Enqueue(busy);
        w.C.OnHotkey("One One");
        Assert.Single(w.Sent);
        w.Pass(10);
        Assert.Equal(2, w.Sent.Count);
        Assert.Equal(["Server busy, scan dropped"], w.Notes);
    }

    [Fact]
    public void Keeps_the_last_five()
    {
        var w = new World();
        for (var i = 0; i < 7; i++) w.C.OnHotkey("Ashen Kirov");
        Assert.Equal(5, w.C.Recent.Count);
    }
}
