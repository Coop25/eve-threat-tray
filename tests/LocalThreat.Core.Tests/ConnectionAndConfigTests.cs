using System.Security.Cryptography;
using LocalThreat.Core;

namespace LocalThreat.Core.Tests;

public sealed class ConnectionAndConfigTests : IDisposable
{
    private sealed class Xor(byte key) : ISecretProtector
    {
        public byte[] Protect(byte[] plain) => [key, .. plain.Select(b => (byte)(b ^ key))];
        public byte[] Unprotect(byte[] s) => s[0] == key ? [.. s.Skip(1).Select(b => (byte)(b ^ key))] : throw new CryptographicException();
    }

    private readonly string _dir = Directory.CreateTempSubdirectory("ltcfg").FullName;
    public void Dispose() => Directory.Delete(_dir, true);

    [Fact]
    public void Parses_the_profile_pages_string()
    {
        Assert.True(Connection.TryParse(" local-threat:v1:https://threat.example.com/api/v1/scans#abc_DEF-1\r\n", out var c));
        Assert.Equal("https://threat.example.com/api/v1/scans", c.Endpoint.AbsoluteUri);
        Assert.Equal("abc_DEF-1", c.Token);
        Assert.Equal("threat.example.com", c.Host);
        Assert.Equal("https://threat.example.com/", c.Page.AbsoluteUri);
        Assert.DoesNotContain("abc_DEF-1", $"{c}");
        Assert.True(Connection.TryParse("local-threat:v1:http://localhost:8080/api/v1/scans#t", out _));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("abc_DEF-1")]
    [InlineData("local-threat:v1:http://threat.example.com/api/v1/scans#t")]
    [InlineData("local-threat:v1:https://threat.example.com/api/v1/scans#")]
    [InlineData("local-threat:v1:https://threat.example.com/api/v1/scans")]
    [InlineData("local-threat:v1:https://threat.example.com/api/v1/scans#a b")]
    [InlineData("local-threat:v2:https://threat.example.com/api/v1/scans#t")]
    [InlineData("local-threat:v1:file:///c:/x#t")]
    public void Refuses_other_strings(string? text) => Assert.False(Connection.TryParse(text, out _));

    [Theory]
    [InlineData("threat.example.com")]
    [InlineData(" https://threat.example.com/ ")]
    [InlineData("https://threat.example.com/profile")]
    [InlineData("https://threat.example.com/api/v1/scans")]
    public void Accepts_the_address_however_it_is_typed(string address)
    {
        var c = Connection.FromInput(address, " tok\n", out var error);
        Assert.Equal(("", "https://threat.example.com/api/v1/scans", "tok"), (error, c?.Endpoint.AbsoluteUri, c?.Token));
    }

    [Fact]
    public void Accepts_a_port_localhost_and_a_pasted_connection_string()
    {
        Assert.Equal("https://threat.example.com:8443/api/v1/scans", Connection.FromInput("threat.example.com:8443", "t", out _)?.Endpoint.AbsoluteUri);
        Assert.Equal("http://localhost:8080/api/v1/scans", Connection.FromInput("http://localhost:8080", "t", out _)?.Endpoint.AbsoluteUri);
        Assert.Equal("abc", Connection.FromInput("local-threat:v1:https://threat.example.com/api/v1/scans#abc", "", out _)?.Token);
    }

    [Theory]
    [InlineData("", "t", "address")]
    [InlineData("not a server", "t", "not a server address")]
    [InlineData("ftp://threat.example.com", "t", "not a server address")]
    [InlineData("http://threat.example.com", "t", "https://")]
    [InlineData("threat.example.com", " ", "Enter your token")]
    [InlineData("threat.example.com", "two words", "token can't be used")]
    public void Says_what_is_wrong_with_the_input(string address, string token, string says)
    {
        Assert.Null(Connection.FromInput(address, token, out var error));
        Assert.Contains(says, error);
    }

    [Fact]
    public void Config_round_trips_with_the_token_encrypted()
    {
        Connection.TryParse("local-threat:v1:https://threat.example.com/api/v1/scans#supersecret", out var conn);
        var store = new ConfigStore(_dir, new Xor(7));
        store.Save(new AppConfig { Connection = conn, AutoSend = false, Hotkey = "F9", Paused = "Token rejected" });
        Assert.DoesNotContain("supersecret", File.ReadAllText(Path.Combine(_dir, "config.json")));
        var c = store.Load();
        Assert.Equal(conn, c.Connection);
        Assert.False(c.AutoSend);
        Assert.True(c.HotkeySend);
        Assert.Equal("F9", c.Hotkey);
        Assert.Equal("Token rejected", c.Paused);

        var other = new ConfigStore(_dir, new Xor(9)).Load(); // another PC: token unreadable
        Assert.Null(other.Connection);
        Assert.Equal("F9", other.Hotkey);
    }

    [Fact]
    public async Task A_briefly_locked_config_is_waited_for()
    {
        var store = new ConfigStore(_dir, new Xor(7));
        store.Save(new AppConfig { Hotkey = "F9" });
        var held = new FileStream(Path.Combine(_dir, "config.json"), FileMode.Open, FileAccess.Read, FileShare.None);
        var load = Task.Run(store.Load);
        await Task.Delay(250);
        held.Dispose();
        Assert.Equal("F9", (await load).Hotkey);
    }

    [Theory]
    [InlineData("{ not json")]
    [InlineData("null")]
    [InlineData("{\"auto_send\": \"yes\"}")]
    [InlineData("{\"token\": \"***\", \"endpoint\": 5}")]
    public void Corrupt_config_starts_fresh(string json)
    {
        File.WriteAllText(Path.Combine(_dir, "config.json"), json);
        var c = new ConfigStore(_dir, new Xor(7)).Load();
        Assert.Null(c.Connection);
        Assert.True(c.AutoSend);
    }
}
