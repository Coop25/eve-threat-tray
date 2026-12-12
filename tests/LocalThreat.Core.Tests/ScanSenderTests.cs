using System.Net;
using System.Text.Json;
using LocalThreat.Core;

namespace LocalThreat.Core.Tests;

public class ScanSenderTests
{
    private sealed class Fake(Func<HttpRequestMessage, HttpResponseMessage> answer) : HttpMessageHandler
    {
        public string Body = "";
        public HttpRequestMessage? Last;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            Last = r;
            Body = await r.Content!.ReadAsStringAsync(ct);
            return answer(r);
        }
    }

    private static readonly Connection Conn = new(new Uri("https://threat.example.com/api/v1/scans"), "tok");
    private static readonly ScanRequest Scan = new("Vexa Morrow\nAshen Kirov", 2, "Tama", "Vexa Morrow");

    private static async Task<SendResult> Send(int status, string body, string? retryAfter = null)
    {
        var res = new HttpResponseMessage((HttpStatusCode)status) { Content = new StringContent(body) };
        if (retryAfter is not null) res.Headers.TryAddWithoutValidation("Retry-After", retryAfter);
        return await new ScanSender("0.1.0", new Fake(_ => res)).SendAsync(Conn, Scan);
    }

    [Fact]
    public async Task Sends_what_the_api_documents()
    {
        var fake = new Fake(_ => new(HttpStatusCode.OK) { Content = new StringContent("""{"delivered":true,"url":"https://threat.example.com/"}""") });
        var sender = new ScanSender("0.1.0", fake);
        Assert.Equal(SendStatus.Delivered, (await sender.SendAsync(Conn, Scan)).Status);
        Assert.Equal("Bearer tok", fake.Last!.Headers.Authorization!.ToString());
        var json = JsonDocument.Parse(fake.Body).RootElement;
        Assert.Equal("Vexa Morrow\nAshen Kirov", json.GetProperty("text").GetString());
        Assert.Equal("Tama", json.GetProperty("system").GetString());
        Assert.Equal("Vexa Morrow", json.GetProperty("character").GetString());
        Assert.Equal("eve-threat-tray/0.1.0", json.GetProperty("client").GetString());

        await sender.SendAsync(Conn, Scan with { System = null, Character = null });
        Assert.DoesNotContain("system", fake.Body);
        Assert.DoesNotContain("character", fake.Body);
    }

    [Theory]
    [InlineData(200, """{"delivered":true}""", SendStatus.Delivered)]
    [InlineData(200, """{"delivered":false}""", SendStatus.NoPageOpen)]
    [InlineData(200, "<html>login</html>", SendStatus.Unreachable)]
    [InlineData(200, "[]", SendStatus.Unreachable)]
    [InlineData(302, "", SendStatus.Unreachable)]
    [InlineData(404, "", SendStatus.Unreachable)]
    [InlineData(401, """{"error":"missing or invalid token"}""", SendStatus.Unauthorized)]
    [InlineData(403, """{"error":"this account no longer has access"}""", SendStatus.Forbidden)]
    [InlineData(403, "<html>blocked by a proxy</html>", SendStatus.Unreachable)]
    [InlineData(500, """{"error":"failed to submit scan"}""", SendStatus.Unreachable)]
    [InlineData(503, "", SendStatus.Unreachable)]
    public async Task Maps_each_answer(int status, string body, SendStatus want) =>
        Assert.Equal(want, (await Send(status, body)).Status);

    [Theory]
    [InlineData(413)]
    [InlineData(422)]
    public async Task Passes_on_the_servers_reason(int status)
    {
        var r = await Send(status, """{"error":"no character names found"}""");
        Assert.Equal((SendStatus.Rejected, "no character names found"), (r.Status, r.Message));
    }

    [Fact]
    public async Task Reads_retry_after()
    {
        Assert.Equal(TimeSpan.FromSeconds(3), (await Send(429, "", "3")).RetryAfter);
        Assert.Equal(TimeSpan.FromSeconds(2), (await Send(429, "")).RetryAfter);
        Assert.Equal(TimeSpan.FromSeconds(30), (await Send(429, "", "9999")).RetryAfter);
    }

    [Fact]
    public async Task Only_keeps_a_page_on_the_same_server()
    {
        Assert.NotNull((await Send(200, """{"delivered":false,"url":"https://threat.example.com/"}""")).Url);
        Assert.Null((await Send(200, """{"delivered":false,"url":"https://evil.example/"}""")).Url);
        Assert.Null((await Send(200, """{"delivered":false,"url":"file:///c:/windows/system32/calc.exe"}""")).Url);
    }

    [Fact]
    public async Task Network_failure_is_unreachable() =>
        Assert.Equal(SendStatus.Unreachable,
            (await new ScanSender("0.1.0", new Fake(_ => throw new HttpRequestException())).SendAsync(Conn, Scan)).Status);

    [Fact]
    public void The_request_never_prints_the_copied_text() => Assert.DoesNotContain("Vexa", $"{Scan}");
}
