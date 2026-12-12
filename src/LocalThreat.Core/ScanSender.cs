using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace LocalThreat.Core;

public sealed record ScanRequest(string Text, int Names, string? System, string? Character)
{
    public override string ToString() => $"{Names} names, {System ?? "no system"}"; // never the text
}

public enum SendStatus { Delivered, NoPageOpen, Unauthorized, Forbidden, Rejected, Busy, Unreachable }

public sealed record SendResult(SendStatus Status, string Message = "", Uri? Url = null, TimeSpan RetryAfter = default)
{
    public bool Ok => Status is SendStatus.Delivered or SendStatus.NoPageOpen;
}

public interface IScanSender
{
    Task<SendResult> SendAsync(Connection connection, ScanRequest request);
}

/// <summary>Posts one scan and turns the answer into a SendResult. Never throws for a bad answer.</summary>
public sealed class ScanSender : IScanSender
{
    private static readonly TimeSpan DefaultRetry = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan MaxRetry = TimeSpan.FromSeconds(30);

    private sealed record Body(
        [property: JsonPropertyName("text")] string Text,
        [property: JsonPropertyName("system")] string? System,
        [property: JsonPropertyName("character")] string? Character,
        [property: JsonPropertyName("client")] string Client);

    private static readonly JsonSerializerOptions Json = new() { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    private readonly HttpClient _http;
    private readonly string _client;

    public ScanSender(string version, HttpMessageHandler? handler = null)
    {
        _client = "eve-threat-tray/" + version;
        // No redirects: the token only goes to the address the user connected to.
        _http = new HttpClient(handler ?? new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
        {
            Timeout = TimeSpan.FromSeconds(10),
            MaxResponseContentBufferSize = 64 * 1024,
        };
    }

    public async Task<SendResult> SendAsync(Connection connection, ScanRequest request)
    {
        try
        {
            using var msg = new HttpRequestMessage(HttpMethod.Post, connection.Endpoint);
            msg.Headers.Authorization = new AuthenticationHeaderValue("Bearer", connection.Token);
            msg.Headers.TryAddWithoutValidation("User-Agent", _client);
            msg.Content = JsonContent.Create(new Body(request.Text, request.System, request.Character, _client), options: Json);
            using var res = await _http.SendAsync(msg);
            return Read(connection, res, await res.Content.ReadAsStringAsync());
        }
        catch (TaskCanceledException)
        {
            return new(SendStatus.Unreachable, "The server took too long to answer");
        }
        catch (Exception e) when (e is HttpRequestException or InvalidOperationException)
        {
            return new(SendStatus.Unreachable, "Can't reach the server");
        }
    }

    private static SendResult Read(Connection connection, HttpResponseMessage res, string body)
    {
        JsonElement json = default;
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind == JsonValueKind.Object) json = doc.RootElement.Clone();
        }
        catch (JsonException) { }

        switch (res.StatusCode)
        {
            case HttpStatusCode.OK when Bool(json, "delivered") is { } delivered:
                Uri? page = Uri.TryCreate(Str(json, "url"), UriKind.Absolute, out var url) && connection.SameOrigin(url) ? url : null;
                return new(delivered ? SendStatus.Delivered : SendStatus.NoPageOpen, Url: page);
            case HttpStatusCode.Unauthorized:
                return new(SendStatus.Unauthorized, "Token rejected");
            case HttpStatusCode.Forbidden when json.ValueKind == JsonValueKind.Object:
                return new(SendStatus.Forbidden, "Your access was removed");
            case HttpStatusCode.RequestEntityTooLarge:
            case HttpStatusCode.UnprocessableEntity:
                var error = Str(json, "error") ?? "The server refused this list";
                return new(SendStatus.Rejected, error.Length > 200 ? error[..200] : error);
            case HttpStatusCode.TooManyRequests:
                var wait = res.Headers.RetryAfter?.Delta ?? DefaultRetry;
                return new(SendStatus.Busy, "Server busy, scan dropped", RetryAfter: wait > MaxRetry ? MaxRetry : wait);
            case HttpStatusCode.OK or HttpStatusCode.NotFound:
            case >= HttpStatusCode.Ambiguous and < HttpStatusCode.BadRequest:
                return new(SendStatus.Unreachable, "That address did not answer like a threat server");
            default:
                return new(SendStatus.Unreachable, $"Server error ({(int)res.StatusCode})");
        }
    }

    private static string? Str(JsonElement o, string name) =>
        o.ValueKind == JsonValueKind.Object && o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static bool? Bool(JsonElement o, string name) =>
        o.ValueKind == JsonValueKind.Object && o.TryGetProperty(name, out var v)
            ? v.ValueKind switch { JsonValueKind.True => true, JsonValueKind.False => false, _ => null } : null;
}
