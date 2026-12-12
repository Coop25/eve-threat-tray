using System.Diagnostics.CodeAnalysis;

namespace LocalThreat.Core;

/// <summary>Where scans go. ToString leaves the token out.</summary>
public sealed record Connection(Uri Endpoint, string Token)
{
    public const string Prefix = "local-threat:";
    private const string V1 = Prefix + "v1:";
    private const string ScanPath = "/api/v1/scans";

    public string Host => Endpoint.IsDefaultPort ? Endpoint.Host : $"{Endpoint.Host}:{Endpoint.Port}";
    public Uri Page => new(Endpoint, "/");

    /// <summary>Parses "local-threat:v1:&lt;endpoint&gt;#&lt;token&gt;" from the Profile page.</summary>
    public static bool TryParse(string? text, [NotNullWhen(true)] out Connection? connection)
    {
        connection = null;
        text = text?.Trim() ?? "";
        if (!text.StartsWith(V1, StringComparison.Ordinal)) return false;
        var hash = text.LastIndexOf('#');
        return hash > 0 && TryCreate(text[V1.Length..hash], text[(hash + 1)..], out connection);
    }

    /// <summary>
    /// Connects to what the user typed: "threat.example.com", any page's address
    /// on the server, or the endpoint from the Profile page. Null, with the
    /// reason, when it can't be used.
    /// </summary>
    public static Connection? FromInput(string? address, string? token, out string error)
    {
        error = "";
        address = address?.Trim() ?? "";
        token = token?.Trim() ?? "";
        if (address.StartsWith(Prefix, StringComparison.Ordinal) && TryParse(address, out var pasted)) return pasted;
        if (address.Length == 0)
        {
            error = "Enter your server's address.";
            return null;
        }
        if (!address.Contains("://")) address = "https://" + address;
        if (!Uri.TryCreate(address, UriKind.Absolute, out var uri) || uri.Host.Length == 0 || uri.Scheme is not ("https" or "http"))
        {
            error = "That is not a server address. It looks like threat.example.com.";
            return null;
        }
        if (uri.Scheme == Uri.UriSchemeHttp && !uri.IsLoopback)
        {
            error = "The address must start with https://, so your token is not sent in the open.";
            return null;
        }
        if (token.Length == 0)
        {
            error = "Enter your token.";
            return null;
        }
        if (TryCreate(uri.GetLeftPart(UriPartial.Authority) + ScanPath, token, out var connection)) return connection;
        error = "That token can't be used. Copy it again from your server's Profile page.";
        return null;
    }

    public static bool TryCreate(string? endpoint, string? token, [NotNullWhen(true)] out Connection? connection)
    {
        connection = null;
        if (string.IsNullOrEmpty(token) || token.Length > 512 || token.Any(c => c is <= ' ' or > '~')) return false;
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri)) return false;
        if (uri.Scheme != Uri.UriSchemeHttps && !(uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)) return false;
        if (uri.UserInfo.Length > 0 || uri.Fragment.Length > 0) return false;
        connection = new Connection(uri, token);
        return true;
    }

    public bool SameOrigin(Uri other) =>
        Uri.Compare(Endpoint, other, UriComponents.SchemeAndServer, UriFormat.SafeUnescaped, StringComparison.OrdinalIgnoreCase) == 0;

    public override string ToString() => Host;
}
