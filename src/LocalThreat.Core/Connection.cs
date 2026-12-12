using System.Diagnostics.CodeAnalysis;

namespace LocalThreat.Core;

/// <summary>Where scans go. ToString leaves the token out.</summary>
public sealed record Connection(Uri Endpoint, string Token)
{
    public const string Prefix = "local-threat:";
    private const string V1 = Prefix + "v1:";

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
