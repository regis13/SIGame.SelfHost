namespace SelfHost;

/// <summary>
/// Public addresses of this server. The engine and all stored state use only <see cref="Primary"/>;
/// each connection sees the address it came through. Unknown Host headers get the primary address.
/// </summary>
public sealed class PublicOrigins
{
    private readonly Uri[] all;

    public PublicOrigins(string primary, string? aliases)
    {
        all = new[] { primary }
            .Concat((aliases ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .Select(value => new Uri(value.TrimEnd('/') + "/", UriKind.Absolute)).ToArray();
        if (all.Any(uri => uri.AbsolutePath != "/" || uri.Scheme != all[0].Scheme))
            throw new InvalidOperationException("Public addresses must have no path and must use the same scheme.");
    }

    public Uri Primary => all[0];
    public IReadOnlyList<Uri> All => all;

    public Uri For(HttpContext? context) => context is null ? Primary
        : all.FirstOrDefault(uri => string.Equals(uri.Authority, context.Request.Host.Value, StringComparison.OrdinalIgnoreCase)) ?? Primary;

    /// <summary>Replaces the primary host name in an outgoing text. Also covers URL-encoded links.</summary>
    public string ToClient(string text, Uri origin) => Replace(text, Primary, origin);

    /// <summary>Replaces the client's host name in an incoming text with the primary one.</summary>
    public string FromClient(string text, Uri origin) => Replace(text, origin, Primary);

    public GameInfo ToClient(GameInfo info, Uri origin) => info with { HostUri = origin.AbsoluteUri };

    private static string Replace(string text, Uri from, Uri to) => string.IsNullOrEmpty(text) || from == to ? text
        : text.Replace(from.Authority, to.Authority, StringComparison.OrdinalIgnoreCase);
}
