using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http.Features;

namespace SelfHost;

internal static class SitePassword
{
    private const string Cookie = "sigame-access";

    public static void UseSitePassword(this WebApplication app, string publicUri)
    {
        var password = app.Configuration["AccessPassword"] ?? app.Configuration["ACCESS_PASSWORD"];
        if (string.IsNullOrEmpty(password)) return;
        if (password.Trim().Length < 8)
            throw new InvalidOperationException("AccessPassword must contain at least 8 characters.");

        var expected = SHA256.HashData(Encoding.UTF8.GetBytes(password));
        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        // A cookie made from a guessed password can be tried on each page, without the login limit.
        if (app.Configuration["PortalCookie"] is { Length: > 0 } && password.Length < 20)
            throw new InvalidOperationException("PortalCookie needs a random AccessPassword of at least 20 characters.");
        var portal = app.Configuration["PortalCookie"] is { Length: > 0 } name ? new PortalLogin(name, password, TimeProvider.System) : null;
        var https = new Uri(publicUri).Scheme == Uri.UriSchemeHttps;
        var attempts = new SlidingWindowRateLimiter(new()
        {
            PermitLimit = 30, Window = TimeSpan.FromMinutes(1), SegmentsPerWindow = 6, QueueLimit = 0
        });
        app.Lifetime.ApplicationStopped.Register(attempts.Dispose);

        app.Use(async (context, next) =>
        {
            var request = context.Request;
            var response = context.Response;
            if (request.Path == "/health" && HttpMethods.IsGet(request.Method))
            {
                await next();
                return;
            }

            response.Headers.CacheControl = "private, no-store";
            if (request.Path == "/_login" && HttpMethods.IsPost(request.Method))
            {
                using var lease = attempts.AttemptAcquire();
                if (!lease.IsAcquired)
                {
                    response.StatusCode = StatusCodes.Status429TooManyRequests;
                    return;
                }
                if (!request.HasJsonContentType() || request.ContentLength > 4096)
                {
                    response.StatusCode = StatusCodes.Status400BadRequest;
                    return;
                }
                if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
                    limit.MaxRequestBodySize = 4096;
                string? submitted;
                try { submitted = await request.ReadFromJsonAsync<string>(context.RequestAborted); }
                catch (System.Text.Json.JsonException) { submitted = null; }
                if (submitted is null || !CryptographicOperations.FixedTimeEquals(
                    expected, SHA256.HashData(Encoding.UTF8.GetBytes(submitted))))
                {
                    response.StatusCode = StatusCodes.Status401Unauthorized;
                    return;
                }
                response.Cookies.Append(Cookie, token, new CookieOptions
                {
                    HttpOnly = true, Secure = https || request.IsHttps, SameSite = SameSiteMode.Lax, Path = "/"
                });
                response.StatusCode = StatusCodes.Status204NoContent;
                return;
            }

            if (request.Cookies[Cookie] == token || portal?.Accepts(request.Cookies) == true)
            {
                await next();
                return;
            }
            response.StatusCode = StatusCodes.Status401Unauthorized;
            if (HttpMethods.IsGet(request.Method) && request.Headers.Accept.ToString().Contains("text/html"))
            {
                response.ContentType = "text/html; charset=utf-8";
                await response.WriteAsync(LoginPage, context.RequestAborted);
            }
        });
    }

    private const string LoginPage = """
        <!doctype html><html lang="ru"><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Вход в SIGame</title>
        <style>
        body{margin:0;display:grid;place-items:center;min-height:100svh;background:#101d44;color:white;font:18px system-ui}
        form{width:min(85vw,21rem);display:grid;gap:1rem}input,button{padding:.8rem;border:0;border-radius:.5rem;font:inherit}
        button{cursor:pointer;background:#ffda74;color:#101d44;font-weight:bold}output{min-height:3em}
        </style>
        <form method="post"><h1>SIGame</h1><label for="password">Пароль для входа на сайт</label>
        <input id="password" type="password" autocomplete="current-password" required autofocus>
        <button>Войти</button><output role="alert"></output></form>
        <script>
        const form = document.querySelector('form'), message = form.querySelector('output');
        form.onsubmit = async event => {
          event.preventDefault();
          try {
            const result = await fetch('/_login', {method:'POST', headers:{'Content-Type':'application/json'},
              body:JSON.stringify(form.querySelector('input').value)});
            if (result.ok) return location.reload();
            message.value = result.status === 429 ? 'Слишком много попыток. Повторите через минуту.' : 'Неверный пароль.';
          } catch { message.value = 'Нет связи с сервером. Попробуйте ещё раз.'; }
        };
        </script></html>
        """;
}

/// <summary>
/// Accepts a login on the games portal (github.com/regis13/games-portal) that uses the same password.
/// The cookie is "expiry.signature": Unix seconds and an HMAC-SHA256 with a key made from the password.
/// </summary>
public sealed class PortalLogin(string cookieName, string password, TimeProvider time)
{
    private readonly byte[] _key = HMACSHA256.HashData(Encoding.UTF8.GetBytes(password), "games-portal cookie key v1"u8);

    public bool Accepts(IRequestCookieCollection cookies) => IsValid(cookies[cookieName]);

    public bool IsValid(string? value)
    {
        if (value?.Split('.') is not [var expiry, var signature] ||
            !long.TryParse(expiry, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)) return false;
        var expected = Convert.ToBase64String(HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes(expiry)))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(expected), Encoding.UTF8.GetBytes(signature))
            && time.GetUtcNow().ToUnixTimeSeconds() < seconds;
    }
}
