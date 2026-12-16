// Modified by sekiya-sato.
// Based on Sakana Code, licensed under Apache-2.0.
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.WebUtilities;

namespace SakanaAuth;

internal sealed record OpenAiEndpoints(Uri Issuer, Uri Authorization, Uri Tokens, Uri Jwks, Uri Api)
{
    public static OpenAiEndpoints Production { get; } = new(
        new("https://auth.openai.com"), new("https://auth.openai.com/api/accounts/authorize"),
        new("https://auth.openai.com/api/accounts/oauth/token"), new("https://auth.openai.com/.well-known/jwks.json"),
        new("https://api.openai.com/v1/"));

    public string Resource => Api.AbsoluteUri.TrimEnd('/');
}

internal sealed record AuthorizationResult(string Code, string ClientId);

internal sealed class ChatGptLogin(HttpClient http, OpenAiEndpoints endpoints)
{
    private const string Scopes = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct";
    private const string CallbackPath = "/auth/callback";
    private const string PlanScope = "chatgpt.tokens.use.direct";

    public async Task<LoginTokens> SignInAsync(string hostId, bool paste, CancellationToken cancellation)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(TimeSpan.FromMinutes(10));
        var ct = timeout.Token;
        var state = RandomSecret();
        var nonce = RandomSecret();
        var verifier = RandomSecret();
        var pending = new TaskCompletionSource<AuthorizationResult>(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var browserListener = Loopback.Create();
        MapCallback(browserListener, pending, state, paste);
        await browserListener.StartAsync(ct);
        var redirect = Redirect(browserListener);
        var url = AuthorizationUrl(hostId, redirect, state, nonce, verifier);
        Console.WriteLine($"ブラウザで ChatGPT にサインインしてください。\n{url}");
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
        catch (System.ComponentModel.Win32Exception) { /* The printed URL can be opened manually. */ }

        Console.WriteLine(paste
            ? "認可後の URL 全体をここに貼り付けて Enter を押してください。"
            : "自動で戻れない場合は P を押して、認可後の URL 全体を貼り付けてください。");
        var result = await WaitAsync(pending, redirect, state, paste, ct);
        return await ExchangeAsync(result, redirect, verifier, nonce, ct);
    }

    internal async Task<LoginTokens> ExchangeAsync(AuthorizationResult result, Uri redirect,
        string verifier, string nonce, CancellationToken ct)
    {
        var reply = await RequestTokensAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = result.ClientId,
            ["code"] = result.Code,
            ["redirect_uri"] = redirect.AbsoluteUri,
            ["code_verifier"] = verifier,
            ["resource"] = endpoints.Resource
        }, ct);
        return await ValidateAsync(reply, result.ClientId, nonce, null, ct);
    }

    internal string AuthorizationUrl(string hostId, Uri redirect, string state, string nonce, string verifier) =>
        QueryHelpers.AddQueryString(endpoints.Authorization.AbsoluteUri, new Dictionary<string, string?>
        {
            ["client_id"] = "dynamic_agent_client",
            ["agent_name_hint"] = "SakanaCode",
            ["ext_agent_host_id"] = hostId,
            ["response_type"] = "code",
            ["redirect_uri"] = redirect.AbsoluteUri,
            ["scope"] = Scopes,
            ["resource"] = endpoints.Resource,
            ["state"] = state,
            ["nonce"] = nonce,
            ["code_challenge_method"] = "S256",
            ["code_challenge"] = WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)))
        });

    private static Uri Redirect(WebApplication app) => new(new Uri(app.Urls.Single()), CallbackPath);

    internal static void MapCallback(WebApplication app, TaskCompletionSource<AuthorizationResult> pending,
        string state, bool paste)
    {
        app.MapGet(CallbackPath, (HttpRequest request) =>
        {
            if (paste)
                return Results.Text("CLI にアドレスバーの URL を貼り付けてください。");
            var result = Submit(pending, Redirect(app), request.GetEncodedUrl(), state);
            return Results.Text(result ? "認可結果を受信しました。CLI に戻ってください。" : "認可 URL が一致しません。");
        });
    }

    private static async Task<AuthorizationResult> WaitAsync(TaskCompletionSource<AuthorizationResult> pending,
        Uri redirect, string state, bool paste, CancellationToken cancellation)
    {
        var input = new StringBuilder();
        while (!pending.Task.IsCompleted)
        {
            cancellation.ThrowIfCancellationRequested();
            if (Console.KeyAvailable)
            {
                var key = Console.ReadKey(intercept: true);
                if (key.Key == ConsoleKey.Escape)
                    throw new OperationCanceledException();
                if (paste && key.Key == ConsoleKey.Enter)
                {
                    if (!Submit(pending, redirect, input.ToString(), state))
                        Console.WriteLine("認可 URL が一致しません。URL 全体を貼り付け直してください。");
                    input.Clear();
                }
                else if (paste)
                    Input.EditSecret(input, key, limit: 8192);
                else if (key.Key == ConsoleKey.P)
                {
                    paste = true;
                    Console.WriteLine("認可後の URL 全体を貼り付けて Enter を押してください。");
                }
            }
            else
                await Task.WhenAny(pending.Task, Task.Delay(40, cancellation));
        }
        return await pending.Task;
    }

    internal static bool Submit(TaskCompletionSource<AuthorizationResult> pending, Uri redirect, string input, string state)
    {
        if (!Uri.TryCreate(input.Trim(), UriKind.Absolute, out var uri) || uri.Scheme != redirect.Scheme ||
            uri.Host != redirect.Host || uri.Port != redirect.Port || uri.AbsolutePath != redirect.AbsolutePath ||
            uri.UserInfo.Length != 0 || uri.Fragment.Length != 0)
            return false;

        var query = QueryHelpers.ParseQuery(uri.Query);
        if (!query.TryGetValue("state", out var returned) || returned.Count != 1 ||
            !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(state), Encoding.UTF8.GetBytes(returned.ToString())))
            return false;
        if (query.ContainsKey("error"))
            return pending.TrySetException(new InvalidOperationException("ChatGPT の認可が取り消されたか拒否されました。"));

        if (!query.TryGetValue("code", out var code) || !query.TryGetValue("client_id", out var client) ||
            code.Count != 1 || client.Count != 1 || string.IsNullOrWhiteSpace(code[0]) ||
            string.IsNullOrWhiteSpace(client[0]) || client[0] == "dynamic_agent_client")
            return false;
        return pending.TrySetResult(new AuthorizationResult(code[0]!, client[0]!));
    }

    public async Task<LoginTokens> RefreshAsync(LoginTokens previous, CancellationToken cancellation)
    {
        var reply = await RequestTokensAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = previous.ClientId,
            ["refresh_token"] = previous.RefreshToken,
            ["resource"] = endpoints.Resource
        }, cancellation);
        return await ValidateAsync(reply, previous.ClientId, null, previous, cancellation);
    }

    private async Task<JsonObject> RequestTokensAsync(Dictionary<string, string> fields, CancellationToken cancellation)
    {
        using var form = new FormUrlEncodedContent(fields);
        using var response = await http.PostAsync(endpoints.Tokens, form, cancellation);
        if (!response.IsSuccessStatusCode)
        {
            var error = await response.Content.ReadFromJsonAsync<JsonObject>(cancellationToken: cancellation);
            if (error?["error"] is JsonValue code && code.TryGetValue<string>(out var name) && name == "invalid_grant")
                throw new InvalidOperationException("ChatGPT の認可の有効期限が切れました。login から再認証してください。");
            throw new HttpRequestException($"ChatGPT のトークン交換に失敗しました (HTTP {(int)response.StatusCode})。");
        }
        return await response.Content.ReadFromJsonAsync<JsonObject>(cancellationToken: cancellation)
            ?? throw new InvalidDataException("ChatGPT のトークン応答が空です。");
    }

    private async Task<LoginTokens> ValidateAsync(JsonObject reply, string clientId, string? nonce,
        LoginTokens? previous, CancellationToken cancellation)
    {
        var scope = (string?)reply["scope"];
        if ((scope is null && previous is null) ||
            (scope is not null && !scope.Split(' ', StringSplitOptions.RemoveEmptyEntries).Contains(PlanScope)))
            throw new InvalidOperationException("ChatGPT プランでの利用が許可されていません。");

        var newId = (string?)reply["id_token"];
        var idToken = newId ?? previous?.IdToken ?? throw new InvalidDataException("ID トークンがありません。");
        var subject = newId is null ? previous!.Subject : await VerifyIdentityAsync(newId, clientId, nonce, cancellation);
        if (previous is not null && previous.Subject != subject)
            throw new InvalidDataException("更新後の ChatGPT アカウントが一致しません。");

        if (!string.Equals((string?)reply["token_type"], "Bearer", StringComparison.OrdinalIgnoreCase) ||
            (int?)reply["expires_in"] is not > 0)
            throw new InvalidDataException("ChatGPT のトークン応答が不正です。");
        var expiration = DateTimeOffset.UtcNow.AddSeconds((int)reply["expires_in"]!);
        var refreshAfter = ReadTimestamp(reply["earliest_refresh_at"]) ?? DateTimeOffset.MinValue;
        return new LoginTokens(clientId, subject, idToken, Required(reply, "access_token"),
            Required(reply, "refresh_token"), expiration, refreshAfter);
    }

    private async Task<string> VerifyIdentityAsync(string token, string clientId, string? nonce, CancellationToken cancellation)
    {
        var jwt = token.Split('.');
        if (jwt.Length != 3)
            throw new InvalidDataException("ID トークンが不正です。");
        var header = JsonNode.Parse(WebEncoders.Base64UrlDecode(jwt[0]))!.AsObject();
        if ((string?)header["alg"] != "RS256")
            throw new InvalidDataException("ID トークンの署名方式を検証できません。");
        var set = await http.GetFromJsonAsync<JsonObject>(endpoints.Jwks, cancellation);
        string keyId = Required(header, "kid");
        var key = set?["keys"]?.AsArray().OfType<JsonObject>().FirstOrDefault(candidate =>
            (string?)candidate["kid"] == keyId && (string?)candidate["kty"] == "RSA")
            ?? throw new InvalidDataException("ID トークンの署名鍵が見つかりません。");
        using var rsa = RSA.Create(new RSAParameters
        {
            Modulus = WebEncoders.Base64UrlDecode(Required(key, "n")),
            Exponent = WebEncoders.Base64UrlDecode(Required(key, "e"))
        });
        if (!rsa.VerifyData(Encoding.ASCII.GetBytes(jwt[0] + "." + jwt[1]), WebEncoders.Base64UrlDecode(jwt[2]),
                HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
            throw new InvalidDataException("ID トークンの署名が一致しません。");
        var claims = JsonNode.Parse(WebEncoders.Base64UrlDecode(jwt[1]))!.AsObject();
        bool audience = claims["aud"] is JsonArray values
            ? values.Any(value => (string?)value == clientId) && (values.Count == 1 || (string?)claims["azp"] == clientId)
            : (string?)claims["aud"] == clientId;
        if (!audience || (string?)claims["iss"] != endpoints.Issuer.AbsoluteUri.TrimEnd('/') ||
            ((long?)claims["exp"] ?? 0) <= DateTimeOffset.UtcNow.ToUnixTimeSeconds() ||
            (nonce is not null && (string?)claims["nonce"] != nonce))
            throw new InvalidDataException("ID トークンの認証情報が一致しません。");
        return Required(claims, "sub");
    }

    private static DateTimeOffset? ReadTimestamp(JsonNode? timestamp)
    {
        if (timestamp is JsonValue value && value.TryGetValue<long>(out var seconds))
            return DateTimeOffset.FromUnixTimeSeconds(seconds);
        return DateTimeOffset.TryParse((string?)timestamp, out var parsed) ? parsed : null;
    }

    private static string Required(JsonObject node, string key) =>
        (string?)node[key] is { Length: > 0 } value ? value : throw new InvalidDataException($"ChatGPT 応答に {key} がありません。");

    internal static string RandomSecret() => WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
}
