// Modified by sekiya-sato.
// Based on Sakana Code, licensed under Apache-2.0.
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace SakanaAuth;

internal sealed class ResponsesRelay(HttpClient http, ProfileStore store, ChatGptLogin login,
    OpenAiEndpoints openAi, Uri sakanaApi)
{
    public async Task ActivateSakanaAsync(string key, CancellationToken cancellation)
    {
        await ListAsync(Provider.Sakana, key, cancellation);
        await store.EditAsync(profile => Task.FromResult((profile with { Active = Provider.Sakana, SakanaKey = key }, true)),
            cancellation);
    }

    public async Task ActivateChatGptAsync(LoginTokens tokens, CancellationToken cancellation)
    {
        await ListAsync(Provider.ChatGpt, tokens.AccessToken, cancellation);
        await store.EditAsync(profile => Task.FromResult((profile with { Active = Provider.ChatGpt, ChatGpt = tokens }, true)),
            cancellation);
    }

    public async Task<JsonArray> ListAsync(Provider provider, CancellationToken cancellation)
        => await ListAsync(provider, await CredentialAsync(provider, cancellation), cancellation);

    private async Task<JsonArray> ListAsync(Provider provider, string credential, CancellationToken cancellation)
    {
        using var response = await SendAsync(provider, credential, "models", null, cancellation);
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException($"モデル一覧を取得できません (HTTP {(int)response.StatusCode})。");
        return (await ReadModelsAsync(provider, response, cancellation))["data"]!.AsArray();
    }

    public void Map(WebApplication app, Provider provider, string localKey)
    {
        app.MapGet("/v1/models", (HttpContext ctx) => ForwardAsync(ctx, provider, localKey, "models"));
        app.MapPost("/v1/responses", (HttpContext ctx) => ForwardAsync(ctx, provider, localKey, "responses"));
    }

    private async Task ForwardAsync(HttpContext ctx, Provider provider, string localKey, string endpoint)
    {
        var supplied = ctx.Request.Headers.Authorization.ToString();
        if (!CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(supplied), Encoding.UTF8.GetBytes("Bearer " + localKey)))
        {
            ctx.Response.StatusCode = 401;
            return;
        }

        var cancellation = ctx.RequestAborted;
        try
        {
            JsonObject? payload = null;
            if (endpoint == "responses")
            {
                payload = await ctx.Request.ReadFromJsonAsync<JsonObject>(cancellation);
                if (payload is null)
                {
                    await ErrorAsync(ctx, 400, "リクエスト本文を読み取れません。");
                    return;
                }
                if (provider == Provider.ChatGpt)
                    AdaptRequest(payload);
            }
            var credential = await CredentialAsync(provider, cancellation);
            using var first = await SendAsync(provider, credential, endpoint, payload, cancellation);
            if (provider == Provider.ChatGpt && first.StatusCode == HttpStatusCode.Unauthorized)
            {
                var replacement = await CredentialAsync(provider, cancellation, credential);
                if (replacement != credential)
                {
                    using var retry = await SendAsync(provider, replacement, endpoint, payload, cancellation);
                    await WriteAsync(ctx, provider, endpoint, retry, cancellation);
                    return;
                }
            }
            await WriteAsync(ctx, provider, endpoint, first, cancellation);
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
        catch (InvalidOperationException error) when (!ctx.Response.HasStarted)
        {
            await ErrorAsync(ctx, 401, error.Message);
        }
        catch (Exception error) when (!ctx.Response.HasStarted &&
            error is HttpRequestException or IOException or System.Text.Json.JsonException or OperationCanceledException)
        {
            await ErrorAsync(ctx, 502, "接続先から正常な応答を受信できませんでした。");
        }
    }

    private Task<string> CredentialAsync(Provider provider, CancellationToken cancellation, string? rejected = null) =>
        store.EditAsync(async profile =>
        {
            if (provider == Provider.Sakana)
                return (profile, profile.SakanaKey ?? throw LoginRequired());

            var tokens = profile.ChatGpt ?? throw LoginRequired();
            var now = DateTimeOffset.UtcNow;
            bool renew = rejected is null ? tokens.ExpiresAt <= now.AddMinutes(2) : rejected == tokens.AccessToken;
            if (renew && now >= tokens.RefreshAfter)
            {
                tokens = await login.RefreshAsync(tokens, cancellation);
                profile = profile with { ChatGpt = tokens };
            }
            return (profile, tokens.AccessToken);
        }, cancellation);

    private static InvalidOperationException LoginRequired() => new("login で認証してください。");

    private async Task<HttpResponseMessage> SendAsync(Provider provider, string credential,
        string endpoint, JsonObject? payload, CancellationToken cancellation)
    {
        using var request = new HttpRequestMessage(payload is null ? HttpMethod.Get : HttpMethod.Post,
            new Uri(provider == Provider.ChatGpt ? openAi.Api : sakanaApi, endpoint));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", credential);
        request.Headers.UserAgent.ParseAdd("SakanaCode-Auth/1.0");
        if (provider == Provider.Sakana && endpoint == "models")
            request.Headers.Add("X-Sakana-Include-Model-Metadata", "true");
        if (payload is not null)
            request.Content = JsonContent.Create(payload);
        return await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellation);
    }

    internal static void AdaptRequest(JsonObject payload)
    {
        payload.Remove("metadata");
        payload.Remove("previous_response_id");
        payload["store"] = false;
        payload["stream"] = true;
        // The API needs encrypted reasoning when replaying a stateless turn.
        payload["include"] = new JsonArray(JsonValue.Create("reasoning.encrypted_content"));
        foreach (var item in payload["input"]!.AsArray().OfType<JsonObject>())
        {
            if ((string?)item["role"] == "system")
                item["role"] = "developer";
            if ((string?)item["type"] == "function_call" && item["namespace"] is null)
                item["namespace"] = "sakana";
        }

        if (payload["tools"] is not JsonArray tools)
            return;
        var functions = new JsonArray();
        var adapted = new JsonArray();
        foreach (var tool in tools.OfType<JsonObject>())
        {
            if ((string?)tool["type"] is "function" or "custom")
            {
                var clone = tool.DeepClone().AsObject();
                if ((string?)clone["type"] == "function")
                    clone["strict"] = false;
                functions.Add(clone);
            }
            else if ((string?)tool["type"] == "web_search")
                adapted.Add(tool.DeepClone());
        }
        if (functions.Count > 0)
            adapted.Add(new JsonObject
            {
                ["type"] = "namespace",
                ["name"] = "sakana",
                ["description"] = "Tools executed by the Sakana Code client.",
                ["tools"] = functions
            });
        if (adapted.Count == 0)
            payload.Remove("tools");
        else
            payload["tools"] = adapted;
    }

    private static async Task<JsonObject> ReadModelsAsync(Provider provider, HttpResponseMessage reply, CancellationToken cancellation)
    {
        var catalog = await reply.Content.ReadFromJsonAsync<JsonObject>(cancellationToken: cancellation)
            ?? throw new InvalidDataException("モデル一覧が空です。");
        if (provider == Provider.Sakana && catalog["data"] is JsonArray { Count: > 0 })
            return catalog;
        if (provider == Provider.ChatGpt && catalog["models"] is JsonArray models)
        {
            var available = new JsonArray();
            foreach (var model in models.OfType<JsonObject>())
            {
                if ((string?)model["visibility"] == "list" && (bool?)model["supported_in_api"] != false &&
                    (string?)model["slug"] is { Length: > 0 } id)
                    available.Add(new JsonObject
                    {
                        ["id"] = id,
                        ["context_window"] = model["context_window"]?.DeepClone()
                    });
            }
            if (available.Count > 0)
                return new JsonObject { ["data"] = available };
        }
        throw new InvalidDataException("このアカウントで利用できるモデルがありません。");
    }

    private static async Task WriteAsync(HttpContext ctx, Provider provider, string endpoint,
        HttpResponseMessage reply, CancellationToken cancellation)
    {
        if (reply.IsSuccessStatusCode && endpoint == "models")
        {
            await ctx.Response.WriteAsJsonAsync(await ReadModelsAsync(provider, reply, cancellation), cancellation);
            return;
        }
        ctx.Response.StatusCode = (int)reply.StatusCode;
        ctx.Response.ContentType = reply.Content.Headers.ContentType?.ToString() ?? "application/json";
        if (reply.Headers.RetryAfter is { } retryAfter)
            ctx.Response.Headers.RetryAfter = retryAfter.ToString();
        await ctx.Response.StartAsync(cancellation);
        await using var stream = await reply.Content.ReadAsStreamAsync(cancellation);
        var buffer = new byte[16 * 1024];
        for (int count; (count = await stream.ReadAsync(buffer, cancellation)) > 0;)
        {
            await ctx.Response.Body.WriteAsync(buffer.AsMemory(0, count), cancellation);
            await ctx.Response.Body.FlushAsync(cancellation);
        }
    }

    private static Task ErrorAsync(HttpContext ctx, int status, string message)
    {
        ctx.Response.StatusCode = status;
        return ctx.Response.WriteAsJsonAsync(new { error = new { message } }, ctx.RequestAborted);
    }
}
