// Modified by sekiya-sato.
// Based on Sakana Code, licensed under Apache-2.0.
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using SakanaAuth;

try
{
    await ExerciseAsync();
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine(error);
    return 1;
}

static async Task ExerciseAsync()
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
    var cancellation = timeout.Token;
    using var http = new HttpClient();
    using var signing = RSA.Create(2048);
    var parameters = signing.ExportParameters(false);
    const string clientId = "oaiapp_mock";
    const string nonce = "fixture-nonce";
    const string verifier = "fixture-verifier";
    const string state = "fixture-state";
    var redirect = new Uri("http://127.0.0.1:9876/auth/callback");
    var pasted = new TaskCompletionSource<AuthorizationResult>();
    Assert(!ChatGptLogin.Submit(pasted, redirect, redirect + "?state=wrong&code=abc&client_id=" + clientId, state),
        "different state must be rejected");
    Assert(!ChatGptLogin.Submit(pasted, redirect, redirect + "?state=" + state + "&code=abc", state),
        "issued client id is required");
    Assert(!ChatGptLogin.Submit(pasted, redirect, "http://127.0.0.1:9877/auth/callback?state=" + state + "&code=abc&client_id=" + clientId, state),
        "different callback address must be rejected");
    Assert(ChatGptLogin.Submit(pasted, redirect, redirect + "?state=" + state + "&code=abc&client_id=" + clientId, state),
        "valid pasted URL accepted");
    var denied = new TaskCompletionSource<AuthorizationResult>();
    Assert(ChatGptLogin.Submit(denied, redirect, redirect + "?state=" + state + "&error=access_denied", state), "denial received");
    try
    {
        await denied.Task;
        throw new Exception("denial must fail");
    }
    catch (InvalidOperationException) { }
    await using (var browser = Loopback.Create())
    {
        var automatic = new TaskCompletionSource<AuthorizationResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        ChatGptLogin.MapCallback(browser, automatic, state, paste: false);
        await browser.StartAsync(cancellation);
        var callbackUrl = new Uri(new Uri(browser.Urls.Single()), "/auth/callback");
        using var response = await http.GetAsync(callbackUrl + "?state=" + state + "&code=abc&client_id=" + clientId, cancellation);
        Assert(response.IsSuccessStatusCode && await automatic.Task.WaitAsync(cancellation) == await pasted.Task,
            "browser callback and paste dispatch the same authorization result");
    }

    await using var upstream = Loopback.Create();
    string jwt = "";
    int refreshes = 0;
    int sakanaRequests = 0;
    int openAiRequests = 0;
    int toolResults = 0;
    int webUiRequests = 0;
    upstream.MapGet("/keys", () => Results.Json(new { keys = new[]
    {
        new { kid = "test-key", kty = "RSA", n = WebEncoders.Base64UrlEncode(parameters.Modulus!),
            e = WebEncoders.Base64UrlEncode(parameters.Exponent!) }
    } }));
    upstream.MapPost("/token", async (HttpRequest request) =>
    {
        var form = await request.ReadFormAsync(cancellation);
        Assert(form["client_id"] == clientId, "code exchange must use the issued client");
        if (form["grant_type"] == "refresh_token")
        {
            Assert(form["refresh_token"] == "openai-refresh", "refresh uses saved secret");
            Interlocked.Increment(ref refreshes);
            return Results.Json(new { access_token = "openai-renewed", refresh_token = "openai-rotated",
                expires_in = 3600, token_type = "Bearer" });
        }
        Assert(form["code"] == "abc" && form["code_verifier"] == verifier && form["redirect_uri"] == redirect.AbsoluteUri,
            "exchange uses the exact authorization attempt");
        return Results.Json(new { access_token = "openai-initial", refresh_token = "openai-refresh", id_token = jwt,
            expires_in = 3600, token_type = "Bearer", scope = "chatgpt.tokens.use.direct" });
    });
    upstream.MapGet("/openai/models", (HttpRequest request) =>
        request.Headers.Authorization.ToString().StartsWith("Bearer openai-", StringComparison.Ordinal)
            ? Results.Json(new { models = new[] { new { slug = "openai-test", visibility = "list", supported_in_api = true } } })
            : Results.Unauthorized());
    upstream.MapGet("/sakana/models", (HttpRequest request) => request.Headers.Authorization == "Bearer sakana-fixture"
        ? Results.Json(new { data = new[] { new { id = "sakana-test" } } }) : Results.Unauthorized());
    upstream.MapPost("/openai/responses", async (HttpContext context) =>
    {
        Assert(context.Request.Headers.Authorization == "Bearer openai-renewed", "fresh OpenAI token reached the API");
        var body = (await context.Request.ReadFromJsonAsync<JsonObject>(cancellation))!;
        Assert((string?)body["model"] == "openai-test" && (bool?)body["store"] == false && !body.ContainsKey("metadata"),
            "OpenAI payload follows ChatGPT plan restrictions");
        Assert(body["input"]!.AsArray().All(item => (string?)item?["role"] != "system"), "developer role used");
        var tools = body["tools"]!.AsArray().SelectMany(tool => tool!["tools"]!.AsArray()).ToArray();
        var readFile = tools.First(tool => (string?)tool?["name"] == "read_file");
        var needed = (Interlocked.Increment(ref openAiRequests) == 1);
        if (needed)
        {
            string item = JsonSerializer.Serialize(new { type = "function_call", @namespace = "sakana",
                name = (string?)readFile!["name"], call_id = "test-call", arguments = """{"path":"sample.txt"}""" });
            await StreamAsync(context,
                $$"""{"type":"response.output_item.done","output_index":0,"item":{{item}}}""",
                """{"type":"response.completed","response":{"id":"fixture-openai-tool","status":"completed"}}""");
            return;
        }
        var output = body["input"]!.AsArray().FirstOrDefault(item => (string?)item?["type"] == "function_call_output");
        Assert(output is not null && ((string?)output["output"])!.Contains("Sakana fixture from disk"), "file result replay");
        Interlocked.Increment(ref toolResults);
        await CompleteAsync(context, "OpenAI mock response");
    });
    upstream.MapPost("/sakana/responses", async (HttpContext context) =>
    {
        Assert(context.Request.Headers.Authorization == "Bearer sakana-fixture", "Sakana key reached only the Sakana API");
        var body = (await context.Request.ReadFromJsonAsync<JsonObject>(cancellation))!;
        Assert((string?)body["model"] == "sakana-test" && body.ContainsKey("metadata"), "Sakana payload retained");
        Interlocked.Increment(ref sakanaRequests);
        await CompleteAsync(context, "Sakana AI mock response");
    });
    upstream.MapGet("/webui/openai/models", (HttpRequest request) => request.Headers.Authorization == "Bearer webui-fixture"
        ? Results.Json(new { data = new[] { new { id = "qwen3.5-2b" }, new { id = "qwen3-8b" } } })
        : Results.Unauthorized());
    upstream.MapGet("/updated/openai/models", (HttpRequest request) => request.Headers.Authorization == "Bearer webui-updated"
        ? Results.Json(new { data = new[] { new { id = "qwen3-8b" } } }) : Results.Unauthorized());
    upstream.MapPost("/webui/openai/responses", async (HttpContext context) =>
    {
        Assert(context.Request.Headers.Authorization == "Bearer webui-fixture", "Open WebUI receives its own key");
        var body = (await context.Request.ReadFromJsonAsync<JsonObject>(cancellation))!;
        var expectedModel = Interlocked.Increment(ref webUiRequests) == 1 ? "qwen3.5-2b" : "qwen3-8b";
        Assert((string?)body["model"] == expectedModel && (bool?)body["stream"] == true, "WebUI saved model and per-run override");
        Assert(!body.ContainsKey("reasoning") && body.ContainsKey("metadata"), "WebUI receives the verified CLI request format");
        await CompleteAsync(context, "Open WebUI mock response");
    });
    upstream.MapPost("/updated/openai/responses", async (HttpContext context) =>
    {
        Assert(context.Request.Headers.Authorization == "Bearer webui-updated", "updated URL receives the updated key");
        var body = (await context.Request.ReadFromJsonAsync<JsonObject>(cancellation))!;
        Assert((string?)body["model"] == "qwen3-8b", "new saved WebUI model selected");
        Interlocked.Increment(ref webUiRequests);
        await CompleteAsync(context, "Updated Open WebUI mock response");
    });
    await upstream.StartAsync(cancellation);
    var root = new Uri(upstream.Urls.Single());
    var webUiBase = OpenWebUiSettings.NormalizeApiBase(new Uri(root, "/webui").AbsoluteUri);
    var updatedBase = OpenWebUiSettings.NormalizeApiBase(new Uri(root, "/updated/openai/").AbsoluteUri);
    Assert(webUiBase == new Uri(root, "/webui/openai/") && updatedBase == new Uri(root, "/updated/openai/"),
        "Open WebUI URLs accept both the host path and full API base");
    var endpoints = new OpenAiEndpoints(root, new(root, "/authorize"), new(root, "/token"), new(root, "/keys"), new(root, "/openai/"));
    var login = new ChatGptLogin(http, endpoints);
    var authorization = login.AuthorizationUrl("urn:uuid:fixture", redirect, state, nonce, verifier);
    var argsSent = QueryHelpers.ParseQuery(new Uri(authorization).Query);
    Assert(argsSent["client_id"] == "dynamic_agent_client" && argsSent["code_challenge_method"] == "S256" &&
        argsSent["redirect_uri"] == redirect.AbsoluteUri, "registered browser flow");

    var claims = $"{Encode(new { alg = "RS256", kid = "test-key" })}.{Encode(new
    {
        iss = root.AbsoluteUri.TrimEnd('/'), aud = clientId, exp = DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds(), nonce, sub = "subject"
    })}";
    jwt = $"{claims}.{WebEncoders.Base64UrlEncode(signing.SignData(Encoding.ASCII.GetBytes(claims), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))}";
    var tokens = await login.ExchangeAsync(await pasted.Task, redirect, verifier, nonce, cancellation);
    Assert(tokens.Subject == "subject", "signature, audience, nonce and subject validated");

    var home = Directory.CreateTempSubdirectory("sakana-auth-test-").FullName;
    try
    {
        var workspace = Directory.CreateDirectory(Path.Combine(home, "workspace")).FullName;
        File.WriteAllText(Path.Combine(workspace, "sample.txt"), "Sakana fixture from disk");
        var store = new ProfileStore(home);
        var relay = new ResponsesRelay(http, store, login, endpoints, new Uri(root, "/sakana/"));
        Assert((await store.ReadAsync(cancellation)).Active is null, "first launch has no selection");
        File.WriteAllBytes(Path.Combine(home, "credentials.dpapi"),
            Dpapi.Transform("""{"HostId":"urn:uuid:legacy","Active":0,"SakanaKey":"sakana-fixture"}"""u8.ToArray(), encrypt: true));
        var legacy = await store.ReadAsync(cancellation);
        Assert(legacy.Active == Provider.Sakana && legacy.OpenWebUi is null, "previous credential format still works");
        await relay.ActivateSakanaAsync("sakana-fixture", cancellation);
        Assert((await store.ReadAsync(cancellation)).Active == Provider.Sakana, "initial Sakana sign-in");
        await RunSakanaAsync(Provider.Sakana, relay, home, workspace, cancellation);
        try
        {
            await relay.ActivateSakanaAsync("invalid", cancellation);
            throw new Exception("invalid key must fail");
        }
        catch (HttpRequestException) { }
        Assert((await store.ReadAsync(cancellation)).SakanaKey == "sakana-fixture", "failed replacement preserves credential");
        await relay.ActivateChatGptAsync(tokens with { ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(-1) }, cancellation);
        Assert((await store.ReadAsync(cancellation)).Active == Provider.ChatGpt, "switch Sakana to ChatGPT");
        await RunSakanaAsync(Provider.ChatGpt, relay, home, workspace, cancellation);
        Assert(refreshes == 1 && (await store.ReadAsync(cancellation)).ChatGpt?.RefreshToken == "openai-rotated",
            "concurrent model and response requests share one rotated token");

        await relay.ConfigureOpenWebUiAsync(webUiBase, "webui-fixture", models =>
        {
            Assert(models.SequenceEqual(["qwen3.5-2b", "qwen3-8b"]), "Open WebUI model list available for selection");
            return Task.FromResult("qwen3.5-2b");
        }, cancellation);
        var beforeUpdate = await store.ReadAsync(cancellation);
        Assert(beforeUpdate.Active == Provider.OpenWebUi, "switch ChatGPT to Open WebUI");
        await RunSakanaAsync(Provider.OpenWebUi, relay, home, workspace, cancellation);
        await RunSakanaAsync(Provider.OpenWebUi, relay, home, workspace, cancellation, "--model", "qwen3-8b");
        try
        {
            await relay.ConfigureOpenWebUiAsync(updatedBase, "invalid", _ => Task.FromResult("qwen3-8b"), cancellation);
            throw new Exception("invalid WebUI key must fail");
        }
        catch (HttpRequestException) { }
        try
        {
            await relay.ConfigureOpenWebUiAsync(updatedBase, "webui-updated", _ => Task.FromResult("missing"), cancellation);
            throw new Exception("unknown WebUI model must fail");
        }
        catch (InvalidOperationException) { }
        Assert(await store.ReadAsync(cancellation) == beforeUpdate, "WebUI connection, key and model survive rejected changes");
        await relay.ConfigureOpenWebUiAsync(updatedBase, "webui-updated", models => Task.FromResult(models.Single()), cancellation);
        await RunSakanaAsync(Provider.OpenWebUi, relay, home, workspace, cancellation);
        await relay.ActivateSakanaAsync("sakana-fixture", cancellation);
        var finalProfile = await store.ReadAsync(cancellation);
        Assert(finalProfile.Active == Provider.Sakana && finalProfile.ChatGpt?.RefreshToken == "openai-rotated" &&
            finalProfile.OpenWebUi?.Model == "qwen3-8b", "switch back to Sakana and keep the other logins saved");
        await RunSakanaAsync(Provider.Sakana, relay, home, workspace, cancellation);
        Assert(sakanaRequests == 2 && openAiRequests == 2 && webUiRequests == 3 && toolResults == 1,
            "all three upstreams and the tool round trip exercised");
        Console.WriteLine("PASS: OAuth, DPAPI, refresh, and switching among Sakana AI, OpenAI and Open WebUI.");
    }
    finally
    {
        Directory.Delete(home, recursive: true);
    }
}

static string Encode(object value) => WebEncoders.Base64UrlEncode(JsonSerializer.SerializeToUtf8Bytes(value));

static void Assert(bool condition, string description)
{
    if (!condition)
        throw new InvalidOperationException(description);
}

static async Task RunSakanaAsync(Provider provider, ResponsesRelay relay, string home, string workspace,
    CancellationToken cancellation, params string[] modelArguments)
{
    var exitCode = await SakanaAuth.Program.RunAsync(provider, relay, home,
        [.. modelArguments, "--permission-mode", "read-only", "--no-web-search", "-C", workspace, "exec", "Test response"],
        cancellation);
    Assert(exitCode == 0, $"Windows CLI exit status for {provider}: {exitCode}");
}

static Task CompleteAsync(HttpContext context, string text) => StreamAsync(context,
    JsonSerializer.Serialize(new { type = "response.output_text.delta", delta = text }),
    """{"type":"response.completed","response":{"id":"fixture-response","status":"completed"}}""");

static async Task StreamAsync(HttpContext context, params string[] events)
{
    context.Response.ContentType = "text/event-stream";
    foreach (var item in events)
        await context.Response.WriteAsync($"data: {item}\n\n");
}
