// Modified by sekiya-sato.
// Based on Sakana Code, licensed under Apache-2.0.
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace SakanaAuth;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("このランチャーは Windows 用です。");
            return 1;
        }
        if (args is ["-h" or "--help"])
        {
            Console.WriteLine("sakana-auth login [--paste-url]\nsakana-auth models\nsakana-auth run [sakana の引数]");
            return 0;
        }
        bool signIn = args is ["login"] or ["login", "--paste-url"];
        bool models = args is ["models"];
        if (!signIn && !models && args.Length != 0 && args[0] != "run")
        {
            Console.Error.WriteLine("sakana-auth --help を参照してください。");
            return 2;
        }

        using var stop = new CancellationTokenSource();
        Console.CancelKeyPress += (_, eventArgs) => { eventArgs.Cancel = true; stop.Cancel(); };
        var cancellation = stop.Token;
        var home = Environment.GetEnvironmentVariable("SAKANA_AUTH_HOME") ??
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SakanaCode", "Auth");
        var store = new ProfileStore(home);
        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false })
        {
            Timeout = TimeSpan.FromSeconds(30)
        };
        var endpoints = OpenAiEndpoints.Production;
        var login = new ChatGptLogin(http, endpoints);
        var relay = new ResponsesRelay(http, store, login, endpoints, new Uri("https://api.sakana.ai/v1/"));
        try
        {
            var profile = await store.ReadAsync(cancellation);
            var provider = profile.Active;
            if (signIn || provider is null)
                provider = await ChooseAsync(profile, login, relay, args is ["login", "--paste-url"], cancellation);
            if (signIn)
                return 0;
            if (models)
            {
                foreach (var model in await relay.ListAsync(provider!.Value, cancellation))
                    if ((bool?)model?["disabled"] != true)
                        Console.WriteLine((string?)model?["id"]);
                return 0;
            }
            return await RunAsync(provider!.Value, relay, home, args.Skip(1), cancellation);
        }
        catch (OperationCanceledException)
        {
            Console.Error.WriteLine("操作を中止したか、待機時間を超えました。");
            return 130;
        }
        catch (Exception error) when (error is IOException or HttpRequestException or InvalidOperationException or
            System.ComponentModel.Win32Exception or System.Security.Cryptography.CryptographicException or JsonException or FormatException)
        {
            Console.Error.WriteLine(error is JsonException or FormatException
                ? "認証情報またはサービスからの応答を読み取れませんでした。"
                : error.Message);
            return 1;
        }
    }

    private static async Task<Provider> ChooseAsync(Profile profile, ChatGptLogin login,
        ResponsesRelay relay, bool paste, CancellationToken cancellation)
    {
        if (Console.IsInputRedirected)
            throw new InvalidOperationException("認証には対話型の Windows ターミナルが必要です。");
        Console.WriteLine($"現在の認証方式　{Display(profile.Active)}");
        Console.WriteLine("番号キーを押してください。\n1. Sakana AI API キー\n2. Sign in with ChatGPT\n3. Open WebUI\nEsc. キャンセル");

        Provider selected;
        switch (await Input.ChooseAsync("123", cancellation))
        {
            case '1':
                selected = Provider.Sakana;
                var saved = profile.SakanaKey ?? Environment.GetEnvironmentVariable("SAKANA_API_KEY") ?? LegacySakanaKey.Read();
                Console.WriteLine(saved is null
                    ? "Sakana AI API キーを入力して Enter を押してください。"
                    : "Enter で保存済みのキーを使用します。変更するには新しいキーを入力してください。");
                var key = await Input.ReadLineAsync(cancellation, secret: true);
                if (key.Length == 0)
                    key = saved ?? throw new InvalidOperationException("Sakana AI API キーが必要です。");
                await relay.ActivateSakanaAsync(key, cancellation);
                break;
            case '2':
                selected = Provider.ChatGpt;
                var tokens = await login.SignInAsync(profile.HostId, paste, cancellation);
                await relay.ActivateChatGptAsync(tokens, cancellation);
                break;
            default:
                selected = Provider.OpenWebUi;
                await ConfigureOpenWebUiAsync(profile.OpenWebUi, relay, cancellation);
                break;
        }

        Console.WriteLine($"{Display(selected)} で認証しました。");
        return selected;
    }

    private static async Task ConfigureOpenWebUiAsync(OpenWebUiSettings? saved,
        ResponsesRelay relay, CancellationToken cancellation)
    {
        Console.WriteLine(saved is null
            ? "Open WebUI の URL を入力してください。"
            : $"Open WebUI の URL を入力してください。Enter で {saved.ApiBase} を使用します。");
        var entered = await Input.ReadLineAsync(cancellation);
        var apiBase = entered.Length == 0 && saved is not null
            ? saved.ApiBase
            : OpenWebUiSettings.NormalizeApiBase(entered);
        var current = saved?.ApiBase == apiBase ? saved : null;
        Console.WriteLine(current is null
            ? "Open WebUI の API キーを入力してください。"
            : "Enter で保存済みの API キーを使用します。変更するには新しいキーを入力してください。");
        var key = await Input.ReadLineAsync(cancellation, secret: true);
        if (key.Length == 0)
            key = current?.ApiKey ?? throw new InvalidOperationException("Open WebUI の API キーが必要です。");

        await relay.ConfigureOpenWebUiAsync(apiBase, key, async models =>
        {
            var defaultModel = models.Contains(current?.Model, StringComparer.Ordinal) ? current?.Model : null;
            for (int index = 0; index < models.Count; index++)
                Console.WriteLine($"{index + 1}. {models[index]}");
            Console.WriteLine(defaultModel is null
                ? "モデルの番号または ID を入力してください。"
                : $"モデルの番号または ID を入力してください。Enter で {defaultModel} を使用します。");
            while (true)
            {
                var model = await Input.ReadLineAsync(cancellation);
                if (model.Length == 0 && defaultModel is not null)
                    return defaultModel;
                if (models.Contains(model, StringComparer.Ordinal))
                    return model;
                if (int.TryParse(model, out int number) && number > 0 && number <= models.Count)
                    return models[number - 1];
                Console.WriteLine("一覧にあるモデルを選んでください。");
            }
        }, cancellation);
    }

    private static string Display(Provider? provider) => provider switch
    {
        Provider.Sakana => "Sakana AI API キー",
        Provider.ChatGpt => "Sign in with ChatGPT",
        Provider.OpenWebUi => "Open WebUI",
        _ => "未選択"
    };

    internal static async Task<int> RunAsync(Provider provider, ResponsesRelay relay, string home,
        IEnumerable<string> arguments, CancellationToken cancellation)
    {
        var executable = FindSakana();
        var webUi = provider == Provider.OpenWebUi ? await relay.GetOpenWebUiSettingsAsync(cancellation) : null;
        var clientHome = Path.Combine(home, "cli", provider.ToString());
        Directory.CreateDirectory(clientHome);
        var key = ChatGptLogin.RandomSecret();
        await using var proxy = Loopback.Create();
        relay.Map(proxy, provider, key, webUi);
        await proxy.StartAsync(cancellation);
        var baseUrl = proxy.Urls.Single().TrimEnd('/') + "/v1";
        WriteProvider(clientHome, provider);
        var modelList = Path.Combine(clientHome, "models.json");
        if (webUi is not null || !File.Exists(modelList))
            WriteJson(modelList, new
            {
                providers = new[] { new { id = ProviderId(provider), models = await relay.ListAsync(provider, cancellation, webUi) } }
            });

        var start = new ProcessStartInfo(executable) { UseShellExecute = false };
        start.Environment["SAKANA_HOME"] = clientHome;
        start.Environment["SAKANA_BASE_URL"] = baseUrl;
        start.Environment["SAKANA_API_KEY"] = key;
        if (provider is Provider.ChatGpt or Provider.OpenWebUi)
        {
            start.Environment.Remove("SAKANA_MODEL");
            start.Environment.Remove("SAKANA_REASONING_EFFORT");
            if (!arguments.Contains("--no-web-search"))
                start.ArgumentList.Add("--no-web-search");
        }
        if (webUi is not null)
            start.Environment["SAKANA_MODEL"] = webUi.Model;
        foreach (var argument in arguments)
            start.ArgumentList.Add(argument);

        using var child = Process.Start(start) ?? throw new InvalidOperationException("sakana.exe を起動できません。");
        try { await child.WaitForExitAsync(cancellation); }
        catch (OperationCanceledException)
        {
            if (!child.HasExited)
                child.Kill(entireProcessTree: true);
            throw;
        }
        return child.ExitCode;
    }

    private static void WriteProvider(string directory, Provider provider)
    {
        var providerConfig = new
        {
            providers = new[]
            {
                new
                {
                    id = ProviderId(provider),
                    base_url = "http://127.0.0.1:1/v1",
                    reasoning_efforts = provider == Provider.Sakana ? new[] { "high", "xhigh" } : [],
                    env_keys = new { base_url = "SAKANA_BASE_URL", api_key = "SAKANA_API_KEY" }
                }
            }
        };
        WriteJson(Path.Combine(directory, "providers.json"), providerConfig);
    }

    private static string ProviderId(Provider provider) => provider switch
    {
        Provider.ChatGpt => "chatgpt",
        Provider.OpenWebUi => "open-webui",
        _ => "sakana"
    };

    private static void WriteJson(string path, object value)
    {
        var text = JsonSerializer.Serialize(value);
        if (File.Exists(path) && File.ReadAllText(path) == text)
            return;
        var temporary = path + "." + Guid.NewGuid().ToString("N");
        try
        {
            File.WriteAllText(temporary, text);
            File.Move(temporary, path, overwrite: true);
        }
        finally { File.Delete(temporary); }
    }

    private static string FindSakana()
    {
        if (Environment.GetEnvironmentVariable("SAKANA_EXE") is { Length: > 0 } configured)
            return Path.GetFullPath(configured);
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            var candidate = Path.Combine(directory.FullName, "cli", "target", "release", "sakana.exe");
            if (File.Exists(candidate))
                return candidate;
        }
        throw new FileNotFoundException("SAKANA_EXE に sakana.exe のパスを指定してください。");
    }
}

internal static class Input
{
    public static async Task<char> ChooseAsync(string options, CancellationToken cancellation)
    {
        while (true)
        {
            var key = await ReadKeyAsync(cancellation);
            if (options.Contains(key.KeyChar))
                return key.KeyChar;
        }
    }

    public static async Task<string> ReadLineAsync(CancellationToken cancellation, bool secret = false)
    {
        var input = new StringBuilder();
        while (true)
        {
            var key = await ReadKeyAsync(cancellation);
            if (key.Key == ConsoleKey.Enter)
            {
                if (!secret)
                    Console.WriteLine();
                return input.ToString().Trim();
            }
            var previousLength = input.Length;
            EditSecret(input, key, limit: 4096);
            if (!secret && input.Length != previousLength)
                Console.Write(input.Length > previousLength ? key.KeyChar.ToString() : "\b \b");
        }
    }

    internal static void EditSecret(StringBuilder input, ConsoleKeyInfo key, int limit)
    {
        if (key.Key == ConsoleKey.Backspace && input.Length > 0)
            input.Length--;
        else if (!char.IsControl(key.KeyChar) && input.Length < limit)
            input.Append(key.KeyChar);
    }

    private static async Task<ConsoleKeyInfo> ReadKeyAsync(CancellationToken cancellation)
    {
        while (!Console.KeyAvailable)
            await Task.Delay(40, cancellation);
        var key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Escape)
            throw new OperationCanceledException();
        return key;
    }
}

internal static class LegacySakanaKey
{
    [StructLayout(LayoutKind.Sequential)]
    private struct CredentialPrefix
    {
        public uint Flags;
        public uint Type;
        public IntPtr Target;
        public IntPtr Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME Written;
        public int Length;
        public IntPtr Blob;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CredRead(string target, int type, int flags, out IntPtr credential);

    [DllImport("advapi32.dll")]
    private static extern void CredFree(IntPtr credential);

    public static string? Read()
    {
        const int generic = 1;
        const int notFound = 1168;
        if (!CredRead("cred:system/api_key.sakanacode", generic, 0, out var pointer))
        {
            var error = Marshal.GetLastWin32Error();
            if (error == notFound)
                return null;
            throw new System.ComponentModel.Win32Exception(error, "Windows に保存した Sakana AI キーを読めません。");
        }
        try
        {
            var credential = Marshal.PtrToStructure<CredentialPrefix>(pointer);
            return Marshal.PtrToStringUni(credential.Blob, credential.Length / 2);
        }
        finally { CredFree(pointer); }
    }
}
