using System.Net.Http;
using System.Text;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Talks to the AI engine chosen in AI accounts, inside the app (no browser), following ReSaver Plus:
/// preset base URL (editable), the user's model (picked from the engine's own model list), the user's key
/// (none for engines on this PC), and every request and tool call logged to logs\ai.log without the key.
/// </summary>
internal static class AiClient
{
    private static readonly HttpClient Http = new() { Timeout = Timeout.InfiniteTimeSpan };
    private static readonly object LogLock = new();
    private static readonly object CacheLock = new();

    public static string LogFile => Path.Combine(AppPaths.Root, "logs", "ai.log");

    public static void Log(string line)
    {
        try
        {
            lock (LogLock)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(LogFile)!);
                var info = new FileInfo(LogFile);
                if (info.Exists && info.Length > 5 * 1024 * 1024)
                    File.Move(LogFile, LogFile + ".old", overwrite: true);
                File.AppendAllText(LogFile, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + SecretRedactor.Redact(line) + Environment.NewLine);
            }
        }
        catch
        {
            // Logging must never break a question.
        }
    }

    /// <summary>Usable without asking the user: a key is saved, or (engines without a key) the user switched it on.</summary>
    public static bool IsReady(AiProvider provider, SetupIni ini)
    {
        var preset = AiPresets.For(provider);
        if (ini.AiBaseUrl(provider).Length == 0)
            return false;
        if (preset.NeedsKey)
            return SecretStore.HasAiKey(provider);
        return SecretStore.HasAiKey(provider)
            || ini.AiProvidersChecked.Any(name => name.Equals(provider.ToString(), StringComparison.OrdinalIgnoreCase));
    }

    public static bool IsReady(AiProvider provider) => IsReady(provider, SetupIniStore.Load());

    /// <summary>The engine settings for a question: base URL, key and model. Throws with a plain message when something is missing.</summary>
    public static async Task<AiEngineSettings> ResolveAsync(AiProvider provider, CancellationToken cancellationToken)
    {
        var ini = SetupIniStore.Load();
        var preset = AiPresets.For(provider);
        var baseUrl = ini.AiBaseUrl(provider);
        if (baseUrl.Length == 0)
            throw new InvalidOperationException("Enter the base URL for " + preset.Name + " in AI accounts.");
        var key = SecretStore.LoadAiKey(provider);
        if (preset.NeedsKey && string.IsNullOrEmpty(key))
            throw new InvalidOperationException("No " + preset.Name + " API key is saved on this PC. Add one in AI accounts.");
        var model = ini.AiModel(provider).Trim();
        if (AiModelCatalog.IsAutomatic(model))
        {
            var models = await ListModelsAsync(provider, baseUrl, key, force: false, cancellationToken).ConfigureAwait(false);
            model = AiModelCatalog.PickAutomatic(provider, models) ?? "";
            if (model.Length == 0)
                throw new InvalidOperationException(preset.Name + " listed no models. Open AI accounts and use List models to pick one.");
        }

        return new AiEngineSettings(provider, preset.Api, baseUrl, model, key, preset.ServerWebSearch);
    }

    public static AiChatSession NewSession(AiEngineSettings settings) => new(settings, SendAsync, Log);

    public static async Task<AiHttpResponse> SendAsync(AiHttpRequest request, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(180));
        using var message = new HttpRequestMessage(new HttpMethod(request.Method), request.Url);
        if (request.Body is not null)
            message.Content = new StringContent(request.Body, Encoding.UTF8, "application/json");
        foreach (var header in request.Headers)
            message.Headers.TryAddWithoutValidation(header.Key, header.Value);
        try
        {
            using var response = await Http.SendAsync(message, timeout.Token).ConfigureAwait(false);
            var body = await response.Content.ReadAsStringAsync(timeout.Token).ConfigureAwait(false);
            return new AiHttpResponse((int)response.StatusCode, body);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new AiHttpResponse(0, "", "The AI engine did not answer within 180 seconds.");
        }
        catch (HttpRequestException ex)
        {
            return new AiHttpResponse(0, "", "Could not reach " + request.Url + ": " + ex.Message);
        }
    }

    /// <summary>GET {base}/models from the engine itself, so the user picks a model that exists. Cached for a day.</summary>
    public static async Task<IReadOnlyList<AiModelInfo>> ListModelsAsync(AiProvider provider, string baseUrl, string? key, bool force, CancellationToken cancellationToken)
    {
        var preset = AiPresets.For(provider);
        var cache = CachePath(provider);
        if (!force && ReadCache(cache, baseUrl) is { } cached)
            return cached;
        var url = AiProtocol.ModelsUrl(preset.Api, baseUrl);
        var headers = AiProtocol.Headers(preset.Api, baseUrl, key);
        Log("GET " + url + " (list models)");
        var response = await SendAsync(new AiHttpRequest("GET", url, headers, null), cancellationToken).ConfigureAwait(false);
        Log("  -> HTTP " + response.Status + (response.Error is null ? "" : " " + response.Error));
        if (response.Status != 200)
            throw new InvalidOperationException(AiProtocol.ErrorText(response) + " (asked " + url + ")");
        var models = AiModelCatalog.ParseList(response.Body).OrderBy(model => model.Id, StringComparer.OrdinalIgnoreCase).ToList();
        if (models.Count == 0)
            throw new InvalidOperationException(preset.Name + " listed no models.");
        WriteCache(cache, baseUrl, response.Body);
        return models;
    }

    private static string CachePath(AiProvider provider)
    {
        var dir = Path.Combine(AppPaths.Root, "cache");
        Directory.CreateDirectory(dir);
        return Path.Combine(dir, "ai-models-" + provider.ToString().ToLowerInvariant() + ".json");
    }

    private static IReadOnlyList<AiModelInfo>? ReadCache(string path, string baseUrl)
    {
        try
        {
            lock (CacheLock)
            {
                if (!File.Exists(path) || DateTime.UtcNow - File.GetLastWriteTimeUtc(path) > AiModelCatalog.CacheDuration)
                    return null;
                if (!File.Exists(path + ".url") || File.ReadAllText(path + ".url").Trim() != AiProtocol.Trimmed(baseUrl))
                    return null;
                var models = AiModelCatalog.ParseList(File.ReadAllText(path));
                return models.Count == 0 ? null : models;
            }
        }
        catch
        {
            return null;
        }
    }

    private static void WriteCache(string path, string baseUrl, string json)
    {
        try
        {
            lock (CacheLock)
            {
                File.WriteAllText(path, json);
                File.WriteAllText(path + ".url", AiProtocol.Trimmed(baseUrl));
            }
        }
        catch
        {
            // A missed cache only means the next question lists models again.
        }
    }
}

/// <summary>
/// Read-only tools the AI can call while it researches something (ReSaver-style tool loop). They return facts
/// about files and guard events; never file contents, passwords or tokens.
/// </summary>
internal sealed class AiTools
{
    private readonly Func<IGuardMonitor?> _monitor;

    public AiTools(Func<IGuardMonitor?> monitor) => _monitor = monitor;

    public static AiTool FileDetails { get; } = new(
        "get_file_details",
        "Facts about a file on this PC: size, dates, SHA-256, Authenticode signature and publisher, version info and where it was downloaded from (Mark of the Web). Never returns the file's contents.",
        """{"type":"object","properties":{"path":{"type":"string","description":"Full Windows path of the file"}},"required":["path"]}""");

    public static AiTool RecentEvents { get; } = new(
        "list_recent_events",
        "Recent events from Serve and Protect's guards (startup entries, services, accounts, Defender exclusions, root certificates, browser extensions and so on), plus recent AI decisions.",
        """{"type":"object","properties":{"guard":{"type":"string","description":"Optional guard name, for example StartupEntries or Services"},"count":{"type":"integer","description":"How many events, at most 50"}}}""");

    public IReadOnlyList<AiTool> ForChat => [FileDetails, RecentEvents];

    public Task<AiToolResult> ExecuteAsync(AiToolCall call, CancellationToken cancellationToken)
    {
        try
        {
            using var args = System.Text.Json.JsonDocument.Parse(string.IsNullOrWhiteSpace(call.Args) ? "{}" : call.Args);
            var root = args.RootElement;
            string? Arg(string name) =>
                root.ValueKind == System.Text.Json.JsonValueKind.Object && root.TryGetProperty(name, out var value)
                    ? value.ValueKind == System.Text.Json.JsonValueKind.String ? value.GetString() : value.ToString()
                    : null;
            return Task.FromResult(call.Name switch
            {
                "get_file_details" => FileDetailsFor(Arg("path")),
                "list_recent_events" => Events(Arg("guard"), int.TryParse(Arg("count"), out var count) ? count : 20),
                _ => new AiToolResult("Unknown tool " + call.Name + ".", true),
            });
        }
        catch (System.Text.Json.JsonException ex)
        {
            return Task.FromResult(new AiToolResult("The arguments were not valid JSON: " + ex.Message, true));
        }
    }

    public static AiToolResult FileDetailsFor(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return new AiToolResult("Give the full path of the file.", true);
        string path;
        try
        {
            path = Path.GetFullPath(Environment.ExpandEnvironmentVariables(raw.Trim().Trim('"')));
        }
        catch (Exception ex)
        {
            return new AiToolResult("That is not a usable path: " + ex.Message, true);
        }

        if (path.StartsWith(AppPaths.SecretsDir, StringComparison.OrdinalIgnoreCase))
            return new AiToolResult("That folder holds Serve and Protect's encrypted secrets and is not described.", true, "refused " + path);
        if (!File.Exists(path))
            return new AiToolResult("No file exists at " + path + ".", true, "looked up " + path);

        var info = new FileInfo(path);
        var builder = new StringBuilder();
        builder.AppendLine("Path: " + path);
        builder.AppendLine("Size: " + info.Length + " bytes");
        builder.AppendLine("Created: " + info.CreationTime.ToString("yyyy-MM-dd HH:mm") + ", modified: " + info.LastWriteTime.ToString("yyyy-MM-dd HH:mm"));
        builder.AppendLine("SHA-256: " + (ProcessInspector.HashFile(path) ?? "could not be read"));
        var signature = ProcessInspector.ReadSignature(path);
        builder.AppendLine("Signature: " + (signature.Valid ? "valid" : "missing or not valid") + (signature.Publisher is null ? "" : ", publisher " + signature.Publisher));
        try
        {
            var version = System.Diagnostics.FileVersionInfo.GetVersionInfo(path);
            builder.AppendLine("Company: " + version.CompanyName + "; product: " + version.ProductName + "; description: " + version.FileDescription
                + "; original file name: " + version.OriginalFilename + "; version: " + version.FileVersion);
        }
        catch
        {
            builder.AppendLine("Version info: none");
        }

        try
        {
            var zone = path + ":Zone.Identifier";
            var lines = File.Exists(zone) ? File.ReadAllLines(zone) : Array.Empty<string>();
            var motw = lines.Where(line => line.StartsWith("ZoneId=", StringComparison.OrdinalIgnoreCase)
                || line.StartsWith("HostUrl=", StringComparison.OrdinalIgnoreCase)
                || line.StartsWith("ReferrerUrl=", StringComparison.OrdinalIgnoreCase)).ToList();
            builder.AppendLine("Mark of the Web: " + (motw.Count == 0 ? "none" : string.Join("; ", motw)));
        }
        catch
        {
            builder.AppendLine("Mark of the Web: could not be read");
        }

        return new AiToolResult(SecretRedactor.Redact(builder.ToString()), Shown: "looked up " + path);
    }

    private AiToolResult Events(string? guard, int count)
    {
        count = Math.Clamp(count, 1, 50);
        var lines = new List<(DateTimeOffset Time, string Text)>();
        var monitor = _monitor();
        if (monitor is not null)
        {
            var kinds = Enum.TryParse<GuardKind>(guard, true, out var only) ? new[] { only } : Enum.GetValues<GuardKind>();
            foreach (var kind in kinds)
            {
                try
                {
                    foreach (var item in monitor.Events(kind))
                        lines.Add((item.Time, item.Time.ToString("yyyy-MM-dd HH:mm") + " [" + kind + "] " + item.Title + ": " + item.Detail));
                }
                catch
                {
                    // A guard that cannot answer is skipped.
                }
            }
        }

        foreach (var decision in AiVetter.Load().TakeLast(10))
            lines.Add((decision.Time, decision.Time.ToString("yyyy-MM-dd HH:mm") + " [AI] " + decision.Title + ": " + decision.Summary + ". " + decision.Reason));
        var text = string.Join("\n", lines.OrderByDescending(line => line.Time).Take(count).Select(line => line.Text));
        return new AiToolResult(text.Length == 0 ? "No events were recorded." : SecretRedactor.Redact(text), Shown: "read recent events" + (guard is null ? "" : " (" + guard + ")"));
    }
}
