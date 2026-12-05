using System.Net.Http;
using System.Text;
using System.Text.Json;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed record AiAskResult(string Text, string? Model, bool Failed, bool ChoseAutomaticAfterRetirement, string? RetiredModel);

internal static class AiAsker
{
    private static readonly HttpClient Client = new() { Timeout = TimeSpan.FromSeconds(90) };
    private static readonly object CacheLock = new();

    public static async Task<AiAskResult> AskAsync(AiProvider provider, string question, CancellationToken cancellationToken = default)
    {
        var key = SecretStore.LoadAiKey(provider);
        if (string.IsNullOrEmpty(key))
            throw new InvalidOperationException("No " + AiProviderCatalog.DisplayName(provider) + " API key is saved on this PC.");

        var preferred = SetupIniStore.Load().AiModel(provider);
        var automatic = AiModelCatalog.IsAutomatic(preferred);
        var model = automatic
            ? await ResolveAutomaticAsync(provider, key, forceRefresh: false, cancellationToken)
            : preferred.Trim();
        if (string.IsNullOrWhiteSpace(model))
            model = AiAskRequest.FallbackModel(provider);

        var result = await SendAsync(provider, question, key, model, cancellationToken);
        if (!result.Failed || !AiModelCatalog.IsModelNotFound(result.Status, result.Raw))
            return ToAskResult(provider, result, model, false, null);

        var refreshed = await ResolveAutomaticAsync(provider, key, forceRefresh: true, cancellationToken)
            ?? AiAskRequest.FallbackModel(provider);
        if (string.Equals(refreshed, model, StringComparison.OrdinalIgnoreCase))
            return ToAskResult(provider, result, model, !automatic, automatic ? null : model);

        var retry = await SendAsync(provider, question, key, refreshed, cancellationToken);
        var retired = automatic ? null : model;
        return ToAskResult(provider, retry, refreshed, retired is not null, retired);
    }

    public static async Task<IReadOnlyList<AiModelInfo>> ListModelsAsync(AiProvider provider, bool forceRefresh, CancellationToken cancellationToken = default)
    {
        var key = SecretStore.LoadAiKey(provider);
        if (string.IsNullOrEmpty(key))
            return Array.Empty<AiModelInfo>();
        return await LoadModelsAsync(provider, key, forceRefresh, cancellationToken);
    }

    private static async Task<string?> ResolveAutomaticAsync(AiProvider provider, string key, bool forceRefresh, CancellationToken cancellationToken)
    {
        var models = await LoadModelsAsync(provider, key, forceRefresh, cancellationToken);
        return AiModelCatalog.PickAutomatic(provider, models);
    }

    private static async Task<IReadOnlyList<AiModelInfo>> LoadModelsAsync(AiProvider provider, string key, bool forceRefresh, CancellationToken cancellationToken)
    {
        var path = CachePath(provider);
        if (!forceRefresh)
        {
            var cached = ReadCache(path);
            if (cached is not null)
                return cached;
        }

        using var request = new HttpRequestMessage(HttpMethod.Get, AiModelCatalog.ModelsUrl(provider));
        ApplyAuth(request, provider, key);
        using var response = await Client.SendAsync(request, cancellationToken);
        var text = await response.Content.ReadAsStringAsync(cancellationToken);
        if (!response.IsSuccessStatusCode)
            throw new InvalidOperationException(AiProviderCatalog.DisplayName(provider) + " could not list models (HTTP " + (int)response.StatusCode + "). " + SecretRedactor.Redact(text));

        var models = AiModelCatalog.ParseList(text);
        WriteCache(path, text);
        return models;
    }

    private static async Task<(bool Failed, int Status, string Raw, string Answer)> SendAsync(
        AiProvider provider, string question, string key, string model, CancellationToken cancellationToken)
    {
        var call = AiAskRequest.Create(provider, question, model);
        using var request = new HttpRequestMessage(HttpMethod.Post, call.Url);
        request.Content = new StringContent(call.Body, Encoding.UTF8, "application/json");
        foreach (var header in call.PublicHeaders)
            request.Headers.TryAddWithoutValidation(header.Key, header.Value);
        request.Headers.TryAddWithoutValidation(call.SecretHeaderName, call.SecretHeaderPrefix + key);
        if (provider == AiProvider.Claude)
            request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + key);

        using var response = await Client.SendAsync(request, cancellationToken);
        var text = await response.Content.ReadAsStringAsync(cancellationToken);
        var safe = SecretRedactor.Redact(text);
        if (!response.IsSuccessStatusCode)
        {
            var excerpt = safe.Length <= 600 ? safe : safe[..600];
            return (true, (int)response.StatusCode, safe, AiProviderCatalog.DisplayName(provider) + " returned HTTP " + (int)response.StatusCode + ". " + excerpt);
        }

        return (false, (int)response.StatusCode, safe, SecretRedactor.Redact(AiAskRequest.ReadAnswer(text)));
    }

    private static AiAskResult ToAskResult(AiProvider provider, (bool Failed, int Status, string Raw, string Answer) result, string model, bool fellBack, string? retired)
    {
        var text = result.Answer;
        if (fellBack && retired is not null)
        {
            var name = AiProviderCatalog.DisplayName(provider);
            var notice = name + " said the model you picked (" + retired + ") is no longer available. This answer used " + model + " instead. Open AI accounts if you want to switch the saved choice to Automatic (newest) or another model.";
            text = notice + "\r\n\r\n" + text;
        }

        return new AiAskResult(text, model, result.Failed, fellBack, retired);
    }

    private static void ApplyAuth(HttpRequestMessage request, AiProvider provider, string key)
    {
        if (provider == AiProvider.Claude)
        {
            request.Headers.TryAddWithoutValidation("anthropic-version", AiModelCatalog.AnthropicVersion);
            request.Headers.TryAddWithoutValidation("x-api-key", key);
            request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + key);
            return;
        }

        request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + key);
    }

    private static string CachePath(AiProvider provider)
    {
        AppPaths.Ensure();
        var dir = Path.Combine(AppPaths.Root, "cache");
        Directory.CreateDirectory(dir);
        return Path.Combine(dir, "ai-models-" + provider.ToString().ToLowerInvariant() + ".json");
    }

    private static IReadOnlyList<AiModelInfo>? ReadCache(string path)
    {
        try
        {
            lock (CacheLock)
            {
                if (!File.Exists(path))
                    return null;
                if (DateTime.UtcNow - File.GetLastWriteTimeUtc(path) > AiModelCatalog.CacheDuration)
                    return null;
                return AiModelCatalog.ParseList(File.ReadAllText(path));
            }
        }
        catch
        {
            return null;
        }
    }

    private static void WriteCache(string path, string json)
    {
        try
        {
            lock (CacheLock)
                File.WriteAllText(path, json);
        }
        catch
        {
            // A missed cache only means the next click lists models again.
        }
    }
}
