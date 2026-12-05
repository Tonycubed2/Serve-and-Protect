using System.Globalization;
using System.Text.Json;

namespace ServeAndProtect.Core;

public sealed record AiModelInfo(string Id, string? DisplayName, string? Line, DateTimeOffset? Released, string? Lifecycle);

public static class AiModelCatalog
{
    public const string Automatic = "auto";
    public const string AnthropicVersion = "2023-06-01";
    public const string ClaudeModelsUrl = "https://api.anthropic.com/v1/models?limit=1000";
    public const string OpenAiModelsUrl = "https://api.openai.com/v1/models";
    public const string XaiModelsUrl = "https://api.x.ai/v1/models";
    public static readonly TimeSpan CacheDuration = TimeSpan.FromDays(1);

    public static bool IsAutomatic(string? value) =>
        string.IsNullOrWhiteSpace(value) || value.Trim().Equals(Automatic, StringComparison.OrdinalIgnoreCase);

    public static string ModelsUrl(AiProvider provider) => AiProtocol.ModelsUrl(AiPresets.For(provider).Api, AiPresets.For(provider).BaseUrl);

    public static IReadOnlyList<AiModelInfo> ParseList(string json)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        if ((!root.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Array)
            && (!root.TryGetProperty("models", out data) || data.ValueKind != JsonValueKind.Array))
            return Array.Empty<AiModelInfo>();

        var list = new List<AiModelInfo>();
        foreach (var item in data.EnumerateArray())
        {
            var id = GetString(item, "id") ?? GetString(item, "name") ?? GetString(item, "model");
            if (string.IsNullOrWhiteSpace(id))
                continue;
            if (id.StartsWith("models/", StringComparison.Ordinal))
                id = id["models/".Length..]; // Gemini
            list.Add(new AiModelInfo(
                id,
                GetString(item, "display_name") ?? id,
                GetString(item, "line"),
                GetDate(item),
                GetString(item, "lifecycle")));
        }

        return list;
    }

    public static string? PickAutomatic(AiProvider provider, IEnumerable<AiModelInfo> models)
    {
        var usable = models
            .Where(model => !IsRetired(model) && !string.IsNullOrWhiteSpace(model.Id))
            .ToList();
        return provider switch
        {
            AiProvider.Claude => PickClaude(usable),
            AiProvider.ChatGpt => PickOpenAi(usable),
            AiProvider.Grok => PickGrok(usable),
            _ => usable.FirstOrDefault()?.Id,
        };
    }

    public static bool IsModelNotFound(int status, string? body)
    {
        if (status == 404)
            return true;
        var text = body ?? "";
        return text.Contains("not_found", StringComparison.OrdinalIgnoreCase)
            || text.Contains("was not found", StringComparison.OrdinalIgnoreCase)
            || text.Contains("model_not_found", StringComparison.OrdinalIgnoreCase)
            || text.Contains("was retired", StringComparison.OrdinalIgnoreCase)
            || text.Contains("has been retired", StringComparison.OrdinalIgnoreCase)
            || (text.Contains("invalid_model", StringComparison.OrdinalIgnoreCase) && text.Contains("model", StringComparison.OrdinalIgnoreCase));
    }

    public static string SettingKey(AiProvider provider) => provider switch
    {
        AiProvider.Grok => "grok_model",
        AiProvider.ChatGpt => "chatgpt_model",
        AiProvider.Claude => "claude_model",
        _ => provider.ToString().ToLowerInvariant() + "_model",
    };

    public static string BaseUrlKey(AiProvider provider) => provider.ToString().ToLowerInvariant() + "_base_url";

    private static string? PickClaude(IReadOnlyList<AiModelInfo> models)
    {
        var newest = models.OrderByDescending(Newest).ThenBy(model => model.Id, StringComparer.OrdinalIgnoreCase);
        return newest.FirstOrDefault(IsLine("sonnet"))?.Id
            ?? newest.FirstOrDefault(IsLine("opus"))?.Id
            ?? newest.FirstOrDefault()?.Id;
    }

    private static string? PickOpenAi(IReadOnlyList<AiModelInfo> models)
    {
        var chat = models.Where(model => IsOpenAiChat(model.Id)).OrderByDescending(Newest).ThenBy(model => model.Id, StringComparer.OrdinalIgnoreCase);
        return chat.FirstOrDefault()?.Id ?? models.OrderByDescending(Newest).FirstOrDefault()?.Id;
    }

    private static string? PickGrok(IReadOnlyList<AiModelInfo> models)
    {
        var chat = models.Where(model => IsGrokChat(model.Id)).OrderByDescending(Newest).ThenBy(model => model.Id, StringComparer.OrdinalIgnoreCase);
        return chat.FirstOrDefault()?.Id ?? models.OrderByDescending(Newest).FirstOrDefault()?.Id;
    }

    private static Func<AiModelInfo, bool> IsLine(string line) =>
        model => (model.Line ?? "").Equals(line, StringComparison.OrdinalIgnoreCase)
            || model.Id.Contains(line, StringComparison.OrdinalIgnoreCase);

    private static bool IsRetired(AiModelInfo model) =>
        (model.Lifecycle ?? "").Equals("retired", StringComparison.OrdinalIgnoreCase);

    private static bool IsOpenAiChat(string id)
    {
        var value = id.ToLowerInvariant();
        if (value.Contains("embed") || value.Contains("whisper") || value.Contains("tts")
            || value.Contains("dall-e") || value.Contains("davinci") || value.Contains("babbage")
            || value.Contains("ada-") || value.Contains("moderation") || value.Contains("sora")
            || value.Contains("transcribe") || value.Contains("realtime") || value.Contains("image")
            || value.Contains("audio") || value.Contains("computer-use"))
            return false;
        return value.StartsWith("gpt-", StringComparison.Ordinal) || value.StartsWith("o1", StringComparison.Ordinal) || value.StartsWith("o3", StringComparison.Ordinal) || value.StartsWith("o4", StringComparison.Ordinal);
    }

    private static bool IsGrokChat(string id)
    {
        var value = id.ToLowerInvariant();
        if (value.Contains("imagine") || value.Contains("image") || value.Contains("video") || value.Contains("tts"))
            return false;
        return value.StartsWith("grok", StringComparison.Ordinal);
    }

    private static DateTimeOffset Newest(AiModelInfo model) => model.Released ?? DateTimeOffset.MinValue;

    private static string? GetString(JsonElement item, string name) =>
        item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static DateTimeOffset? GetDate(JsonElement item)
    {
        if (item.TryGetProperty("created_at", out var createdAt) && createdAt.ValueKind == JsonValueKind.String
            && DateTimeOffset.TryParse(createdAt.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var stamp))
            return stamp;
        if (item.TryGetProperty("created", out var created) && created.TryGetInt64(out var unix) && unix > 0)
            return DateTimeOffset.FromUnixTimeSeconds(unix);
        return null;
    }
}
