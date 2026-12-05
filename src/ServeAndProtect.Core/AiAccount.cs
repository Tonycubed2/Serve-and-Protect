using System.Text.Json;

namespace ServeAndProtect.Core;

public enum AiProvider
{
    Grok,
    ChatGpt,
    Claude,
}

public static class AiProviderCatalog
{
    public static IReadOnlyList<AiProvider> All { get; } = [AiProvider.Grok, AiProvider.ChatGpt, AiProvider.Claude];

    public static string DisplayName(AiProvider provider) => provider switch
    {
        AiProvider.Grok => "Grok",
        AiProvider.ChatGpt => "ChatGPT",
        AiProvider.Claude => "Claude",
        _ => provider.ToString(),
    };

    public static string Website(AiProvider provider) => provider switch
    {
        AiProvider.Grok => "https://grok.com/",
        AiProvider.ChatGpt => "https://chatgpt.com/",
        AiProvider.Claude => "https://claude.ai/",
        _ => "https://grok.com/",
    };

    public static string KeyPage(AiProvider provider) => provider switch
    {
        AiProvider.Grok => "https://console.x.ai/",
        AiProvider.ChatGpt => "https://platform.openai.com/api-keys",
        AiProvider.Claude => "https://console.anthropic.com/",
        _ => "",
    };

    /// <summary>
    /// Each provider documents a server-side web search tool. The model can still skip it, and a key can be rejected.
    /// </summary>
    public static bool ApiWebSearchIsDocumented(AiProvider provider) =>
        provider is AiProvider.Grok or AiProvider.ChatGpt or AiProvider.Claude;
}

public sealed record AiHttpCall(
    string Url,
    string Body,
    IReadOnlyDictionary<string, string> PublicHeaders,
    string SecretHeaderName,
    string SecretHeaderPrefix);

/// <summary>
/// Builds an API request for a click. The API key is not an argument and is not placed in the body.
/// </summary>
public static class AiAskRequest
{
    public static AiHttpCall Create(AiProvider provider, string question, string model)
    {
        if (string.IsNullOrWhiteSpace(model))
            throw new ArgumentException("A model id is required.", nameof(model));
        var safe = SecretRedactor.Redact(question);
        return provider switch
        {
            AiProvider.Grok => Responses("https://api.x.ai/v1/responses", model, safe),
            AiProvider.ChatGpt => Responses("https://api.openai.com/v1/responses", model, safe),
            AiProvider.Claude => Claude(safe, model),
            _ => throw new ArgumentOutOfRangeException(nameof(provider)),
        };
    }

    public static AiHttpCall Create(AiProvider provider, string question) =>
        Create(provider, question, FallbackModel(provider));

    public static string FallbackModel(AiProvider provider) => provider switch
    {
        AiProvider.Grok => "grok-4",
        AiProvider.ChatGpt => "gpt-4.1",
        AiProvider.Claude => "claude-sonnet-4-6",
        _ => "unknown",
    };

    public static string ReadAnswer(string json)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        if (root.TryGetProperty("output_text", out var outputText) && outputText.ValueKind == JsonValueKind.String)
        {
            var text = outputText.GetString();
            if (!string.IsNullOrWhiteSpace(text))
                return text;
        }

        if (root.TryGetProperty("content", out var content) && content.ValueKind == JsonValueKind.Array)
        {
            var parts = TextBlocks(content);
            if (parts.Count > 0)
                return string.Join("\n", parts);
        }

        if (root.TryGetProperty("output", out var output) && output.ValueKind == JsonValueKind.Array)
        {
            var parts = new List<string>();
            foreach (var item in output.EnumerateArray())
            {
                if (item.TryGetProperty("content", out var itemContent) && itemContent.ValueKind == JsonValueKind.Array)
                    parts.AddRange(TextBlocks(itemContent));
            }

            if (parts.Count > 0)
                return string.Join("\n", parts);
        }

        return "The API replied, but no answer text was found.";
    }

    private static AiHttpCall Responses(string url, string model, string question)
    {
        var body = JsonSerializer.Serialize(new
        {
            model,
            input = new[] { new { role = "user", content = question } },
            tools = new[] { new { type = "web_search" } },
        });
        return new AiHttpCall(url, body, new Dictionary<string, string>(), "Authorization", "Bearer ");
    }

    private static AiHttpCall Claude(string question, string model)
    {
        var body = JsonSerializer.Serialize(new
        {
            model,
            max_tokens = 2000,
            tools = new[] { new { type = "web_search_20250305", name = "web_search", max_uses = 3 } },
            messages = new[] { new { role = "user", content = question } },
        });
        return new AiHttpCall(
            "https://api.anthropic.com/v1/messages",
            body,
            new Dictionary<string, string> { ["anthropic-version"] = AiModelCatalog.AnthropicVersion },
            "x-api-key",
            "");
    }

    private static List<string> TextBlocks(JsonElement array)
    {
        var parts = new List<string>();
        foreach (var block in array.EnumerateArray())
        {
            if (block.TryGetProperty("text", out var text) && text.ValueKind == JsonValueKind.String)
            {
                var value = text.GetString();
                if (!string.IsNullOrWhiteSpace(value))
                    parts.Add(value);
            }
        }

        return parts;
    }
}

public static class AiReview
{
    public const int MaxUrlLength = 1800;

    public static string Question(string kind, string? details) => GrokReview.Build(kind, details) is var built
        ? SecretRedactor.Redact(built)
        : "";

    public static GrokReviewLink Website(AiProvider provider, string kind, string? details)
    {
        var question = Question(kind, details);
        var site = AiProviderCatalog.Website(provider);
        var path = provider switch
        {
            AiProvider.Grok => "?q=",
            AiProvider.ChatGpt => "?q=",
            AiProvider.Claude => "new?q=",
            _ => "?q=",
        };
        var url = site + path + Uri.EscapeDataString(question);
        if (url.Length <= MaxUrlLength)
            return new GrokReviewLink(question, url, true);
        return new GrokReviewLink(question, site, false);
    }
}
