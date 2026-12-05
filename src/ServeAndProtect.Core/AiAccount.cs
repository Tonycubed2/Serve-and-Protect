using System.Text.Json;

namespace ServeAndProtect.Core;

public enum AiProvider
{
    Grok,
    ChatGpt,
    Claude,
    Gemini,
    OpenRouter,
    Ollama,
    LmStudio,
    Custom,
}

public static class AiProviderCatalog
{
    public static IReadOnlyList<AiProvider> All { get; } = AiPresets.All.Select(preset => preset.Provider).ToList();

    public static string DisplayName(AiProvider provider) => AiPresets.For(provider).Name;

    /// <summary>Where to get an API key. Shown as text in the app; no browser is opened.</summary>
    public static string KeyPage(AiProvider provider) => AiPresets.For(provider).KeyPage;

    /// <summary>The provider runs a web search tool on its side (requested on every question).</summary>
    public static bool ApiWebSearchIsDocumented(AiProvider provider) => AiPresets.For(provider).ServerWebSearch;
}

public static class AiReview
{
    public static string Question(string kind, string? details) => GrokReview.Build(kind, details) is var built
        ? SecretRedactor.Redact(built)
        : "";

}
