namespace ServeAndProtect.Core;

public sealed record GrokReviewLink(string Question, string OpenUrl, bool PrefillsQuestion);

/// <summary>
/// Builds a link the user clicks to ask Grok about one interception.
/// Nothing is sent until the user opens the page. There is no API key.
/// </summary>
public static class GrokReview
{
    public const string Site = "https://grok.com/";
    public const int MaxUrlLength = 1800;

    public static GrokReviewLink Create(string kind, string? details)
    {
        var question = SecretRedactor.Redact(Build(kind, details));
        var url = Site + "?q=" + Uri.EscapeDataString(question);
        if (url.Length <= MaxUrlLength)
            return new GrokReviewLink(question, url, true);

        return new GrokReviewLink(question, Site, false);
    }

    public static string Build(string kind, string? details)
    {
        var body = string.IsNullOrWhiteSpace(details) ? "No further details were recorded." : details.Trim();
        return "Serve and Protect intercepted something on this PC. Say whether it looks suspicious. Check the web for the publisher, the file hash, and any domain in the download source."
            + "\r\n\r\nKind: " + (kind ?? "").Trim()
            + "\r\n" + body
            + "\r\n\r\nUse only the facts above. Do not ask for passwords, tokens, or file contents.";
    }
}
