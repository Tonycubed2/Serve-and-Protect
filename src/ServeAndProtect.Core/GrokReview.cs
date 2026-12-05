namespace ServeAndProtect.Core;

/// <summary>
/// Builds the in-app question about one interception. Everything is asked inside Serve and Protect
/// with the user's own API key; no web browser is opened.
/// </summary>
public static class GrokReview
{
    public static string Build(string kind, string? details)
    {
        var body = string.IsNullOrWhiteSpace(details) ? "No further details were recorded." : details.Trim();
        return "Serve and Protect intercepted something on this PC. Say whether it looks suspicious. Check the web for the publisher, the file hash, and any domain in the download source."
            + "\r\n\r\nKind: " + (kind ?? "").Trim()
            + "\r\n" + body
            + "\r\n\r\nUse only the facts above. Do not ask for passwords, tokens, or file contents.";
    }
}
