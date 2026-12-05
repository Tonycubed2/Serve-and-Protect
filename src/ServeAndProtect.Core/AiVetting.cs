using System.Globalization;
using System.Text;
using System.Text.Json;

namespace ServeAndProtect.Core;

/// <summary>What kind of finding the AI is asked about. Some kinds are never handed to the AI.</summary>
public enum VetCategory
{
    ProgramFile,
    StartupEntry,
    ScheduledTask,
    SystemGuard,
    FakeSignIn,
    Ransomware,
    SystemRestoreDeletion,
    DefenderDetection,
}

/// <summary>
/// The sanitized facts sent to the AI: names, publisher, signature state, hash, path, download source
/// and what changed. Never passwords, tokens, keys or file contents.
/// </summary>
public sealed record VetFacts(
    VetCategory Category,
    string Title,
    string WhatChanged,
    string? Path = null,
    string? Publisher = null,
    bool? SignatureValid = null,
    string? Sha256 = null,
    string? DownloadedFrom = null,
    string? GuardKind = null,
    string? ItemKey = null);

public enum AiVerdictKind
{
    AllowAlways,
    Block,
}

public sealed record AiVerdict(AiVerdictKind Verdict, double Confidence, string Reason);

/// <summary>What Serve and Protect does with an AI answer.</summary>
public enum AutoVetOutcome
{
    /// <summary>Allow and remember (Trust).</summary>
    Trust,

    /// <summary>Keep it neutralized and block the program.</summary>
    Block,

    /// <summary>The AI did not settle it: keep it neutralized and ask the user as usual.</summary>
    AskUser,
}

public sealed record AutoVetSettings(bool Enabled, string Provider, double MinimumConfidence)
{
    public const double DefaultMinimumConfidence = 0.8;
    public static AutoVetSettings Off { get; } = new(false, "", DefaultMinimumConfidence);
}

public static class AutoVetPolicy
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(120);

    /// <summary>
    /// Ransomware/decoy trips, System Restore deletion and Defender malware detections are never handed
    /// to the AI: they stay blocked and are reported as before.
    /// </summary>
    public static bool MayVet(VetCategory category) =>
        category is not (VetCategory.Ransomware or VetCategory.SystemRestoreDeletion or VetCategory.DefenderDetection);

    /// <summary>The AI may block a fake Microsoft sign-in window, but only a person may let one through.</summary>
    public static bool MayAutoAllow(VetCategory category) =>
        MayVet(category) && category != VetCategory.FakeSignIn;

    /// <summary>
    /// Fail safe: no answer, an unreadable answer or low confidence all mean "ask the user"; the finding
    /// stays neutralized meanwhile. An allow is used only when the item can be remembered (Trust).
    /// </summary>
    public static AutoVetOutcome Decide(VetCategory category, AiVerdict? verdict, double minimumConfidence, bool canRememberTrust)
    {
        if (!MayVet(category) || verdict is null)
            return AutoVetOutcome.AskUser;
        if (double.IsNaN(verdict.Confidence) || verdict.Confidence < minimumConfidence)
            return AutoVetOutcome.AskUser;
        return verdict.Verdict switch
        {
            AiVerdictKind.Block => AutoVetOutcome.Block,
            AiVerdictKind.AllowAlways when MayAutoAllow(category) && canRememberTrust => AutoVetOutcome.Trust,
            _ => AutoVetOutcome.AskUser,
        };
    }

    public static string Prompt(VetFacts facts)
    {
        var builder = new StringBuilder();
        builder.AppendLine("You are vetting one finding for Serve and Protect, a Windows add-on to Microsoft Defender. Search the web for the publisher, the SHA-256 hash, the file name and any download domain before you decide.");
        builder.AppendLine("You may call get_file_details for the program path and list_recent_events for related guard events.");
        builder.AppendLine("Finish by calling submit_verdict. If you cannot call tools, answer with ONLY one JSON object in this form:");
        builder.AppendLine("{\"verdict\":\"allow_always\" or \"block\",\"confidence\":0.0-1.0,\"reason\":\"one short sentence\"}");
        builder.AppendLine("Use allow_always only for well-known legitimate software from its real publisher. When unsure, use block or a low confidence.");
        builder.AppendLine();
        builder.AppendLine("Finding: " + Clean(facts.Title));
        builder.AppendLine("Category: " + facts.Category);
        if (!string.IsNullOrWhiteSpace(facts.GuardKind)) builder.AppendLine("Guard: " + Clean(facts.GuardKind));
        if (!string.IsNullOrWhiteSpace(facts.Path)) builder.AppendLine("Program path: " + Clean(facts.Path));
        builder.AppendLine("Publisher: " + (string.IsNullOrWhiteSpace(facts.Publisher) ? "none (not signed or unknown)" : Clean(facts.Publisher)));
        if (facts.SignatureValid is bool valid) builder.AppendLine("Signature valid: " + (valid ? "yes" : "no"));
        if (!string.IsNullOrWhiteSpace(facts.Sha256)) builder.AppendLine("SHA-256: " + Clean(facts.Sha256));
        if (!string.IsNullOrWhiteSpace(facts.DownloadedFrom)) builder.AppendLine("Downloaded from (Mark of the Web): " + Clean(facts.DownloadedFrom));
        builder.AppendLine("What it did:");
        builder.AppendLine(Clean(facts.WhatChanged, 2500));
        builder.AppendLine();
        builder.AppendLine("Do not ask for passwords, tokens or file contents. They will not be provided.");
        return builder.ToString();
    }

    private static string Clean(string? text, int max = 600)
    {
        var value = SecretRedactor.Redact(text ?? "").Trim();
        return value.Length > max ? value[..max] + "…" : value;
    }

    /// <summary>
    /// Reads the verdict JSON. Accepts a bare object, a ```json fenced block or an object inside other
    /// text. Returns null for anything that is not exactly a usable verdict.
    /// </summary>
    public static AiVerdict? ParseVerdict(string? answer)
    {
        if (string.IsNullOrWhiteSpace(answer))
            return null;
        foreach (var candidate in JsonObjects(answer))
        {
            try
            {
                using var document = JsonDocument.Parse(candidate);
                var root = document.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                    continue;
                if (!TryString(root, "verdict", out var verdictText) && !TryString(root, "action", out verdictText))
                    continue;
                var normalized = verdictText.Trim().ToLowerInvariant().Replace('-', '_').Replace(' ', '_');
                AiVerdictKind kind;
                if (normalized is "allow_always" or "allow")
                    kind = AiVerdictKind.AllowAlways;
                else if (normalized == "block")
                    kind = AiVerdictKind.Block;
                else
                    return null;

                if (!root.TryGetProperty("confidence", out var confidenceElement))
                    return null;
                double confidence;
                if (confidenceElement.ValueKind == JsonValueKind.Number)
                    confidence = confidenceElement.GetDouble();
                else if (confidenceElement.ValueKind == JsonValueKind.String
                    && double.TryParse(confidenceElement.GetString()?.TrimEnd('%'), NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed))
                    confidence = parsed;
                else
                    return null;
                if (confidence > 1 && confidence <= 100)
                    confidence /= 100;
                if (double.IsNaN(confidence) || confidence < 0 || confidence > 1)
                    return null;

                TryString(root, "reason", out var reason);
                reason = SecretRedactor.Redact(reason).Trim();
                if (reason.Length > 300)
                    reason = reason[..300] + "…";
                return new AiVerdict(kind, confidence, reason.Length == 0 ? "No reason was given." : reason);
            }
            catch (JsonException)
            {
                // Try the next candidate.
            }
        }

        return null;
    }

    private static bool TryString(JsonElement root, string name, out string value)
    {
        value = "";
        foreach (var property in root.EnumerateObject())
        {
            if (property.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && property.Value.ValueKind == JsonValueKind.String)
            {
                value = property.Value.GetString() ?? "";
                return true;
            }
        }

        return false;
    }

    /// <summary>Balanced {...} spans, outermost first, ignoring braces inside strings.</summary>
    private static IEnumerable<string> JsonObjects(string text)
    {
        for (var start = text.IndexOf('{'); start >= 0; start = text.IndexOf('{', start + 1))
        {
            var depth = 0;
            var inString = false;
            for (var i = start; i < text.Length; i++)
            {
                var c = text[i];
                if (inString)
                {
                    if (c == '\\') i++;
                    else if (c == '"') inString = false;
                    continue;
                }

                if (c == '"') inString = true;
                else if (c == '{') depth++;
                else if (c == '}' && --depth == 0)
                {
                    yield return text[start..(i + 1)];
                    break;
                }
            }
        }
    }

    public const string VerdictToolName = "submit_verdict";

    /// <summary>The auto-vet ends with this tool call: the verdict is a tool call, like the rest of the loop.</summary>
    public static AiTool VerdictTool { get; } = new(
        VerdictToolName,
        "Submit the final decision for this finding. allow_always trusts it from now on; block keeps it blocked. Call this exactly once, last.",
        """{"type":"object","properties":{"action":{"type":"string","enum":["allow_always","block"]},"confidence":{"type":"number","description":"0.0 to 1.0"},"reason":{"type":"string","description":"one short sentence"}},"required":["action","confidence","reason"]}""");

    public const string VetSystemPrompt =
        "You vet findings for Serve and Protect, a Windows add-on to Microsoft Defender. The finding is already neutralized. "
        + "Research it (web search when available, and the tools), then call submit_verdict. Allow only well-known legitimate software "
        + "from its real publisher; when unsure, block or give a low confidence. Never ask for passwords, tokens or file contents.";

    /// <summary>Reads submit_verdict's arguments; null when they are not a usable verdict.</summary>
    public static AiVerdict? VerdictFromToolArgs(string? args) => ParseVerdict(args);

    public static AutoVetSettings FromIni(SetupIni ini) => new(
        ini.AiAutoVet,
        ini.AiAutoVetProvider ?? "",
        ini.AiAutoVetMinConfidence is > 0 and <= 1 ? ini.AiAutoVetMinConfidence : AutoVetSettings.DefaultMinimumConfidence);

    /// <summary>The provider to use: the configured one, else the first provider checked in setup that has a key.</summary>
    public static AiProvider? PickProvider(AutoVetSettings settings, IReadOnlyList<string> checkedProviders, Func<AiProvider, bool> hasKey)
    {
        if (Enum.TryParse<AiProvider>(settings.Provider, true, out var chosen) && hasKey(chosen))
            return chosen;
        foreach (var name in checkedProviders)
        {
            if (Enum.TryParse<AiProvider>(name, true, out var provider) && hasKey(provider))
                return provider;
        }

        return AiProviderCatalog.All.Cast<AiProvider?>().FirstOrDefault(provider => hasKey(provider!.Value));
    }
}

/// <summary>One automatic decision, kept in ai-decisions.json and shown in the AI decisions window.</summary>
public sealed class AiDecisionRecord
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public DateTimeOffset Time { get; set; } = DateTimeOffset.Now;
    public VetCategory Category { get; set; }
    public string Title { get; set; } = "";
    public string? Path { get; set; }
    public string? Sha256 { get; set; }
    public string? GuardKind { get; set; }
    public string? ItemKey { get; set; }
    public string? Verdict { get; set; }
    public double Confidence { get; set; }
    public string Reason { get; set; } = "";
    public string Provider { get; set; } = "";
    public string? Model { get; set; }
    public AutoVetOutcome Outcome { get; set; }
    public string? Error { get; set; }
    public string? Overridden { get; set; }

    [System.Text.Json.Serialization.JsonIgnore]
    public string Summary =>
        Outcome switch
        {
            AutoVetOutcome.Trust => "AI allowed and remembered",
            AutoVetOutcome.Block => "AI blocked",
            _ => "AI did not decide; you were asked",
        } + (Verdict is null ? "" : " (" + Verdict + ", " + Confidence.ToString("0.00", CultureInfo.InvariantCulture) + ")");
}
