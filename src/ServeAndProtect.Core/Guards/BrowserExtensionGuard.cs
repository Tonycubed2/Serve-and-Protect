using System.Text.Json;

namespace ServeAndProtect.Core;

public sealed record BrowserExtensionInfo(string Browser, string Profile, string Id, string Name, string? Version);

/// <summary>Browser extensions are reported and listed only. Nothing is removed.</summary>
public static class BrowserExtensionGuard
{
    public static string Key(BrowserExtensionInfo extension) =>
        extension.Browser + "|" + extension.Profile + "|" + extension.Id;

    public static GuardItem ToItem(BrowserExtensionInfo extension) =>
        new(GuardKind.BrowserExtensions, Key(extension), extension.Name,
            extension.Browser + " / " + extension.Profile + " / " + extension.Id + (extension.Version is null ? "" : " / " + extension.Version),
            "1")
        { Note = extension.Browser };

    /// <summary>Chromium extension ids are 32 letters a to p.</summary>
    public static bool IsChromiumId(string id) =>
        id.Length == 32 && id.All(ch => ch is >= 'a' and <= 'p');

    /// <summary>
    /// Reads a Chromium manifest.json. Localized names such as "__MSG_appName__" are looked up in
    /// _locales when the caller passes that file's text; otherwise the id is shown.
    /// </summary>
    public static (string? Name, string? Version, string? DefaultLocale) ParseChromiumManifest(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return (null, null, null);
        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
            var root = doc.RootElement;
            return (String(root, "name"), String(root, "version"), String(root, "default_locale"));
        }
        catch (JsonException)
        {
            return (null, null, null);
        }
    }

    public static string? MessageKey(string? name)
    {
        if (name is null || !name.StartsWith("__MSG_", StringComparison.Ordinal) || !name.EndsWith("__", StringComparison.Ordinal) || name.Length <= 8)
            return null;
        return name[6..^2];
    }

    public static string? LookupMessage(string? messagesJson, string key)
    {
        if (string.IsNullOrWhiteSpace(messagesJson))
            return null;
        try
        {
            using var doc = JsonDocument.Parse(messagesJson, new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
            foreach (var property in doc.RootElement.EnumerateObject())
            {
                if (property.Name.Equals(key, StringComparison.OrdinalIgnoreCase) && property.Value.ValueKind == JsonValueKind.Object)
                    return String(property.Value, "message");
            }
        }
        catch (JsonException)
        {
        }

        return null;
    }

    /// <summary>Reads Firefox's extensions.json. Built-in system add-ons are skipped.</summary>
    public static IReadOnlyList<BrowserExtensionInfo> ParseFirefox(string? json, string profile)
    {
        var list = new List<BrowserExtensionInfo>();
        if (string.IsNullOrWhiteSpace(json))
            return list;
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("addons", out var addons) || addons.ValueKind != JsonValueKind.Array)
                return list;
            foreach (var addon in addons.EnumerateArray())
            {
                var id = String(addon, "id");
                if (id is null)
                    continue;
                var type = String(addon, "type");
                if (type is not null && type != "extension")
                    continue;
                var location = String(addon, "location");
                if (location is "app-builtin" or "app-system-defaults" or "app-system-addons")
                    continue;
                string? name = null;
                if (addon.TryGetProperty("defaultLocale", out var locale) && locale.ValueKind == JsonValueKind.Object)
                    name = String(locale, "name");
                list.Add(new BrowserExtensionInfo("Firefox", profile, id, name ?? id, String(addon, "version")));
            }
        }
        catch (JsonException)
        {
        }

        return list;
    }

    private static string? String(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}
