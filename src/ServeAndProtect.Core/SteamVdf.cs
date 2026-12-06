using System.Text.RegularExpressions;

namespace ServeAndProtect.Core;

public sealed record SteamAppManifest(string AppId, string Name, string InstallDir);

/// <summary>
/// Reads Steam libraryfolders.vdf and appmanifest_*.acf text. No disk access.
/// </summary>
public static class SteamVdf
{
    private static readonly Regex PathEntry = new(
        "\"path\"\\s+\"((?:\\\\.|[^\"])*)\"",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex QuotedField = new(
        "\"(appid|name|installdir)\"\\s+\"((?:\\\\.|[^\"])*)\"",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex SteamAppKey = new(
        @"^Steam App\s+(\d+)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex SteamUninstallUrl = new(
        @"steam://uninstall/(\d+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public static IReadOnlyList<string> LibraryPaths(string libraryFoldersVdf)
    {
        if (string.IsNullOrWhiteSpace(libraryFoldersVdf))
            return Array.Empty<string>();

        var paths = new List<string>();
        foreach (Match match in PathEntry.Matches(libraryFoldersVdf))
        {
            var path = Unescape(match.Groups[1].Value).Trim().TrimEnd('\\', '/');
            if (path.Length == 0)
                continue;
            if (!paths.Any(existing => string.Equals(existing, path, StringComparison.OrdinalIgnoreCase)))
                paths.Add(path);
        }

        return paths;
    }

    public static SteamAppManifest? ParseAppState(string appManifestText)
    {
        if (string.IsNullOrWhiteSpace(appManifestText))
            return null;

        string? appId = null, name = null, installDir = null;
        foreach (Match match in QuotedField.Matches(appManifestText))
        {
            var field = match.Groups[1].Value;
            var value = Unescape(match.Groups[2].Value).Trim();
            if (field.Equals("appid", StringComparison.OrdinalIgnoreCase) && appId is null)
                appId = value;
            else if (field.Equals("name", StringComparison.OrdinalIgnoreCase) && name is null)
                name = value;
            else if (field.Equals("installdir", StringComparison.OrdinalIgnoreCase) && installDir is null)
                installDir = value;
        }

        if (string.IsNullOrWhiteSpace(appId) || string.IsNullOrWhiteSpace(installDir))
            return null;
        return new SteamAppManifest(appId, name ?? "", installDir);
    }

    public static string? AppIdFrom(string? uninstallKeyName, string? uninstallString)
    {
        if (uninstallKeyName is not null)
        {
            var key = SteamAppKey.Match(uninstallKeyName.Trim());
            if (key.Success)
                return key.Groups[1].Value;
        }

        if (uninstallString is not null)
        {
            var url = SteamUninstallUrl.Match(uninstallString);
            if (url.Success)
                return url.Groups[1].Value;
        }

        return null;
    }

    public static string CommonFolder(string libraryRoot, string installDir)
    {
        var root = libraryRoot.Trim().TrimEnd('\\', '/');
        var dir = installDir.Trim().Trim('"').Replace('/', '\\').TrimStart('\\');
        return root + @"\steamapps\common\" + dir;
    }

    private static string Unescape(string value) =>
        value.Replace(@"\\", @"\");
}
