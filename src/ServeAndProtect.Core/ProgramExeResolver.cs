using System.Reflection;
using System.Text.RegularExpressions;

namespace ServeAndProtect.Core;

/// <summary>
/// Picks a program's real executable from the files in its install folder.
/// An uninstaller, setup helper, or crash handler is never chosen.
/// </summary>
public static class ProgramExeResolver
{
    public const string ScriptExtenderSuffix = " (SKSE loader)";

    public static IReadOnlyList<string> PreferredFileNames { get; } = LoadPreferredFileNames();

    public static IReadOnlyList<string> ScriptExtenderFileNames { get; } =
        PreferredFileNames
            .Where(name => name.Contains("loader", StringComparison.OrdinalIgnoreCase)
                && name.Contains("skse", StringComparison.OrdinalIgnoreCase))
            .ToArray();

    public readonly record struct TopLevelFile(string Path, string FileName, long Length);

    public static bool IsUninstallerOrSetup(string? fileName)
    {
        var name = WinFileName.WithoutExtension(fileName);
        if (name.Length == 0)
            return false;
        if (name.StartsWith("unins", StringComparison.OrdinalIgnoreCase))
            return true;
        if (name.Contains("uninstall", StringComparison.OrdinalIgnoreCase))
            return true;
        if (name.Contains("setup", StringComparison.OrdinalIgnoreCase))
            return true;
        return false;
    }

    public static bool IsCrashHandler(string? fileName)
    {
        var name = WinFileName.WithoutExtension(fileName);
        return name.Contains("crash", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsIgnoredExecutable(string? fileName) =>
        IsUninstallerOrSetup(fileName) || IsCrashHandler(fileName);

    /// <summary>
    /// Returns a display-icon path only when it is a usable program file, not an icon or an uninstaller.
    /// Existence on disk is the caller's job.
    /// </summary>
    public static string? ParseDisplayIcon(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        var path = raw.Split(',')[0].Trim().Trim('"');
        if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            return null;
        if (IsIgnoredExecutable(path))
            return null;
        if (IsSteamClient(path))
            return null;
        return path;
    }

    public static bool IsSteamClient(string? path)
    {
        var name = WinFileName.Name(path);
        return name.Equals("steam.exe", StringComparison.OrdinalIgnoreCase)
            || name.Equals("steamservice.exe", StringComparison.OrdinalIgnoreCase);
    }

    public static IReadOnlyList<string> CandidateDirectories(string? installLocation, string? uninstallString, string? displayIcon)
    {
        var found = new List<string>();
        void Add(string? directory)
        {
            if (string.IsNullOrWhiteSpace(directory))
                return;
            var value = directory.Trim().Trim('"').TrimEnd('\\', '/');
            if (value.Length == 0)
                return;
            if (!found.Any(existing => string.Equals(existing, value, StringComparison.OrdinalIgnoreCase)))
                found.Add(value);
        }

        Add(installLocation?.Trim().Trim('"'));

        var uninstallPath = FirstPathToken(uninstallString);
        if (uninstallPath is not null && !IsSteamClient(uninstallPath))
        {
            var folder = WinFileName.Directory(uninstallPath);
            Add(folder);
            if (folder is not null
                && string.Equals(WinFileName.Name(folder), "Uninstall", StringComparison.OrdinalIgnoreCase))
            {
                Add(WinFileName.Directory(folder));
            }
        }

        var iconExe = ParseDisplayIcon(displayIcon);
        if (iconExe is not null)
            Add(WinFileName.Directory(iconExe));

        return found;
    }

    public static string? Choose(IEnumerable<TopLevelFile> files, string? displayName = null)
    {
        var usable = files
            .Where(file => file.FileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                && !IsIgnoredExecutable(file.FileName))
            .ToList();
        if (usable.Count == 0)
            return null;

        foreach (var preferred in PreferredNamesFor(displayName))
        {
            var match = usable.FirstOrDefault(file =>
                file.FileName.Equals(preferred, StringComparison.OrdinalIgnoreCase));
            if (match.Path is { Length: > 0 })
                return match.Path;
        }

        return usable.OrderByDescending(file => file.Length)
            .ThenBy(file => file.FileName, StringComparer.OrdinalIgnoreCase)
            .First().Path;
    }

    public static IReadOnlyList<string> ScriptExtenderLoaders(IEnumerable<TopLevelFile> files, string? alreadyChosen = null)
    {
        var chosen = alreadyChosen ?? "";
        var found = new List<string>();
        foreach (var file in files)
        {
            if (!file.FileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                continue;
            if (!ScriptExtenderFileNames.Any(name => name.Equals(file.FileName, StringComparison.OrdinalIgnoreCase)))
                continue;
            if (file.Path.Equals(chosen, StringComparison.OrdinalIgnoreCase))
                continue;
            if (!found.Any(path => path.Equals(file.Path, StringComparison.OrdinalIgnoreCase)))
                found.Add(file.Path);
        }

        return found;
    }

    public static string ScriptExtenderDisplayName(string programName) =>
        programName.Trim() + ScriptExtenderSuffix;

    public static IReadOnlyList<string> PreferredNamesFor(string? displayName)
    {
        var names = PreferredFileNames;
        if (string.IsNullOrWhiteSpace(displayName))
            return names;

        if (displayName.Contains("Creation Kit", StringComparison.OrdinalIgnoreCase))
        {
            return names
                .OrderBy(name => name.Equals("CreationKit.exe", StringComparison.OrdinalIgnoreCase) ? 0 : 1)
                .ToArray();
        }

        if (HasVrLabel(displayName))
        {
            return names
                .OrderBy(name =>
                {
                    if (name.Contains("vr", StringComparison.OrdinalIgnoreCase)
                        && !name.Contains("loader", StringComparison.OrdinalIgnoreCase))
                        return 0;
                    if (name.Contains("vr", StringComparison.OrdinalIgnoreCase))
                        return 1;
                    return 2;
                })
                .ToArray();
        }

        return names;
    }

    public static string? FirstPathToken(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
            return null;
        var text = command.Trim();
        if (text.StartsWith('"'))
        {
            var end = text.IndexOf('"', 1);
            return end > 1 ? text[1..end] : null;
        }

        var token = text.Split(' ', 2)[0].Trim();
        return token.Length == 0 ? null : token;
    }

    private static bool HasVrLabel(string displayName)
    {
        return Regex.IsMatch(displayName, @"(^|[^A-Za-z])VR([^A-Za-z]|$)", RegexOptions.IgnoreCase);
    }

    private static IReadOnlyList<string> LoadPreferredFileNames()
    {
        var names = new List<string>();
        var stream = typeof(ProgramExeResolver).Assembly
            .GetManifestResourceStream("ServeAndProtect.Core.preferred-executables.txt");
        if (stream is null)
            return names;

        using var reader = new StreamReader(stream);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var value = line.Trim();
            if (value.Length == 0 || value.StartsWith('#'))
                continue;
            names.Add(value);
        }

        return names;
    }
}

internal static class WinFileName
{
    public static string Name(string? path)
    {
        var value = (path ?? "").Trim().TrimEnd('\\', '/');
        if (value.Length == 0)
            return "";
        var index = Math.Max(value.LastIndexOf('\\'), value.LastIndexOf('/'));
        return index >= 0 ? value[(index + 1)..] : value;
    }

    public static string WithoutExtension(string? path)
    {
        var name = Name(path);
        var dot = name.LastIndexOf('.');
        return dot <= 0 ? name : name[..dot];
    }

    public static string? Directory(string? path)
    {
        var value = (path ?? "").Trim().TrimEnd('\\', '/');
        if (value.Length == 0)
            return null;
        var index = Math.Max(value.LastIndexOf('\\'), value.LastIndexOf('/'));
        return index > 0 ? value[..index] : null;
    }
}
