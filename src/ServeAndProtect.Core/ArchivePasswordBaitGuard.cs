using System.Text;
using System.Text.RegularExpressions;

namespace ServeAndProtect.Core;

public sealed record ArchivePasswordPrompt(
    bool Detected,
    string Reason,
    string? ArchiveName,
    string? ArchivePath);

public sealed record ArchiveDeletePlan(
    string? ArchivePath,
    IReadOnlyList<string> Parts,
    string? Problem);

public sealed record ArchiveDeleteOutcome(
    IReadOnlyList<string> Recycled,
    IReadOnlyList<string> Failed,
    string Summary);

/// <summary>
/// Password-locked downloaded archives are a common fake-movie / malware-evasion bait.
/// This is a separate finding from a fake Microsoft sign-in: the archive tool is legitimate,
/// and the unexpected password prompt is the warning.
/// </summary>
public static class ArchivePasswordBaitGuard
{
    public const string AlertTitle = "Password-locked archive";

    private static readonly string[] ArchiveToolFileNames =
    [
        "winrar.exe",
        "rar.exe",
        "unrar.exe",
        "winrar64.exe",
        "7zfm.exe",
        "7zg.exe",
        "7z.exe",
        "7zfm64.exe",
        "peazip.exe",
        "pea.exe",
        "bandizip.exe",
        "bandizip64.exe",
        "bz.exe",
        "winzip64.exe",
        "winzip32.exe",
        "winzip.exe",
        "izarc.exe",
        "izarc2go.exe",
        "nanazip.exe",
        "nanazipc.exe",
        "hamstersoft.exe",
        "powerarchiver.exe",
        "betterzip.exe",
        "jzip.exe",
        "extractnow.exe",
    ];

    private static readonly string[] PasswordPromptNeedles =
    [
        "enter password",
        "enter the password",
        "password required",
        "archive password",
        "encrypted archive",
        "password for the encrypted",
        "this archive is encrypted",
        "the archive is encrypted",
    ];

    private static readonly string[] ArchiveWordingNeedles =
    [
        "encrypted archive",
        "use for all archives",
        "organize passwords",
        "password for the encrypted",
        "extracting from",
        "this archive is encrypted",
        "the archive is encrypted",
    ];

    private static readonly Regex ArchiveNamePattern = new(
        @"([^\s\\/:*?""<>|]+?\.(?:7z|zip|rar|zipx|cab|tar|gz|tgz|bz2|xz)(?:\.\d{3})?|[^\s\\/:*?""<>|]+?\.part\d+\.rar|[^\s\\/:*?""<>|]+?\.r\d{2}|[^\s\\/:*?""<>|]+?\.\d{3})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private static readonly Regex SplitNumericPattern = new(
        @"^(?<stem>.+)\.(?<index>\d{3})$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private static readonly Regex SplitPartRarPattern = new(
        @"^(?<stem>.+)\.part(?<index>\d+)\.rar$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private static readonly Regex OldRarVolumePattern = new(
        @"^(?<stem>.+)\.r(?<index>\d{2})$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    public static bool IsArchiveTool(string? processPath)
    {
        var file = WinPath.FileName(processPath);
        return file.Length > 0 && ArchiveToolFileNames.Contains(file);
    }

    public static bool MentionsEncryptedArchive(string? title, string? text)
    {
        var combined = Combine(title, text);
        return combined.Length > 0 && ArchiveWordingNeedles.Any(needle => combined.Contains(needle, StringComparison.Ordinal));
    }

    public static bool LooksLikePasswordPrompt(string? title, string? text)
    {
        var combined = Combine(title, text);
        if (combined.Length == 0)
            return false;
        if (PasswordPromptNeedles.Any(needle => combined.Contains(needle, StringComparison.Ordinal)))
            return true;
        return combined.Contains("password", StringComparison.Ordinal)
            && (combined.Contains("archive", StringComparison.Ordinal) || combined.Contains("encrypted", StringComparison.Ordinal));
    }

    public static bool LooksLikeArchivePasswordPrompt(string? processPath, string? title, string? text)
    {
        if (MentionsEncryptedArchive(title, text) && LooksLikePasswordPrompt(title, text))
            return true;
        return IsArchiveTool(processPath) && LooksLikePasswordPrompt(title, text);
    }

    public static ArchivePasswordPrompt Evaluate(
        string processPath,
        string? windowTitle,
        string? windowText,
        string? commandLine = null,
        IEnumerable<string>? otherWindowTexts = null)
    {
        if (!LooksLikeArchivePasswordPrompt(processPath, windowTitle, windowText)
            && !(IsArchiveTool(processPath) && otherWindowTexts is not null && otherWindowTexts.Any(item => LooksLikePasswordPrompt(item, item))))
        {
            return new ArchivePasswordPrompt(false, "This window is not an archive password prompt.", null, null);
        }

        var texts = new List<string>();
        if (!string.IsNullOrWhiteSpace(windowTitle))
            texts.Add(windowTitle);
        if (!string.IsNullOrWhiteSpace(windowText))
            texts.Add(windowText);
        if (otherWindowTexts is not null)
            texts.AddRange(otherWindowTexts.Where(item => !string.IsNullOrWhiteSpace(item)));

        var name = ArchiveNameFromWindows(texts);
        var path = ArchivePathFromCommandLine(commandLine);
        if (path is null && name is not null)
            path = ArchivePathFromCommandLine(commandLine, name);

        return new ArchivePasswordPrompt(
            true,
            "An archive tool asked for a password. Unexpected password prompts on downloaded archives are a common fake-movie and malware-evasion scam. This is not a Microsoft sign-in.",
            name ?? (path is null ? null : WinPath.FileName(path)),
            path);
    }

    public static string? ArchiveNameFromWindows(IEnumerable<string> texts)
    {
        foreach (var text in texts)
        {
            var name = ArchiveNameFromText(text);
            if (name is not null)
                return name;
        }

        return null;
    }

    public static string? ArchiveNameFromText(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return null;

        var encrypted = Regex.Match(text, @"encrypted archive\s+([^\r\n]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        if (encrypted.Success)
        {
            var candidate = CleanName(encrypted.Groups[1].Value);
            if (LooksLikeArchiveName(candidate))
                return candidate;
        }

        var extracting = Regex.Match(text, @"extracting from\s+([^\r\n]+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        if (extracting.Success)
        {
            var candidate = CleanName(extracting.Groups[1].Value);
            if (LooksLikeArchiveName(candidate))
                return candidate;
        }

        foreach (Match match in ArchiveNamePattern.Matches(text))
        {
            var candidate = CleanName(match.Groups[1].Value);
            if (LooksLikeArchiveName(candidate))
                return candidate;
        }

        return null;
    }

    public static string? ArchivePathFromCommandLine(string? commandLine, string? expectedName = null)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
            return null;

        string? named = null;
        foreach (var token in SplitCommandLine(commandLine))
        {
            if (!LooksLikeArchivePath(token))
                continue;
            if (expectedName is null)
                return token.Trim().Trim('"');
            if (WinPath.FileName(token).Equals(WinPath.FileName(expectedName), StringComparison.Ordinal))
                return token.Trim().Trim('"');
            named ??= token.Trim().Trim('"');
        }

        return expectedName is null ? named : null;
    }

    public static string? ResolveArchivePath(
        string? commandLine,
        IEnumerable<string> windowTexts,
        Func<string, bool> fileExists,
        Func<string, IEnumerable<string>> listFiles,
        IEnumerable<string>? searchFolders = null)
    {
        var name = ArchiveNameFromWindows(windowTexts);
        var fromCommand = ArchivePathFromCommandLine(commandLine, name) ?? ArchivePathFromCommandLine(commandLine);
        if (fromCommand is not null && fileExists(fromCommand))
            return fromCommand;

        if (name is null && fromCommand is not null)
            name = PathFileName(fromCommand);
        if (name is null)
            return fromCommand;

        var folders = new List<string>();
        if (fromCommand is not null)
        {
            var directory = DirectoryName(fromCommand);
            if (directory.Length > 0)
                folders.Add(directory);
        }

        foreach (var token in SplitCommandLine(commandLine ?? ""))
        {
            var directory = DirectoryName(token.Trim().Trim('"'));
            if (directory.Length > 0)
                folders.Add(directory);
        }

        if (searchFolders is not null)
            folders.AddRange(searchFolders.Where(folder => !string.IsNullOrWhiteSpace(folder)));

        foreach (var folder in folders.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            IEnumerable<string> files;
            try
            {
                files = listFiles(folder);
            }
            catch
            {
                continue;
            }

            foreach (var file in files)
            {
                if (PathFileName(file).Equals(name, StringComparison.OrdinalIgnoreCase) && fileExists(file))
                    return file;
            }

            var combined = CombinePath(folder, name);
            if (fileExists(combined))
                return combined;
        }

        return fromCommand;
    }

    public static ArchiveDeletePlan PlanDeletion(
        string? archivePath,
        Func<string, IEnumerable<string>> listFiles,
        Func<string, bool> fileExists)
    {
        if (string.IsNullOrWhiteSpace(archivePath))
            return new ArchiveDeletePlan(null, Array.Empty<string>(), "The archive file could not be identified.");

        var path = archivePath.Trim().Trim('"');
        var folder = DirectoryName(path);
        IReadOnlyList<string> siblings;
        try
        {
            siblings = folder.Length == 0
                ? new[] { path }
                : SiblingParts(path, listFiles(folder));
        }
        catch (Exception ex)
        {
            siblings = fileExists(path) ? new[] { path } : Array.Empty<string>();
            if (siblings.Count == 0)
                return new ArchiveDeletePlan(path, siblings, "The archive folder could not be listed: " + ex.Message);
        }

        if (siblings.Count == 0 && fileExists(path))
            siblings = new[] { path };

        if (siblings.Count == 0)
            return new ArchiveDeletePlan(path, siblings, "The archive file is not there now.");

        return new ArchiveDeletePlan(path, siblings, null);
    }

    public static IReadOnlyList<string> SiblingParts(string archivePath, IEnumerable<string> filesInSameFolder)
    {
        var fileName = PathFileName(archivePath);
        var folder = DirectoryName(archivePath);
        var files = filesInSameFolder
            .Select(file => file.Contains('\\') || file.Contains('/') ? file : CombinePath(folder, file))
            .ToList();

        var split = SplitNumericPattern.Match(fileName);
        if (split.Success)
        {
            var stem = split.Groups["stem"].Value;
            return files
                .Where(file => SplitNumericPattern.Match(PathFileName(file)) is { Success: true } match
                    && match.Groups["stem"].Value.Equals(stem, StringComparison.OrdinalIgnoreCase))
                .OrderBy(file => PathFileName(file), StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        var partRar = SplitPartRarPattern.Match(fileName);
        if (partRar.Success)
        {
            var stem = partRar.Groups["stem"].Value;
            return files
                .Where(file => SplitPartRarPattern.Match(PathFileName(file)) is { Success: true } match
                    && match.Groups["stem"].Value.Equals(stem, StringComparison.OrdinalIgnoreCase))
                .OrderBy(PartIndex)
                .ThenBy(file => PathFileName(file), StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        string? rarStem = null;
        if (fileName.EndsWith(".rar", StringComparison.OrdinalIgnoreCase) && !SplitPartRarPattern.IsMatch(fileName))
            rarStem = fileName[..^4];
        else if (OldRarVolumePattern.Match(fileName) is { Success: true } volume)
            rarStem = volume.Groups["stem"].Value;

        if (rarStem is not null)
        {
            return files
                .Where(file =>
                {
                    var name = PathFileName(file);
                    if (name.Equals(rarStem + ".rar", StringComparison.OrdinalIgnoreCase))
                        return true;
                    return OldRarVolumePattern.Match(name) is { Success: true } match
                        && match.Groups["stem"].Value.Equals(rarStem, StringComparison.OrdinalIgnoreCase);
                })
                .OrderBy(file => PathFileName(file).EndsWith(".rar", StringComparison.OrdinalIgnoreCase) ? -1 : PartIndex(file))
                .ThenBy(file => PathFileName(file), StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        var exact = files.FirstOrDefault(file => PathFileName(file).Equals(fileName, StringComparison.OrdinalIgnoreCase));
        return exact is null ? new[] { archivePath } : new[] { exact };
    }

    public static ArchiveDeleteOutcome Delete(
        IReadOnlyList<string> paths,
        Func<string, bool> recycle,
        Func<string, bool> exists,
        Func<string, string?>? refuse = null)
    {
        var recycled = new List<string>();
        var failed = new List<string>();
        foreach (var path in paths)
        {
            if (refuse?.Invoke(path) is { Length: > 0 } reason)
            {
                failed.Add(path + " (" + reason + ")");
                continue;
            }

            if (!exists(path))
            {
                failed.Add(path + " (already gone)");
                continue;
            }

            try
            {
                if (recycle(path) && !exists(path))
                    recycled.Add(path);
                else
                    failed.Add(path + " (still present after the recycle attempt)");
            }
            catch (Exception ex)
            {
                failed.Add(path + " (" + ex.Message + ")");
            }
        }

        return new ArchiveDeleteOutcome(recycled, failed, FormatDeleteSummary(recycled, failed));
    }

    public static string FormatDeleteSummary(IReadOnlyList<string> recycled, IReadOnlyList<string> failed)
    {
        var text = new StringBuilder();
        if (recycled.Count == 0 && failed.Count == 0)
            return "No archive files were listed to delete.";
        if (recycled.Count > 0)
        {
            text.AppendLine(recycled.Count == 1
                ? "Moved to the Recycle Bin:"
                : "Moved to the Recycle Bin (" + recycled.Count + " files):");
            foreach (var path in recycled)
                text.AppendLine(path);
        }

        if (failed.Count > 0)
        {
            if (text.Length > 0)
                text.AppendLine();
            text.AppendLine("Could not remove:");
            foreach (var path in failed)
                text.AppendLine(path);
        }

        return text.ToString().TrimEnd();
    }

    public static string DescribeAlert(
        string processPath,
        string? publisher,
        string? archivePath,
        IReadOnlyList<string> parts,
        string? downloadSource,
        string? problem)
    {
        var text = new StringBuilder();
        text.AppendLine("An archive tool asked for a password.");
        text.AppendLine("Unexpected password prompts on downloaded movies or TV archives are a common bait scam: the password is withheld so the file is not scanned, or the user is sent to another site. This is not a Microsoft sign-in.");
        text.AppendLine();
        text.AppendLine("Program: " + processPath);
        text.AppendLine("Publisher: " + (string.IsNullOrWhiteSpace(publisher) ? "not signed or signature not valid" : publisher));
        if (!string.IsNullOrWhiteSpace(archivePath))
            text.AppendLine("Archive: " + archivePath);
        else
            text.AppendLine("Archive: could not be identified from the command line or window text.");
        if (parts.Count > 1)
        {
            text.AppendLine("Split archive parts:");
            foreach (var part in parts)
                text.AppendLine("  " + part);
        }

        text.AppendLine("Download source: " + (downloadSource ?? "not recorded by Windows"));
        if (!string.IsNullOrWhiteSpace(problem))
            text.AppendLine(problem);
        text.AppendLine();
        text.Append("Delete the archive sends the listed file");
        text.Append(parts.Count > 1 ? "s" : "");
        text.Append(" to the Recycle Bin. Keep it if this is your own encrypted archive.");
        return text.ToString();
    }

    public static IReadOnlyList<string> SplitCommandLine(string commandLine)
    {
        var tokens = new List<string>();
        var current = new StringBuilder();
        var quoted = false;
        foreach (var ch in commandLine)
        {
            if (ch == '"')
            {
                quoted = !quoted;
                continue;
            }

            if (!quoted && char.IsWhiteSpace(ch))
            {
                if (current.Length > 0)
                {
                    tokens.Add(current.ToString());
                    current.Clear();
                }

                continue;
            }

            current.Append(ch);
        }

        if (current.Length > 0)
            tokens.Add(current.ToString());
        return tokens;
    }

    private static bool LooksLikeArchivePath(string token)
    {
        var value = token.Trim().Trim('"');
        if (value.Length < 4 || value.StartsWith('-') || value.StartsWith('/'))
            return false;
        return LooksLikeArchiveName(PathFileName(value));
    }

    private static bool LooksLikeArchiveName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
            return false;
        var file = PathFileName(name);
        return ArchiveNamePattern.IsMatch(file) && !file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);
    }

    private static string CleanName(string value)
    {
        var trimmed = value.Trim().Trim('"', '\'', '.', ',', ';');
        var slash = Math.Max(trimmed.LastIndexOf('\\'), trimmed.LastIndexOf('/'));
        return slash >= 0 ? trimmed[(slash + 1)..] : trimmed;
    }

    private static string Combine(string? title, string? text) =>
        ((title ?? "") + " " + (text ?? "")).Trim().ToLowerInvariant();

    private static string PathFileName(string path)
    {
        var value = path.Trim().Trim('"');
        var index = Math.Max(value.LastIndexOf('\\'), value.LastIndexOf('/'));
        return index >= 0 ? value[(index + 1)..] : value;
    }

    private static string DirectoryName(string path)
    {
        var value = path.Trim().Trim('"').TrimEnd('\\', '/');
        var index = Math.Max(value.LastIndexOf('\\'), value.LastIndexOf('/'));
        return index > 0 ? value[..index] : "";
    }

    private static string CombinePath(string folder, string name)
    {
        if (string.IsNullOrWhiteSpace(folder))
            return name;
        var separator = folder.Contains('/') && !folder.Contains('\\') ? "/" : "\\";
        return folder.TrimEnd('\\', '/') + separator + name.TrimStart('\\', '/');
    }

    private static int PartIndex(string path)
    {
        var name = PathFileName(path);
        var part = SplitPartRarPattern.Match(name);
        if (part.Success && int.TryParse(part.Groups["index"].Value, out var partIndex))
            return partIndex;
        var volume = OldRarVolumePattern.Match(name);
        if (volume.Success && int.TryParse(volume.Groups["index"].Value, out var volumeIndex))
            return volumeIndex;
        var numeric = SplitNumericPattern.Match(name);
        if (numeric.Success && int.TryParse(numeric.Groups["index"].Value, out var numericIndex))
            return numericIndex;
        return int.MaxValue;
    }

}
