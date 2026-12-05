namespace ServeAndProtect.Core;

public enum StartupLocation
{
    RegistryValue,
    StartupFolderFile,
}

/// <summary>A quarantined Run value or Startup-folder file that can be put back.</summary>
public sealed class StartupQuarantineRecord
{
    public string Id { get; set; } = "";
    public StartupLocation Location { get; set; }
    public string OriginalPath { get; set; } = "";
    public string? Data { get; set; }
    public string? QuarantinePath { get; set; }
    public DateTimeOffset QuarantinedAt { get; set; }
    public string? Reason { get; set; }
}

public static class StartupEntryGuard
{
    /// <summary>Registry ids are "HKCU|path|value". Folder ids are "FILE|full path".</summary>
    public static string FolderId(string path) => "FILE|" + path;

    public static bool IsFolderId(string id) => id.StartsWith("FILE|", StringComparison.OrdinalIgnoreCase);

    public static string FolderPath(string id) => IsFolderId(id) ? id[5..] : "";

    public static bool IsWinlogon(string id) => id.Contains("\\Winlogon|", StringComparison.OrdinalIgnoreCase);

    public static GuardItem RegistryItem(string id, string data)
    {
        var parts = id.Split('|');
        var name = parts.Length == 3 ? parts[2] : id;
        var where = parts.Length == 3 ? parts[0] + "\\" + parts[1] : "";
        return new GuardItem(GuardKind.StartupEntries, id, name, data, data) { Note = where };
    }

    public static GuardItem FolderItem(string path, long length, DateTime lastWriteUtc) =>
        new(GuardKind.StartupEntries, FolderId(path), WinPath.FileName(path), path,
            length.ToString(System.Globalization.CultureInfo.InvariantCulture) + "|" + lastWriteUtc.Ticks.ToString(System.Globalization.CultureInfo.InvariantCulture))
        { Note = "Startup folder" };

    /// <summary>desktop.ini is written by Explorer in every Startup folder.</summary>
    public static bool IsIgnoredFolderFile(string path) =>
        WinPath.FileName(path) is "desktop.ini" or "thumbs.db";

    public static bool IsOwn(string id, string? data) =>
        id.Contains("Serve and Protect", StringComparison.OrdinalIgnoreCase)
        || WinPath.FileName(CommandPatterns.FirstToken(data)) == "serveandprotect.exe";

    public static CommandRisk Classify(string? data) => CommandPatterns.Classify(data);

    /// <summary>
    /// Safe quarantine file name: never lets a value name escape the quarantine folder.
    /// </summary>
    public static string QuarantineFileName(string originalPath, DateTimeOffset at)
    {
        var leaf = WinPath.FileName(originalPath);
        var safe = new string(leaf.Select(ch => char.IsLetterOrDigit(ch) || ch is '.' or '-' or '_' ? ch : '_').ToArray());
        if (safe.Length == 0)
            safe = "entry";
        return at.ToUniversalTime().ToString("yyyyMMddHHmmss", System.Globalization.CultureInfo.InvariantCulture) + "-" + safe + ".quarantine";
    }
}
