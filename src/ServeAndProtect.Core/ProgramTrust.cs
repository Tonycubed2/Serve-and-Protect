namespace ServeAndProtect.Core;

/// <summary>
/// What "Trust" covers. A trusted file is remembered by its SHA-256. When it lives in its own folder under
/// Program Files, the whole program is trusted too (its install folder plus the publisher that signed it),
/// so the trust survives the program's updates. Shared folders (Windows, Common Files, WindowsApps) never
/// become a program folder. Serve and Protect always trusts its own install folder.
/// </summary>
public static class ProgramTrust
{
    private static readonly string[] SharedTopFolders =
    [
        "common files", "windowsapps", "windows defender", "windows defender advanced threat protection",
        "microsoft", "windows nt", "windows mail", "windows media player", "windows photo viewer",
        "windows portable devices", "windows security", "windows sidebar", "windowspowershell",
        "internet explorer", "modifiablewindowsapps", "dotnet", "reference assemblies", "msbuild",
        "uninstall information", "package cache",
    ];

    /// <summary>
    /// The program's install folder: "C:\Program Files\Vendor" (or Program Files (x86)) for a file at any
    /// depth below it. Null for files outside Program Files or in a shared folder.
    /// </summary>
    public static string? ProgramFolder(string? path, string? programFiles = null, string? programFilesX86 = null)
    {
        var normalized = WinPath.Normalize(path);
        if (normalized.Length == 0)
            return null;
        foreach (var root in Roots(programFiles, programFilesX86))
        {
            if (!normalized.StartsWith(root + "\\", StringComparison.Ordinal))
                continue;
            var rest = normalized[(root.Length + 1)..];
            var slash = rest.IndexOf('\\');
            if (slash <= 0)
                return null; // A file directly in Program Files has no folder of its own.
            var top = rest[..slash];
            if (SharedTopFolders.Contains(top, StringComparer.Ordinal))
                return null;
            return root + "\\" + top;
        }

        return null;
    }

    /// <summary>
    /// A trusted program covers a file when the file is in the program's folder and, if the trust was given to
    /// a signed program, the file is signed by the same publisher. An unsigned program's trust covers its
    /// folder only; Program Files can only be written by administrators.
    /// </summary>
    public static bool Covers(string? trustedFolder, string? trustedPublisher, string? path, string? publisher)
    {
        if (string.IsNullOrWhiteSpace(trustedFolder) || string.IsNullOrWhiteSpace(path))
            return false;
        if (!WinPath.IsUnder(path, trustedFolder))
            return false;
        if (string.IsNullOrWhiteSpace(trustedPublisher))
            return true;
        return string.Equals(trustedPublisher.Trim(), publisher?.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Serve and Protect's own files: anything in its install folder.</summary>
    public static bool IsSelf(string? path, string? installFolder) =>
        !string.IsNullOrWhiteSpace(installFolder)
        && !string.IsNullOrWhiteSpace(path)
        && WinPath.IsUnder(path, installFolder);

    private static IEnumerable<string> Roots(string? programFiles, string? programFilesX86)
    {
        var roots = new List<string>();
        foreach (var root in new[] { programFiles, programFilesX86, @"C:\Program Files", @"C:\Program Files (x86)" })
        {
            var value = WinPath.Normalize(root);
            if (value.Length > 0 && !roots.Contains(value))
                roots.Add(value);
        }

        return roots;
    }
}
