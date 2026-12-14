using System.Globalization;

namespace ServeAndProtect.Core;

/// <summary>What is known about a program the moment it starts. Cheap facts only: no file hash.</summary>
public sealed record SnapshotCandidate(
    string Path,
    string? CommandLine,
    string? Publisher,
    bool SignatureValid,
    bool HasMarkOfTheWeb,
    bool Trusted,
    bool SeenBefore,
    bool StartedByServeAndProtect,
    bool IsServeAndProtect,
    bool IsListedProgram = false);

public enum SnapshotTrigger
{
    None,
    WindowsInstaller,
    InstallerName,
    UpdaterName,
    DownloadedFromInternet,
    Unsigned,
    NewProgram,
}

public sealed record SnapshotDecision(SnapshotTrigger Trigger, string Reason)
{
    public bool Snapshot => Trigger != SnapshotTrigger.None;
}

/// <summary>A snapshot this app created. Only these are ever deleted by the app.</summary>
public sealed class AppSnapshot
{
    public string Id { get; set; } = "";
    public string Volume { get; set; } = "";
    public string DeviceObject { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
    public string Program { get; set; } = "";
}

/// <summary>Which programs get a Volume Shadow Copy snapshot before they can change files.</summary>
public static class SnapshotPolicy
{
    public static readonly TimeSpan MinimumInterval = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan SuspendCap = TimeSpan.FromSeconds(10);

    private static readonly string[] InstallerWords = { "setup", "install", "unins", "patch", "upgrade" };
    private static readonly string[] UpdaterWords = { "update", "updater" };

    private static readonly string[] DefenderFiles =
    {
        "msmpeng.exe", "mpcmdrun.exe", "nissrv.exe", "mpdefendercoreservice.exe", "mpdlpservice.exe",
        "securityhealthservice.exe", "securityhealthsystray.exe", "mssense.exe", "sensendr.exe",
    };

    public static SnapshotDecision Decide(SnapshotCandidate candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate.Path))
            return None("The program path is unknown.");
        if (candidate.IsServeAndProtect || candidate.StartedByServeAndProtect)
            return None("Serve and Protect itself or a command it ran.");

        var file = WinPath.FileName(candidate.Path);
        var normalized = WinPath.Normalize(candidate.Path);
        if (IsDefender(normalized, file))
            return None("Microsoft Defender.");

        if (file == "msiexec.exe")
            return new SnapshotDecision(SnapshotTrigger.WindowsInstaller, "Windows Installer (msiexec) started.");

        var windows = IsWindowsFolder(normalized);
        var stem = Path.GetFileNameWithoutExtension(file);
        if (!windows && InstallerWords.Any(word => stem.Contains(word, StringComparison.OrdinalIgnoreCase)))
            return new SnapshotDecision(SnapshotTrigger.InstallerName, "Its name looks like an installer.");
        if (windows)
            return None("A Windows component.");

        if (candidate.HasMarkOfTheWeb)
            return new SnapshotDecision(SnapshotTrigger.DownloadedFromInternet, "It was downloaded from the internet.");
        // A game or tool the user put on the Programs list, a program one of those started, or a game in a game library
        // folder is a launch, not an install. Installer names and downloads above still get a snapshot.
        if (candidate.IsListedProgram)
            return None("A program on your Programs list, or started by one.");
        if (IsGameLibraryFolder(normalized))
            return None("A game in a game library folder.");
        if (!candidate.SignatureValid)
            return new SnapshotDecision(SnapshotTrigger.Unsigned, "It is not signed by a verified publisher.");
        if (UpdaterWords.Any(word => stem.Contains(word, StringComparison.OrdinalIgnoreCase)) && !candidate.SeenBefore)
            return new SnapshotDecision(SnapshotTrigger.UpdaterName, "A new updater program started.");
        if (!candidate.SeenBefore && !candidate.Trusted)
            return new SnapshotDecision(SnapshotTrigger.NewProgram, "This program has not run on this PC before.");
        return None("A signed program that has run here before.");
    }

    /// <summary>Folders where launchers keep the games they installed (Steam, GOG, Epic, Xbox).</summary>
    public static bool IsGameLibraryFolder(string normalizedPath)
    {
        var path = WinPath.Normalize(normalizedPath);
        return path.Contains("\\steamapps\\common\\", StringComparison.Ordinal)
            || path.Contains("\\gog galaxy\\games\\", StringComparison.Ordinal)
            || path.Contains("\\epic games\\", StringComparison.Ordinal)
            || path.Contains("\\xboxgames\\", StringComparison.Ordinal);
    }

    /// <summary>
    /// Windows' own folders. Windows\Temp is not included: anything can write there.
    /// Store apps under WindowsApps are installed by Windows and are signed packages.
    /// </summary>
    public static bool IsWindowsFolder(string normalizedPath)
    {
        var path = WinPath.Normalize(normalizedPath);
        if (path.Length < 3)
            return false;
        var rest = path[2..];
        if (rest.StartsWith("\\windows\\temp\\", StringComparison.Ordinal))
            return false;
        return rest.StartsWith("\\windows\\", StringComparison.Ordinal)
            || rest.StartsWith("\\program files\\windowsapps\\", StringComparison.Ordinal);
    }

    public static bool IsDefender(string normalizedPath, string fileName)
    {
        var path = WinPath.Normalize(normalizedPath);
        if (DefenderFiles.Contains(fileName.ToLowerInvariant()))
            return true;
        return path.Contains("\\programdata\\microsoft\\windows defender\\", StringComparison.Ordinal)
            || path.Contains("\\program files\\windows defender\\", StringComparison.Ordinal)
            || path.Contains("\\program files\\windows defender advanced threat protection\\", StringComparison.Ordinal)
            || path.Contains("\\program files (x86)\\windows defender\\", StringComparison.Ordinal);
    }

    /// <summary>The fixed drives to snapshot: the system drive and the drive the program runs from.</summary>
    public static IReadOnlyList<string> VolumesFor(string programPath, string systemDirectory, Func<string, bool> isFixedDrive)
    {
        var list = new List<string>();
        foreach (var path in new[] { systemDirectory, programPath })
        {
            var root = DriveRoot(path);
            if (root is null || list.Contains(root, StringComparer.OrdinalIgnoreCase))
                continue;
            if (isFixedDrive(root))
                list.Add(root);
        }

        return list;
    }

    /// <summary>"C:\" for a drive-letter path; null for UNC or relative paths.</summary>
    public static string? DriveRoot(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length < 2 || path[1] != ':' || !char.IsLetter(path[0]))
            return null;
        return char.ToUpperInvariant(path[0]) + ":\\";
    }

    /// <summary>A snapshot of this volume younger than the minimum interval, to share with a burst of child processes.</summary>
    public static AppSnapshot? Reusable(IEnumerable<AppSnapshot> ours, string volume, DateTimeOffset now) =>
        ours.Where(item => item.Volume.Equals(volume, StringComparison.OrdinalIgnoreCase) && now - item.CreatedAt < MinimumInterval && now >= item.CreatedAt)
            .OrderByDescending(item => item.CreatedAt)
            .FirstOrDefault();

    /// <summary>Snapshot IDs are GUIDs in braces. Anything else is refused so it cannot change a WQL query.</summary>
    public static bool IsSafeShadowId(string? id) =>
        !string.IsNullOrEmpty(id) && id.Length == 38 && id[0] == '{' && id[^1] == '}' && Guid.TryParse(id, out _);

    private static SnapshotDecision None(string reason) => new(SnapshotTrigger.None, reason);
}

public static class SnapshotRetention
{
    public const int DefaultDays = 14;
    public const int DefaultMaxCount = 20;

    /// <summary>
    /// Snapshots to delete: everything older than the day limit and everything past the newest
    /// <paramref name="maxCount"/>. Only the app's own snapshots are passed in.
    /// </summary>
    public static IReadOnlyList<AppSnapshot> SelectForDeletion(IEnumerable<AppSnapshot> ours, DateTimeOffset now, int days, int maxCount)
    {
        days = Math.Max(1, days);
        maxCount = Math.Max(1, maxCount);
        var ordered = ours.OrderByDescending(item => item.CreatedAt).ToList();
        var keep = ordered.Where(item => now - item.CreatedAt <= TimeSpan.FromDays(days)).Take(maxCount).ToHashSet();
        return ordered.Where(item => !keep.Contains(item)).ToList();
    }
}

public static class ShadowStorageRule
{
    /// <summary>True when the maximum shadow storage is set below 5% of the volume. Unbounded storage is fine.</summary>
    public static bool NeedsResize(ulong maxSpaceBytes, ulong volumeBytes)
    {
        if (volumeBytes == 0 || maxSpaceBytes == 0 || maxSpaceBytes == ulong.MaxValue)
            return false;
        return maxSpaceBytes < volumeBytes / 20;
    }

    public static string[] ResizeArguments(string volume)
    {
        var root = SnapshotPolicy.DriveRoot(volume) ?? throw new ArgumentException("A drive letter is required.", nameof(volume));
        var drive = root[..2];
        return new[] { "resize", "shadowstorage", "/for=" + drive, "/on=" + drive, "/maxsize=10%" };
    }
}

public sealed record SnapshotSettings(bool Enabled, int RetentionDays, int MaxCount)
{
    public static SnapshotSettings Default => new(true, SnapshotRetention.DefaultDays, SnapshotRetention.DefaultMaxCount);
}

public enum FileOutcome
{
    Added,
    Replaced,
    Deleted,
}

public enum RestoreStepKind
{
    RestoreOriginal,
    DeleteAdded,
}

/// <summary>One file step. <see cref="SaveCurrentTo"/> keeps today's file so the restore can be undone.</summary>
public sealed record RestoreStep(
    RestoreStepKind Kind,
    FileOutcome Outcome,
    string Target,
    string? OriginalInSnapshot,
    string SaveCurrentTo);

public static class InstallRestorePlanner
{
    /// <summary>Every distinct path the program touched, including the old name of renamed files.</summary>
    public static IReadOnlyList<string> TouchedPaths(InstallJournalDocument document)
    {
        var paths = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var record in document.Files)
        {
            foreach (var path in new[] { record.OldPath, record.Path })
            {
                if (string.IsNullOrWhiteSpace(path) || IsOwnData(path))
                    continue;
                if (seen.Add(path))
                    paths.Add(path);
            }
        }

        return paths;
    }

    /// <summary>
    /// What happened to one path, judged by whether it was in the snapshot (before) and exists now.
    /// An installer that deletes and re-creates a file counts as Replaced, not Added.
    /// </summary>
    public static FileOutcome? Classify(bool existedBefore, bool existsNow) => (existedBefore, existsNow) switch
    {
        (false, true) => FileOutcome.Added,
        (true, true) => FileOutcome.Replaced,
        (true, false) => FileOutcome.Deleted,
        _ => null,
    };

    /// <summary>
    /// Builds the file steps. <paramref name="snapshotFor"/> gives the snapshot device for a path's drive, or null.
    /// Without a snapshot for that drive, "before" is judged from the journal: a file the program created counts as added.
    /// </summary>
    public static IReadOnlyList<RestoreStep> Plan(
        InstallJournalDocument document,
        Func<string, string?> snapshotFor,
        Func<string, bool> exists,
        string replacedFolder)
    {
        var steps = new List<RestoreStep>();
        foreach (var path in TouchedPaths(document))
        {
            var device = snapshotFor(path);
            var shadow = device is null ? null : ShadowPath.Map(device, path);
            bool existedBefore;
            if (shadow is not null)
                existedBefore = exists(shadow);
            else
                existedBefore = !FirstKindIs(document, path, "Created") && !IsRenameTarget(document, path);
            var outcome = Classify(existedBefore, exists(path));
            if (outcome is null)
                continue;
            var save = SavePath(replacedFolder, path);
            if (outcome == FileOutcome.Added)
                steps.Add(new RestoreStep(RestoreStepKind.DeleteAdded, FileOutcome.Added, path, null, save));
            else
                steps.Add(new RestoreStep(RestoreStepKind.RestoreOriginal, outcome.Value, path, shadow, save));
        }

        return steps;
    }

    /// <summary>backups\id\replaced\C\Program Files\App\x.dll</summary>
    public static string SavePath(string replacedFolder, string target)
    {
        var root = SnapshotPolicy.DriveRoot(target);
        var relative = root is null ? WinPath.FileName(target) : target[0].ToString().ToUpperInvariant() + "\\" + target[3..];
        return replacedFolder.TrimEnd('\\') + "\\" + relative;
    }

    public static (int Changed, int Added, int Deleted) Counts(InstallJournalDocument document)
    {
        int changed = 0, added = 0, deleted = 0;
        foreach (var group in document.Files.Where(item => !IsOwnData(item.Path)).GroupBy(item => item.Path, StringComparer.OrdinalIgnoreCase))
        {
            var first = group.First().Kind;
            var last = group.Last().Kind;
            if (last.Equals("Deleted", StringComparison.OrdinalIgnoreCase))
            {
                if (!first.Equals("Created", StringComparison.OrdinalIgnoreCase))
                    deleted++;
            }
            else if (first.Equals("Created", StringComparison.OrdinalIgnoreCase) || first.Equals("Renamed", StringComparison.OrdinalIgnoreCase))
            {
                added++;
            }
            else
            {
                changed++;
            }
        }

        return (changed, added, deleted);
    }

    private static bool FirstKindIs(InstallJournalDocument document, string path, string kind)
    {
        var first = document.Files.FirstOrDefault(item => item.Path.Equals(path, StringComparison.OrdinalIgnoreCase)
            || (item.OldPath?.Equals(path, StringComparison.OrdinalIgnoreCase) ?? false));
        return first is not null && first.Path.Equals(path, StringComparison.OrdinalIgnoreCase) && first.Kind.Equals(kind, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsRenameTarget(InstallJournalDocument document, string path)
    {
        var first = document.Files.FirstOrDefault(item => item.Path.Equals(path, StringComparison.OrdinalIgnoreCase)
            || (item.OldPath?.Equals(path, StringComparison.OrdinalIgnoreCase) ?? false));
        return first is not null && first.Kind.Equals("Renamed", StringComparison.OrdinalIgnoreCase) && first.Path.Equals(path, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsOwnData(string path) =>
        WinPath.Normalize(path).Contains("\\programdata\\serveandprotect\\", StringComparison.Ordinal)
        || WinPath.FileName(path).StartsWith("$sap-canary", StringComparison.Ordinal);
}

public static class SnapshotMessages
{
    public static string Missing(string volume) =>
        "Windows no longer has the snapshot for " + volume + ". Windows deletes the oldest snapshots when shadow-copy storage runs out of space. "
        + "Originals on that drive cannot be restored, but files the install added can still be deleted and its startup entries, services and tasks can still be removed.";

    public static string Summary(int count, DateTimeOffset? newest) =>
        count == 0
            ? "Install snapshots: none yet. One is taken automatically when an installer or unknown program starts."
            : "Install snapshots: " + count.ToString(CultureInfo.InvariantCulture) + " kept, newest " + newest!.Value.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + ".";
}

/// <summary>Which files under ProgramData and AppData go into an install journal: program-like files only.</summary>
public static class JournalWatchRule
{
    private static readonly HashSet<string> ProgramExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".msi", ".scr", ".com", ".cpl", ".ocx", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".jar",
    };

    public static bool Record(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;
        var normalized = WinPath.Normalize(path);
        if (normalized.Contains("\\serveandprotect\\", StringComparison.Ordinal)
            || normalized.Contains("\\microsoft\\windows defender\\", StringComparison.Ordinal)
            || normalized.Contains("\\temp\\", StringComparison.Ordinal) && normalized.EndsWith(".tmp", StringComparison.Ordinal))
        {
            return false;
        }

        return ProgramExtensions.Contains(Path.GetExtension(normalized));
    }
}
