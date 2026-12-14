namespace ServeAndProtect.Core;

public enum FileChangeKind
{
    Created,
    Changed,
    Renamed,
    Deleted,
}

public enum RansomwareSignal
{
    CanaryTouched,
    RansomExtensionBurst,
    HighEntropyDocumentBurst,
}

public sealed record FileObservation(
    int ProcessId,
    string ProcessPath,
    string FilePath,
    string? OldPath,
    double? Entropy,
    FileChangeKind Kind,
    DateTimeOffset ObservedAt,
    bool TrustedWriter = false);

public sealed record RansomwareVerdict(
    RansomwareSignal Signal,
    int ProcessId,
    string ProcessPath,
    string Detail,
    bool TerminateProcess);

/// <summary>
/// User-mode ransomware signal. A canary file or a short burst of ransom names / high-entropy
/// document overwrites is enough to alert and, when the writer is not a protected Windows process,
/// to ask the host to terminate it. This misses encryption done by another process, encryption
/// that stays under the burst threshold, and writes that finish before the watcher wakes up.
/// </summary>
public sealed class RansomwareDetector
{
    public const int RansomExtensionBurstCount = 8;
    public const int EntropyBurstCount = 12;
    public const double EntropyThreshold = 7.2;
    public static readonly TimeSpan BurstWindow = TimeSpan.FromSeconds(20);

    private static readonly HashSet<string> RansomExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".locked", ".locky", ".crypt", ".crypto", ".crypted", ".encrypted", ".cryptolocker",
        ".wcry", ".wncry", ".wannacry", ".wnry", ".ryk", ".ryuk", ".conti", ".lockbit",
        ".blackcat", ".alphv", ".djvu", ".stop", ".devos", ".makop", ".cerber", ".crpt",
        ".nochance", ".encryptedfile", ".lockbit3", ".blacksuit", ".rhysida", ".akira",
        ".bianlian", ".medusa", ".clop", ".hive", ".maze", ".egregor", ".sodinokibi",
        ".revil", ".phobos", ".dharma",
    };

    private static readonly HashSet<string> DocumentExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".txt", ".csv", ".rtf",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".heic", ".mp3", ".mp4", ".mov", ".avi",
        ".zip", ".7z", ".rar", ".psd", ".odt", ".ods", ".odp", ".sqlite", ".db", ".msg",
        ".eml", ".md",
    };

    private static readonly HashSet<string> NeverKill = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
        "lsaiso.exe", "svchost.exe", "msmpeng.exe", "securityhealthservice.exe",
        "securityhealthsystray.exe", "dwm.exe", "winlogon.exe", "explorer.exe",
        "serveandprotect.exe", "trustedinstaller.exe", "sihost.exe", "fontdrvhost.exe",
        "registry", "idle",
    };

    private readonly List<BurstEvent> _events = new();
    private readonly Dictionary<string, DateTimeOffset> _createdAt = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Files that are already compressed or encoded, so their bytes always look random. A new one being written (a screenshot,
    /// a download, a recording) is not an overwrite of somebody's document.
    /// </summary>
    private static readonly HashSet<string> AlwaysHighEntropy = new(StringComparer.OrdinalIgnoreCase)
    {
        ".jpg", ".jpeg", ".png", ".gif", ".heic", ".mp3", ".mp4", ".mov", ".avi", ".zip", ".7z", ".rar", ".pdf", ".docx", ".xlsx", ".pptx",
    };

    /// <summary>
    /// Folders where programs write large, random-looking files all the time: version control objects, build output, caches,
    /// game saves, game libraries and mod managers. Real ransomware also names new extensions and touches documents elsewhere,
    /// which are still counted.
    /// </summary>
    private static readonly string[] BulkWriteFolders =
    {
        "\\.git\\", "\\obj\\", "\\bin\\debug\\", "\\bin\\release\\", "\\node_modules\\", "\\.nuget\\", "\\.gradle\\", "\\__pycache__\\",
        "\\appdata\\local\\temp\\", "\\appdata\\local\\nvidia\\", "\\shadercache\\", "\\d3dscache\\", "\\steamapps\\",
        "\\my games\\", "\\saves\\", "\\overwrite\\", "\\mods\\", "\\screenshots\\",
    };

    /// <summary>Compilers, version control and runtimes that write many files in a build. They count only when they are signed or in a program folder.</summary>
    private static readonly HashSet<string> DevToolFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        "git.exe", "git-lfs.exe", "dotnet.exe", "msbuild.exe", "vbcscompiler.exe", "csc.exe", "cl.exe", "link.exe", "lib.exe", "rc.exe", "cmake.exe",
        "ninja.exe", "node.exe", "npm.exe", "python.exe", "pythonw.exe", "cargo.exe", "rustc.exe", "go.exe", "devenv.exe", "code.exe", "claude.exe",
        "7z.exe", "7zg.exe", "winrar.exe", "rar.exe",
    };

    /// <summary>True for a well-known developer tool that is signed or installed in a program folder, so its bulk writes are builds.</summary>
    public static bool IsKnownDevTool(string? processPath, bool signatureValid)
    {
        var file = WinPath.FileName(processPath);
        if (file.Length == 0 || !DevToolFiles.Contains(file))
            return false;
        if (signatureValid)
            return true;
        var path = WinPath.Normalize(processPath ?? "");
        return path.Contains("\\program files\\", StringComparison.Ordinal)
            || path.Contains("\\program files (x86)\\", StringComparison.Ordinal)
            || path.Contains("\\.dotnet\\", StringComparison.Ordinal);
    }

    public static bool IsBulkWriteFolder(string? path)
    {
        var normalized = WinPath.Normalize(path ?? "");
        return normalized.Length > 0 && BulkWriteFolders.Any(folder => normalized.Contains(folder, StringComparison.Ordinal));
    }

    public RansomwareVerdict? Observe(FileObservation observation)
    {
        _events.RemoveAll(item => observation.ObservedAt - item.At > BurstWindow);

        if (IsCanary(observation.FilePath) || IsCanary(observation.OldPath))
        {
            return Build(
                RansomwareSignal.CanaryTouched,
                observation,
                "A Serve and Protect canary file was changed. Canary files are not documents a person edits.");
        }

        var extension = Extension(observation.FilePath);
        if (RansomExtensions.Contains(extension))
        {
            _events.Add(new BurstEvent(observation.ProcessId, observation.ObservedAt, BurstKind.RansomName, WinPath.Normalize(observation.FilePath)));
            var count = Count(observation.ProcessId, BurstKind.RansomName, observation.ObservedAt);
            if (count >= RansomExtensionBurstCount)
            {
                return Build(
                    RansomwareSignal.RansomExtensionBurst,
                    observation,
                    count + " files were given ransomware-style names within " + (int)BurstWindow.TotalSeconds + " seconds.");
            }
        }

        var oldExtension = Extension(observation.OldPath);
        var path = WinPath.Normalize(observation.FilePath);
        if (observation.Kind == FileChangeKind.Created)
        {
            _createdAt[path] = observation.ObservedAt;
            if (_createdAt.Count > 2000)
            {
                foreach (var old in _createdAt.Where(item => observation.ObservedAt - item.Value > BurstWindow).Select(item => item.Key).ToList())
                    _createdAt.Remove(old);
            }
        }

        if (observation.Kind != FileChangeKind.Created
            && observation.Entropy is >= EntropyThreshold
            && (DocumentExtensions.Contains(extension) || DocumentExtensions.Contains(oldExtension))
            && !IgnoredAsOrdinaryWriting(observation, extension, path))
        {
            _events.Add(new BurstEvent(observation.ProcessId, observation.ObservedAt, BurstKind.Entropy, path));
            var count = Count(observation.ProcessId, BurstKind.Entropy, observation.ObservedAt);
            if (count >= EntropyBurstCount)
            {
                return Build(
                    RansomwareSignal.HighEntropyDocumentBurst,
                    observation,
                    count + " different documents were overwritten with high-entropy data within " + (int)BurstWindow.TotalSeconds + " seconds.");
            }
        }

        return null;
    }

    public static bool IsProtectedFromTermination(string? processPath)
    {
        var file = WinPath.FileName(processPath);
        return file.Length == 0 || NeverKill.Contains(file);
    }

    public static double ShannonEntropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
            return 0;

        Span<int> counts = stackalloc int[256];
        foreach (var value in data)
            counts[value]++;

        double entropy = 0;
        var length = (double)data.Length;
        foreach (var count in counts)
        {
            if (count == 0)
                continue;
            var probability = count / length;
            entropy -= probability * Math.Log2(probability);
        }

        return entropy;
    }

    public static bool IsCanary(string? path) =>
        WinPath.FileName(path).Contains("$sap-canary-", StringComparison.OrdinalIgnoreCase);

    private RansomwareVerdict Build(RansomwareSignal signal, FileObservation observation, string detail)
    {
        var terminate = observation.ProcessId > 4 && !IsProtectedFromTermination(observation.ProcessPath);
        return new RansomwareVerdict(signal, observation.ProcessId, observation.ProcessPath, detail, terminate);
    }

    /// <summary>
    /// A write that is not an overwrite of an existing document: a trusted writer, a folder programs fill with random-looking
    /// files, or a compressed file (picture, video, archive) that was created a moment ago and is still being written.
    /// </summary>
    private bool IgnoredAsOrdinaryWriting(FileObservation observation, string extension, string normalizedPath)
    {
        if (observation.TrustedWriter || IsBulkWriteFolder(normalizedPath))
            return true;
        return AlwaysHighEntropy.Contains(extension)
            && _createdAt.TryGetValue(normalizedPath, out var created)
            && observation.ObservedAt - created <= BurstWindow;
    }

    /// <summary>Different files, not different events: one file written in several steps is one file.</summary>
    private int Count(int processId, BurstKind kind, DateTimeOffset now) =>
        _events.Where(item => item.ProcessId == processId && item.Kind == kind && now - item.At <= BurstWindow)
            .Select(item => item.Path)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Count();

    private static string Extension(string? path)
    {
        var file = WinPath.FileName(path);
        var index = file.LastIndexOf('.');
        return index >= 0 ? file[index..] : "";
    }

    private enum BurstKind { RansomName, Entropy }

    private readonly record struct BurstEvent(int ProcessId, DateTimeOffset At, BurstKind Kind, string Path = "");
}
