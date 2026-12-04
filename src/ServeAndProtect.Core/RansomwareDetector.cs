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
    DateTimeOffset ObservedAt);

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
            _events.Add(new BurstEvent(observation.ProcessId, observation.ObservedAt, BurstKind.RansomName));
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
        if (observation.Kind != FileChangeKind.Created
            && observation.Entropy is >= EntropyThreshold
            && (DocumentExtensions.Contains(extension) || DocumentExtensions.Contains(oldExtension)))
        {
            _events.Add(new BurstEvent(observation.ProcessId, observation.ObservedAt, BurstKind.Entropy));
            var count = Count(observation.ProcessId, BurstKind.Entropy, observation.ObservedAt);
            if (count >= EntropyBurstCount)
            {
                return Build(
                    RansomwareSignal.HighEntropyDocumentBurst,
                    observation,
                    count + " documents were overwritten with high-entropy data within " + (int)BurstWindow.TotalSeconds + " seconds.");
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

    private int Count(int processId, BurstKind kind, DateTimeOffset now) =>
        _events.Count(item => item.ProcessId == processId && item.Kind == kind && now - item.At <= BurstWindow);

    private static string Extension(string? path)
    {
        var file = WinPath.FileName(path);
        var index = file.LastIndexOf('.');
        return index >= 0 ? file[index..] : "";
    }

    private enum BurstKind { RansomName, Entropy }

    private readonly record struct BurstEvent(int ProcessId, DateTimeOffset At, BurstKind Kind);
}
