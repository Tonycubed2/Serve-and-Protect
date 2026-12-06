namespace ServeAndProtect.Core;

/// <summary>
/// Decides whether Microsoft Defender real-time protection should be paused.
/// The decision is only "is a checked executable running". Names of games are irrelevant.
/// </summary>
public static class DefenderPausePolicy
{
    public static bool ShouldPauseRealtimeProtection(
        IEnumerable<string> checkedExecutablePaths,
        IEnumerable<string> runningExecutablePaths)
    {
        var wanted = new HashSet<string>(StringComparer.Ordinal);
        foreach (var path in checkedExecutablePaths)
        {
            var normalized = WinPath.Normalize(path);
            if (normalized.Length > 0)
                wanted.Add(normalized);
        }

        if (wanted.Count == 0)
            return false;

        foreach (var running in runningExecutablePaths)
        {
            if (wanted.Contains(WinPath.Normalize(running)))
                return true;
        }

        return false;
    }

    /// <summary>Checked programs that are running, as the original checked paths (not only file names).</summary>
    public static IReadOnlyList<string> RunningChecked(
        IEnumerable<string> checkedExecutablePaths,
        IEnumerable<string> runningExecutablePaths)
    {
        var wanted = new HashSet<string>(StringComparer.Ordinal);
        var byNorm = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var path in checkedExecutablePaths)
        {
            var normalized = WinPath.Normalize(path);
            if (normalized.Length == 0)
                continue;
            wanted.Add(normalized);
            byNorm.TryAdd(normalized, path);
        }

        var running = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var path in runningExecutablePaths)
        {
            var normalized = WinPath.Normalize(path);
            if (!wanted.Contains(normalized) || !seen.Add(normalized))
                continue;
            running.Add(byNorm[normalized]);
        }

        return running;
    }
}
