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
}
