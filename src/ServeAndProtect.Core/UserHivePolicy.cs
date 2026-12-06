namespace ServeAndProtect.Core;

/// <summary>
/// The service reads the signed-in user's registry (HKEY_USERS\SID). That hive is only loaded while the user
/// is signed in. Before sign-in the user's Run values, Run-box history and personal root certificates read
/// as empty; at sign-in they all appear at once. Those are not new: they are the user's existing settings.
/// </summary>
public static class UserHivePolicy
{
    public enum Step
    {
        /// <summary>Same user, hive state unchanged: compare as usual.</summary>
        Compare,

        /// <summary>The hive is not loaded: the user's part reads empty, so do not compare it now.</summary>
        Skip,

        /// <summary>The hive just became readable, or another user signed in: take the current values as the starting point.</summary>
        Rebaseline,
    }

    /// <summary>A short text for "which user, and is their hive loaded".</summary>
    public static string State(string? sid, bool loaded) =>
        (string.IsNullOrWhiteSpace(sid) ? "nobody" : sid.Trim().ToUpperInvariant()) + (loaded ? "|loaded" : "|absent");

    public static Step Next(string? previousState, string currentState)
    {
        if (currentState.EndsWith("|absent", StringComparison.Ordinal))
            return Step.Skip;
        if (previousState is null)
            return Step.Compare; // First read after start: the caller takes its own baseline.
        return string.Equals(previousState, currentState, StringComparison.Ordinal) ? Step.Compare : Step.Rebaseline;
    }
}
