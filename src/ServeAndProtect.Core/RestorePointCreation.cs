namespace ServeAndProtect.Core;

public enum RestorePointOutcome
{
    Created,
    SkippedFrequency,
    ProtectionDisabled,
    Failed,
    TimedOut,
    Cancelled,
}

/// <summary>The result of asking Windows for a System Restore point.</summary>
public sealed record RestorePointReply(
    bool Ok,
    string Message,
    bool OpenProtectionSettings = false,
    RestorePointOutcome Outcome = RestorePointOutcome.Failed);

/// <summary>
/// Turns Windows restore-point results into plain-English outcomes. Creating a restore point needs
/// administrator rights; Windows also skips a new point when one was already made in the last 24 hours.
/// </summary>
public static class RestorePointCreation
{
    public const string ButtonText = "Create restore point";
    public const string InProgressText = "Asking Windows for a restore point. This can take a minute…";
    public static readonly TimeSpan CreateTimeout = TimeSpan.FromMinutes(3);
    public static readonly TimeSpan DefaultFrequency = TimeSpan.FromHours(24);

    public static RestorePointReply Created() =>
        new(true, "A restore point was created.", Outcome: RestorePointOutcome.Created);

    public static RestorePointReply SkippedFrequency(DateTimeOffset? existing) =>
        new(true,
            existing is { } when
                ? "Windows already has a restore point from " + when.ToLocalTime().ToString("yyyy-MM-dd HH:mm")
                    + ", and it skips a new one when one was made in the last 24 hours. The existing restore point is still there."
                : "Windows skipped a new restore point because one was already made in the last 24 hours. The existing restore point is still there.",
            Outcome: RestorePointOutcome.SkippedFrequency);

    public static RestorePointReply ProtectionDisabled() =>
        new(false,
            "System Protection is off for the system drive, so Windows could not create a restore point. Turn System Protection on, then try again.",
            OpenProtectionSettings: true,
            Outcome: RestorePointOutcome.ProtectionDisabled);

    public static RestorePointReply TimedOut() =>
        new(false,
            "Windows did not finish creating a restore point in time. Try again, or open System Protection settings.",
            OpenProtectionSettings: true,
            Outcome: RestorePointOutcome.TimedOut);

    public static RestorePointReply Cancelled() =>
        new(false,
            "The administrator prompt was declined, so no restore point was created.",
            Outcome: RestorePointOutcome.Cancelled);

    public static RestorePointReply Failed(string? detail)
    {
        var text = string.IsNullOrWhiteSpace(detail) ? "" : " " + detail.Trim();
        return new(false, "Windows did not create a restore point." + text, Outcome: RestorePointOutcome.Failed);
    }

    public static bool LooksDisabled(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return false;
        return text.Contains("disabled", StringComparison.OrdinalIgnoreCase)
            || text.Contains("not enabled", StringComparison.OrdinalIgnoreCase)
            || text.Contains("System Restore is turned off", StringComparison.OrdinalIgnoreCase)
            || text.Contains("protection is turned off", StringComparison.OrdinalIgnoreCase)
            || text.Contains("0x80042302", StringComparison.OrdinalIgnoreCase)
            || text.Contains("0x80042308", StringComparison.OrdinalIgnoreCase);
    }

    public static bool LooksFrequencyLimited(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return false;
        return text.Contains("frequency", StringComparison.OrdinalIgnoreCase)
            || text.Contains("already been created", StringComparison.OrdinalIgnoreCase)
            || text.Contains("already created", StringComparison.OrdinalIgnoreCase)
            || text.Contains("1440", StringComparison.OrdinalIgnoreCase)
            || (text.Contains("24 hour", StringComparison.OrdinalIgnoreCase) && text.Contains("skip", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Decide what happened after Windows was asked for a restore point.
    /// <paramref name="before"/> and <paramref name="after"/> are the newest restore-point times, if they could be read.
    /// </summary>
    public static RestorePointReply Interpret(
        bool protectionEnabled,
        int exitCode,
        string? stdOut,
        string? stdErr,
        DateTimeOffset? before,
        DateTimeOffset? after,
        DateTimeOffset now,
        bool timedOut = false)
    {
        if (timedOut)
            return TimedOut();

        var detail = string.Join(" ", new[] { stdErr, stdOut }.Where(item => !string.IsNullOrWhiteSpace(item))).Trim();
        if (!protectionEnabled || LooksDisabled(detail))
            return ProtectionDisabled();

        var advanced = after is { } newest && (before is null || newest > before.Value.AddSeconds(1));
        if (advanced)
            return Created();

        if (LooksFrequencyLimited(detail)
            || (exitCode == 0 && before is { } previous && now - previous < DefaultFrequency && (after is null || after <= previous.AddSeconds(1))))
            return SkippedFrequency(after ?? before);

        if (exitCode == 0)
            return Created();

        return Failed(detail);
    }
}
