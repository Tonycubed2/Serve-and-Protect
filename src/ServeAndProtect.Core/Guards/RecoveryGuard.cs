namespace ServeAndProtect.Core;

public enum RecoveryTamper
{
    None,
    BootRecoveryDisabled,
    BootFailuresIgnored,
    WinReDisabled,
    ShadowCopiesDeleted,
    BackupCatalogDeleted,
    ChangeJournalDeleted,
}

public sealed record RecoveryState(bool? BootRecoveryEnabled, bool? IgnoresBootFailures, bool? WinReEnabled);

/// <summary>
/// Recovery-tampering commands ransomware runs before encrypting. There are no exceptions, even while a
/// checked program is running.
/// </summary>
public static class RecoveryGuard
{
    public static IReadOnlyList<string> WatchedPrograms { get; } =
        ["bcdedit.exe", "reagentc.exe", "vssadmin.exe", "wmic.exe", "wbadmin.exe", "fsutil.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "diskshadow.exe"];

    public static RecoveryTamper Classify(string? commandLine)
    {
        var text = RestorePointGuard.ExpandPowerShellCommand(commandLine).ToLowerInvariant().Replace('\0', ' ').Replace('"', ' ');
        if (text.Length == 0)
            return RecoveryTamper.None;
        text = System.Text.RegularExpressions.Regex.Replace(text, @"\s+", " ");

        if (text.Contains("bcdedit", StringComparison.Ordinal))
        {
            if (System.Text.RegularExpressions.Regex.IsMatch(text, @"recoveryenabled\s+(no|off|false|0)\b"))
                return RecoveryTamper.BootRecoveryDisabled;
            if (text.Contains("bootstatuspolicy", StringComparison.Ordinal) && text.Contains("ignoreallfailures", StringComparison.Ordinal))
                return RecoveryTamper.BootFailuresIgnored;
            if (System.Text.RegularExpressions.Regex.IsMatch(text, @"/deletevalue\s+(\{[^}]+\}\s+)?recoveryenabled"))
                return RecoveryTamper.BootRecoveryDisabled;
        }

        if (text.Contains("reagentc", StringComparison.Ordinal) && System.Text.RegularExpressions.Regex.IsMatch(text, @"[/-]disable\b"))
            return RecoveryTamper.WinReDisabled;

        if (text.Contains("wbadmin", StringComparison.Ordinal) && text.Contains("delete", StringComparison.Ordinal)
            && (text.Contains("catalog", StringComparison.Ordinal) || text.Contains("systemstatebackup", StringComparison.Ordinal) || text.Contains("backup", StringComparison.Ordinal)))
            return RecoveryTamper.BackupCatalogDeleted;

        if (text.Contains("fsutil", StringComparison.Ordinal) && text.Contains("usn", StringComparison.Ordinal) && text.Contains("deletejournal", StringComparison.Ordinal))
            return RecoveryTamper.ChangeJournalDeleted;

        if (RestorePointGuard.ClassifyCommand(commandLine) == RestoreAction.DeleteRestorePoints
            || (text.Contains("vssadmin", StringComparison.Ordinal) && text.Contains("resize", StringComparison.Ordinal) && text.Contains("shadowstorage", StringComparison.Ordinal)))
            return RecoveryTamper.ShadowCopiesDeleted;

        return RecoveryTamper.None;
    }

    public static string Explain(RecoveryTamper tamper) => tamper switch
    {
        RecoveryTamper.BootRecoveryDisabled => "turn off Windows automatic recovery at boot (bcdedit recoveryenabled no)",
        RecoveryTamper.BootFailuresIgnored => "make Windows ignore boot failures (bcdedit bootstatuspolicy ignoreallfailures)",
        RecoveryTamper.WinReDisabled => "turn off the Windows Recovery Environment (reagentc /disable)",
        RecoveryTamper.ShadowCopiesDeleted => "delete shadow copies and restore points",
        RecoveryTamper.BackupCatalogDeleted => "delete the Windows Backup catalog (wbadmin delete catalog)",
        RecoveryTamper.ChangeJournalDeleted => "delete the NTFS change journal (fsutil usn deletejournal)",
        _ => "nothing harmful",
    };

    /// <summary>Commands that undo the tampering. Deleted shadow copies and journals cannot be undone.</summary>
    public static IReadOnlyList<(string File, string[] Args)> RepairCommands(RecoveryTamper tamper) => tamper switch
    {
        RecoveryTamper.BootRecoveryDisabled => [("bcdedit.exe", ["/set", "{current}", "recoveryenabled", "yes"])],
        RecoveryTamper.BootFailuresIgnored => [("bcdedit.exe", ["/set", "{current}", "bootstatuspolicy", "displayallfailures"])],
        RecoveryTamper.WinReDisabled => [("reagentc.exe", ["/enable"])],
        _ => [],
    };

    /// <summary>Parses "bcdedit /enum {current}" output.</summary>
    public static (bool? RecoveryEnabled, bool? IgnoresFailures) ParseBcd(string? text)
    {
        bool? recovery = null;
        bool? ignores = null;
        var sawEntry = false;
        foreach (var raw in (text ?? "").Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith("identifier", StringComparison.OrdinalIgnoreCase))
                sawEntry = true;
            var parts = line.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 2)
                continue;
            if (parts[0].Equals("recoveryenabled", StringComparison.OrdinalIgnoreCase))
                recovery = parts[1].Trim().Equals("Yes", StringComparison.OrdinalIgnoreCase);
            else if (parts[0].Equals("bootstatuspolicy", StringComparison.OrdinalIgnoreCase))
                ignores = parts[1].Trim().Equals("IgnoreAllFailures", StringComparison.OrdinalIgnoreCase);
        }

        // An absent recoveryenabled line means the Windows default, which is on.
        if (sawEntry)
        {
            recovery ??= true;
            ignores ??= false;
        }

        return (recovery, ignores);
    }

    /// <summary>Parses "reagentc /info". The status line reads "Windows RE status: Enabled".</summary>
    public static bool? ParseReagent(string? text)
    {
        foreach (var raw in (text ?? "").Split('\n'))
        {
            var line = raw.Trim();
            if (!line.Contains("status", StringComparison.OrdinalIgnoreCase) || !line.Contains(':'))
                continue;
            var value = line[(line.LastIndexOf(':') + 1)..].Trim();
            if (value.Equals("Enabled", StringComparison.OrdinalIgnoreCase))
                return true;
            if (value.Equals("Disabled", StringComparison.OrdinalIgnoreCase))
                return false;
        }

        return null;
    }

    /// <summary>What to put back: anything that was on at the last good check and is off now.</summary>
    public static IReadOnlyList<RecoveryTamper> Regressions(RecoveryState before, RecoveryState now)
    {
        var list = new List<RecoveryTamper>();
        if (before.BootRecoveryEnabled == true && now.BootRecoveryEnabled == false)
            list.Add(RecoveryTamper.BootRecoveryDisabled);
        if (before.IgnoresBootFailures == false && now.IgnoresBootFailures == true)
            list.Add(RecoveryTamper.BootFailuresIgnored);
        if (before.WinReEnabled == true && now.WinReEnabled == false)
            list.Add(RecoveryTamper.WinReDisabled);
        return list;
    }

    public static string Describe(RecoveryState state) =>
        "Boot recovery: " + OnOff(state.BootRecoveryEnabled)
        + ". Boot failures: " + (state.IgnoresBootFailures switch { true => "ignored (unsafe)", false => "shown", _ => "unknown" })
        + ". Windows Recovery Environment: " + OnOff(state.WinReEnabled) + ".";

    private static string OnOff(bool? value) => value switch { true => "on", false => "off", _ => "unknown" };
}
