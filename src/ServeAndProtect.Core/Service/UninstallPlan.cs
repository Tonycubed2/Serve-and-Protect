namespace ServeAndProtect.Core;

public enum UninstallStepKind
{
    StopService,
    DeleteService,
    CloseTrayIcons,
    DeleteScheduledTask,
    RemoveDefenderExclusion,
    TurnOnRealtimeProtection,
    RemoveControlledFolderAllowance,
    RemoveExtensionPolicy,
    RemoveCrashDumpSettings,
    DeleteOwnSnapshot,
    DeleteDataFolder,
    KeepDataFolder,
}

public sealed record UninstallStep(UninstallStepKind Kind, string Target = "")
{
    public override string ToString() => Kind + (Target.Length > 0 ? " " + Target : "");
}

/// <param name="DeleteData">The user chose to delete settings, logs, quarantine, backups and the app's own snapshots.</param>
/// <param name="OwnExclusionKeys">Temporary Defender exclusions the app added (config OwnDefenderExclusions).</param>
/// <param name="OwnSnapshotIds">VSS snapshot IDs the app itself created (snapshots.json).</param>
/// <param name="OwnExecutables">The app's own program files, which it allowed through Controlled Folder Access.</param>
/// <param name="ExtensionPolicyEntries">Browser policy values the app wrote, as "key path|value".</param>
public sealed record UninstallOptions(
    bool DeleteData,
    string DataFolder,
    IReadOnlyList<string> OwnExclusionKeys,
    IReadOnlyList<string> OwnSnapshotIds,
    IReadOnlyList<string> OwnExecutables,
    IReadOnlyList<string> ExtensionPolicyEntries);

/// <summary>
/// What Uninstall does, in order. It turns Defender real-time protection on and removes only what
/// Serve and Protect added. It never turns any other Defender feature off (Controlled Folder Access,
/// attack surface reduction rules and Tamper Protection stay as they are), never deletes System Restore
/// points or other programs' snapshots, and keeps data unless the user chose to delete it.
/// </summary>
public static class UninstallPlanner
{
    public static IReadOnlyList<string> TaskNames { get; } =
    [
        StartupTasks.InteractiveTaskName,
        StartupTasks.BootRestoreTaskName,
        StartupTasks.WatchdogTaskName,
    ];

    public static IReadOnlyList<UninstallStep> Plan(UninstallOptions options)
    {
        var steps = new List<UninstallStep>
        {
            // Stop first so the service's own shutdown turns Defender on and nothing re-creates what follows.
            new(UninstallStepKind.StopService, ServiceSetup.ServiceName),
            new(UninstallStepKind.DeleteService, ServiceSetup.ServiceName),
            new(UninstallStepKind.CloseTrayIcons, ServiceSetup.TrayExe),
        };

        steps.AddRange(TaskNames.Select(name => new UninstallStep(UninstallStepKind.DeleteScheduledTask, name)));
        foreach (var key in options.OwnExclusionKeys.Where(key => !string.IsNullOrWhiteSpace(key)).Distinct(StringComparer.OrdinalIgnoreCase))
            steps.Add(new UninstallStep(UninstallStepKind.RemoveDefenderExclusion, key));
        steps.Add(new UninstallStep(UninstallStepKind.TurnOnRealtimeProtection));
        foreach (var exe in options.OwnExecutables.Where(path => !string.IsNullOrWhiteSpace(path)).Distinct(StringComparer.OrdinalIgnoreCase))
            steps.Add(new UninstallStep(UninstallStepKind.RemoveControlledFolderAllowance, exe));
        foreach (var entry in options.ExtensionPolicyEntries.Where(entry => entry.Contains('|')).Distinct(StringComparer.OrdinalIgnoreCase))
            steps.Add(new UninstallStep(UninstallStepKind.RemoveExtensionPolicy, entry));
        steps.Add(new UninstallStep(UninstallStepKind.RemoveCrashDumpSettings));

        if (options.DeleteData)
        {
            foreach (var id in options.OwnSnapshotIds.Where(SnapshotPolicy.IsSafeShadowId).Distinct(StringComparer.OrdinalIgnoreCase))
                steps.Add(new UninstallStep(UninstallStepKind.DeleteOwnSnapshot, id));
            if (IsSafeDataFolder(options.DataFolder))
                steps.Add(new UninstallStep(UninstallStepKind.DeleteDataFolder, options.DataFolder));
        }
        else
        {
            steps.Add(new UninstallStep(UninstallStepKind.KeepDataFolder, options.DataFolder));
        }

        return steps;
    }

    /// <summary>Only a folder named ServeAndProtect, at least two levels deep, may be deleted recursively.</summary>
    public static bool IsSafeDataFolder(string? folder)
    {
        if (string.IsNullOrWhiteSpace(folder))
            return false;
        var normalized = WinPath.Normalize(folder).TrimEnd('\\');
        var parts = normalized.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 3 && parts[^1].Equals("ServeAndProtect", StringComparison.OrdinalIgnoreCase);
    }
}
