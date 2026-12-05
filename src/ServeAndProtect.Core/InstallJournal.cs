namespace ServeAndProtect.Core;

public enum UndoKind
{
    DeleteAddedFile,
    RestoreBinary,
    RemoveRunValue,
    RemoveService,
    RemoveScheduledTask,
    RemoveUninstallKey,
}

public sealed record UndoAction(
    UndoKind Kind,
    string PathOrKey,
    string? ValueName,
    string? BackupPath,
    string Detail);

public sealed class FileChangeRecord
{
    public string Kind { get; set; } = "";
    public string Path { get; set; } = "";
    public string? OldPath { get; set; }
    public string? BackupPath { get; set; }
    public DateTimeOffset ObservedAt { get; set; }
    public string? ProcessPath { get; set; }
}

/// <summary>A snapshot taken for this install, one per drive.</summary>
public sealed class JournalSnapshot
{
    public string Volume { get; set; } = "";
    public string ShadowId { get; set; } = "";
    public string DeviceObject { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
    public bool Reused { get; set; }
}

public sealed class SnapshotItem
{
    public string Key { get; set; } = "";
    public string? ValueName { get; set; }
    public string? Data { get; set; }
}

public sealed class InstallJournalDocument
{
    public string Id { get; set; } = "";
    public DateTimeOffset StartedAt { get; set; }
    public DateTimeOffset? EndedAt { get; set; }
    public int ProcessId { get; set; }
    public string ProcessPath { get; set; } = "";
    public string? Publisher { get; set; }
    public string? ShadowDevice { get; set; }
    public string? Trigger { get; set; }
    public List<JournalSnapshot> Snapshots { get; set; } = new();
    public List<string> OtherPrograms { get; set; } = new();

    /// <summary>The snapshot device for a path's drive, falling back to the older single-device field for C:.</summary>
    public string? SnapshotDeviceFor(string path)
    {
        var root = SnapshotPolicy.DriveRoot(path);
        if (root is null)
            return null;
        var match = Snapshots.FirstOrDefault(item => item.Volume.Equals(root, StringComparison.OrdinalIgnoreCase));
        if (match is not null)
            return match.DeviceObject;
        return Snapshots.Count == 0 && root.Equals("C:\\", StringComparison.OrdinalIgnoreCase) ? ShadowDevice : null;
    }
    public string? RestorePointNote { get; set; }
    public List<FileChangeRecord> Files { get; set; } = new();
    public List<SnapshotItem> RunEntriesAdded { get; set; } = new();
    public List<SnapshotItem> ServicesAdded { get; set; } = new();
    public List<string> TasksAdded { get; set; } = new();
    public List<SnapshotItem> UninstallEntriesAdded { get; set; } = new();
    public List<string> Notes { get; set; } = new();
}

public static class InstallUndoPlanner
{
    private static readonly HashSet<string> CriticalServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "WinDefend", "MDCoreSvc", "WdNisSvc", "wscsvc", "SecurityHealthService",
        "EventLog", "RpcSs", "RpcEptMapper", "DcomLaunch", "LSM", "SamSs",
        "LanmanWorkstation", "LanmanServer", "Dhcp", "Dnscache", "NlaSvc", "netprofm",
        "BFE", "mpssvc", "Schedule", "Winmgmt", "CryptSvc", "TrustedInstaller",
        "wuauserv", "UsoSvc", "WaaSMedicSvc", "sppsvc", "StateRepository",
        "SystemEventsBroker", "BrokerInfrastructure", "CoreMessagingRegistrar",
        "Power", "ProfSvc", "UserManager", "Themes", "AudioEndpointBuilder", "Audiosrv",
        "Wcmsvc", "WlanSvc", "nsi", "WinHttpAutoProxySvc", "iphlpsvc",
        "VSS", "swprv", "SDRSVC", "Wbengine",
    };

    public static IReadOnlyList<UndoAction> Plan(InstallJournalDocument document)
    {
        var actions = new List<UndoAction>();
        foreach (var file in document.Files)
        {
            if (file.Kind.Equals("Created", StringComparison.OrdinalIgnoreCase) && IsSafeToDelete(file.Path))
            {
                actions.Add(new UndoAction(
                    UndoKind.DeleteAddedFile,
                    file.Path,
                    null,
                    null,
                    "Delete file created during the install."));
            }

            if (IsExecutable(file.Path) && (file.BackupPath is not null || document.ShadowDevice is not null)
                && file.Kind.Equals("Changed", StringComparison.OrdinalIgnoreCase))
            {
                var backup = file.BackupPath ?? ShadowPath.Map(document.ShadowDevice, file.Path);
                if (backup is not null)
                {
                    actions.Add(new UndoAction(
                        UndoKind.RestoreBinary,
                        file.Path,
                        null,
                        backup,
                        "Restore the original .exe or .dll from the pre-install copy."));
                }
            }
        }

        foreach (var entry in document.RunEntriesAdded)
        {
            actions.Add(new UndoAction(
                UndoKind.RemoveRunValue,
                entry.Key,
                entry.ValueName,
                null,
                "Remove startup value added during the install."));
        }

        foreach (var service in document.ServicesAdded)
        {
            if (!IsSafeServiceName(service.ValueName ?? service.Key) || IsCriticalService(service.ValueName ?? service.Key))
            {
                document.Notes.Add("Skipped service " + (service.ValueName ?? service.Key) + " because removing it is not safe.");
                continue;
            }

            actions.Add(new UndoAction(
                UndoKind.RemoveService,
                service.Key,
                service.ValueName,
                null,
                "Delete service created during the install."));
        }

        foreach (var task in document.TasksAdded)
        {
            if (!IsUserTaskSafeToRemove(task))
            {
                document.Notes.Add("Skipped scheduled task " + task + ".");
                continue;
            }

            actions.Add(new UndoAction(
                UndoKind.RemoveScheduledTask,
                task,
                null,
                null,
                "Delete scheduled task created during the install."));
        }

        foreach (var uninstall in document.UninstallEntriesAdded)
        {
            actions.Add(new UndoAction(
                UndoKind.RemoveUninstallKey,
                uninstall.Key,
                uninstall.ValueName,
                null,
                "Remove uninstall registration added during the install."));
        }

        return actions;
    }

    public static bool IsCriticalService(string name) => CriticalServices.Contains(name);

    public static bool IsSafeServiceName(string name) =>
        System.Text.RegularExpressions.Regex.IsMatch(name, @"^[A-Za-z0-9_().\- ]{1,80}$");

    public static bool IsUserTaskSafeToRemove(string taskName)
    {
        if (string.IsNullOrWhiteSpace(taskName))
            return false;
        if (taskName.Contains('\\') && taskName.Contains("Microsoft", StringComparison.OrdinalIgnoreCase))
            return false;
        if (taskName.StartsWith("Serve and Protect", StringComparison.OrdinalIgnoreCase))
            return false;
        if (taskName.Contains('"', StringComparison.Ordinal) || taskName.Contains('\n', StringComparison.Ordinal))
            return false;
        return true;
    }

    public static bool IsExecutable(string path)
    {
        var file = WinPath.FileName(path);
        return file.EndsWith(".exe", StringComparison.Ordinal) || file.EndsWith(".dll", StringComparison.Ordinal);
    }

    private static bool IsSafeToDelete(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;

        var normalized = WinPath.Normalize(path);
        if (normalized is "c:\\windows" or "c:\\windows\\system32" or "c:\\windows\\syswow64")
            return false;
        if (normalized.StartsWith("c:\\windows\\system32\\", StringComparison.Ordinal)
            || normalized.StartsWith("c:\\windows\\syswow64\\", StringComparison.Ordinal)
            || normalized.StartsWith("c:\\windows\\winsxs\\", StringComparison.Ordinal))
        {
            return false;
        }

        return normalized.Contains('\\', StringComparison.Ordinal);
    }
}
