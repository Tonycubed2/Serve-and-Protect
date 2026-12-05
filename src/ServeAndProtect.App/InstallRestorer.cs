using System.Text.Json;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Puts originals back from an install's snapshot. Every file it overwrites or deletes is first saved to
/// backups\id\replaced\ so the restore itself can be undone.
/// </summary>
internal static class InstallRestorer
{
    public sealed record ReplacedEntry(string Target, string Saved, bool TargetExisted);

    public static string ReplacedFolder(string journalId) => Path.Combine(AppPaths.Backups, Safe(journalId), "replaced");

    private static string ManifestPath(string journalId) => Path.Combine(ReplacedFolder(journalId), "manifest.json");

    /// <summary>Drives whose snapshot Windows no longer has.</summary>
    public static IReadOnlyList<string> MissingSnapshots(InstallJournalDocument document)
    {
        var missing = new List<string>();
        foreach (var snapshot in document.Snapshots)
        {
            try
            {
                if (ShadowCopyService.Find(snapshot.ShadowId) is null)
                    missing.Add(snapshot.Volume);
            }
            catch
            {
                missing.Add(snapshot.Volume);
            }
        }

        return missing;
    }

    /// <summary>The snapshot device for a path, or null when the drive had no snapshot or Windows removed it.</summary>
    public static Func<string, string?> DeviceLookup(InstallJournalDocument document, IReadOnlyCollection<string> missingVolumes) => path =>
    {
        var root = SnapshotPolicy.DriveRoot(path);
        if (root is null || missingVolumes.Contains(root, StringComparer.OrdinalIgnoreCase))
            return null;
        return document.SnapshotDeviceFor(path);
    };

    public static IReadOnlyList<RestoreStep> Plan(InstallJournalDocument document, IReadOnlyCollection<string> missingVolumes) =>
        InstallRestorePlanner.Plan(document, DeviceLookup(document, missingVolumes), SafeExists, ReplacedFolder(document.Id));

    public static bool SafeExists(string path)
    {
        try
        {
            return File.Exists(path);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Runs file steps. Locked files: asks to stop the program using it, otherwise replaces at next restart.</summary>
    public static List<string> Run(InstallJournalDocument document, IEnumerable<RestoreStep> steps, Func<string, bool> askStopProgram)
    {
        var notes = new List<string>();
        var manifest = LoadManifest(document.Id);
        foreach (var step in steps)
        {
            try
            {
                if (step.Kind == RestoreStepKind.RestoreOriginal && (step.OriginalInSnapshot is null || !SafeExists(step.OriginalInSnapshot)))
                {
                    notes.Add("No original in the snapshot for " + step.Target + ".");
                    continue;
                }

                var existed = File.Exists(step.Target);
                if (existed)
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(step.SaveCurrentTo)!);
                    File.Copy(step.Target, step.SaveCurrentTo, true);
                    manifest.RemoveAll(item => item.Target.Equals(step.Target, StringComparison.OrdinalIgnoreCase));
                    manifest.Add(new ReplacedEntry(step.Target, step.SaveCurrentTo, true));
                }
                else if (step.Kind == RestoreStepKind.RestoreOriginal)
                {
                    manifest.RemoveAll(item => item.Target.Equals(step.Target, StringComparison.OrdinalIgnoreCase));
                    manifest.Add(new ReplacedEntry(step.Target, "", false));
                }

                if (step.Kind == RestoreStepKind.DeleteAdded)
                {
                    if (existed)
                        WithUnlock(step.Target, () => File.Delete(step.Target), askStopProgram, notes, deleteOnReboot: true, source: null);
                    notes.Add("Deleted added file " + step.Target);
                }
                else
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(step.Target)!);
                    WithUnlock(step.Target, () => File.Copy(step.OriginalInSnapshot!, step.Target, true), askStopProgram, notes, deleteOnReboot: false, source: step.OriginalInSnapshot);
                    notes.Add("Restored original " + step.Target);
                }
            }
            catch (Exception ex)
            {
                notes.Add("Failed " + step.Target + ": " + ex.Message);
            }
        }

        SaveManifest(document.Id, manifest);
        Log.Info("Restore for install " + document.Id + ": " + string.Join(" | ", notes));
        return notes;
    }

    /// <summary>Undoes a restore: puts back the files that were saved before they were overwritten or deleted.</summary>
    public static List<string> UndoRestore(InstallJournalDocument document)
    {
        var notes = new List<string>();
        foreach (var entry in LoadManifest(document.Id))
        {
            try
            {
                if (entry.TargetExisted && File.Exists(entry.Saved))
                {
                    File.Copy(entry.Saved, entry.Target, true);
                    notes.Add("Put back " + entry.Target);
                }
                else if (!entry.TargetExisted && File.Exists(entry.Target))
                {
                    File.Delete(entry.Target);
                    notes.Add("Removed restored " + entry.Target);
                }
            }
            catch (Exception ex)
            {
                notes.Add("Failed " + entry.Target + ": " + ex.Message);
            }
        }

        Log.Info("Undo of restore for install " + document.Id + ": " + string.Join(" | ", notes));
        return notes;
    }

    public static bool HasRestoreToUndo(InstallJournalDocument document) => LoadManifest(document.Id).Count > 0;

    private static void WithUnlock(string target, Action action, Func<string, bool> askStopProgram, List<string> notes, bool deleteOnReboot, string? source)
    {
        try
        {
            action();
            return;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            var holders = ProcessInspector.ProcessesLocking(target)
                .Where(pid => pid != Environment.ProcessId)
                .Select(pid => (Pid: pid, Path: ProcessInspector.QueryPath(pid)))
                .Where(item => !RansomwareDetector.IsProtectedFromTermination(item.Path))
                .ToList();
            if (holders.Count > 0 && askStopProgram(target + " is in use by:\r\n" + string.Join("\r\n", holders.Select(item => item.Path.Length > 0 ? item.Path : "process " + item.Pid)) + "\r\n\r\nStop it so the file can be restored?"))
            {
                foreach (var holder in holders)
                    ProcessInspector.KillTree(holder.Pid);
                Thread.Sleep(500);
                try
                {
                    action();
                    return;
                }
                catch (Exception retry) when (retry is IOException or UnauthorizedAccessException)
                {
                    // Fall through to replace at restart.
                }
            }

            if (deleteOnReboot)
            {
                if (!NativeMethods.MoveFileEx(target, null, NativeMethods.MoveFileDelayUntilReboot))
                    throw new IOException("The file is in use and could not be scheduled for deletion at restart.", ex);
                notes.Add(target + " is in use, so it will be deleted when Windows restarts.");
                return;
            }

            var staged = target + ".sap-restore";
            File.Copy(source!, staged, true);
            if (!NativeMethods.MoveFileEx(staged, target, NativeMethods.MoveFileReplaceExisting | NativeMethods.MoveFileDelayUntilReboot))
                throw new IOException("The file is in use and could not be scheduled for replacement at restart.", ex);
            notes.Add(target + " is in use, so the original replaces it when Windows restarts.");
        }
    }

    /// <summary>Makes a folder link to the snapshot so Explorer can browse it, and returns the link path.</summary>
    public static string? OpenableSnapshotFolder(InstallJournalDocument document, JournalSnapshot snapshot)
    {
        if (string.IsNullOrEmpty(snapshot.DeviceObject) || !snapshot.DeviceObject.StartsWith(@"\\?\GLOBALROOT\Device\", StringComparison.OrdinalIgnoreCase))
            return null;
        var folder = Path.Combine(AppPaths.Root, "snapshot-links");
        Directory.CreateDirectory(folder);
        var link = Path.Combine(folder, Safe(document.Id) + "-" + snapshot.Volume[0]);
        var info = new DirectoryInfo(link);
        if (info.Exists)
        {
            if (info.LinkTarget is null)
                return link;
            Directory.Delete(link, recursive: false);
        }

        Directory.CreateSymbolicLink(link, snapshot.DeviceObject.TrimEnd('\\') + "\\");
        return link;
    }

    private static List<ReplacedEntry> LoadManifest(string journalId)
    {
        try
        {
            var path = ManifestPath(journalId);
            return File.Exists(path) ? JsonSerializer.Deserialize<List<ReplacedEntry>>(File.ReadAllText(path)) ?? new() : new();
        }
        catch
        {
            return new();
        }
    }

    private static void SaveManifest(string journalId, List<ReplacedEntry> manifest)
    {
        Directory.CreateDirectory(ReplacedFolder(journalId));
        File.WriteAllText(ManifestPath(journalId), JsonSerializer.Serialize(manifest, new JsonSerializerOptions { WriteIndented = true }));
    }

    private static string Safe(string id) => new(id.Where(ch => char.IsLetterOrDigit(ch) || ch is '-' or '_').ToArray());
}
