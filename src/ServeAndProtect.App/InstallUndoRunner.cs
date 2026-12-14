using System.Text.Json;
using Microsoft.Win32;
using ServeAndProtect.Core;

namespace ServeAndProtect;

/// <summary>
/// Undoes a whole install: restores the originals from the snapshot, deletes the files it added and removes
/// the startup entries, services and tasks it created. Used by the Undo window and by the service when the
/// person answers "Undo the install" on the finding question.
/// </summary>
internal static class InstallUndoRunner
{
    public static InstallJournalDocument? FindJournal(string journalId)
    {
        if (string.IsNullOrWhiteSpace(journalId) || !Directory.Exists(AppPaths.Journals))
            return null;
        foreach (var file in Directory.GetFiles(AppPaths.Journals, "*.json"))
        {
            if (Path.GetFileName(file).StartsWith("guards-", StringComparison.OrdinalIgnoreCase))
                continue;
            try
            {
                var document = JsonSerializer.Deserialize<InstallJournalDocument>(File.ReadAllText(file));
                if (document is not null && document.Id.Equals(journalId, StringComparison.OrdinalIgnoreCase))
                    return document;
            }
            catch
            {
                // A journal that cannot be read is skipped.
            }
        }

        return null;
    }

    /// <summary>Every change the install made, as the Restore all button plans it.</summary>
    public static (List<RestoreStep> Steps, List<UndoAction> Registry) PlanAll(InstallJournalDocument document)
    {
        var missing = InstallRestorer.MissingSnapshots(document);
        var steps = InstallRestorer.Plan(document, missing).ToList();
        var registry = InstallUndoPlanner.Plan(document).Where(action => action.Kind is not (UndoKind.DeleteAddedFile or UndoKind.RestoreBinary)).ToList();
        return (steps, registry);
    }

    public static List<string> UndoAll(InstallJournalDocument document, Func<string, bool> askStopProgram)
    {
        var (steps, registry) = PlanAll(document);
        return Run(document, steps, registry, askStopProgram);
    }

    public static List<string> Run(InstallJournalDocument document, IEnumerable<RestoreStep> steps, IEnumerable<UndoAction> registry, Func<string, bool> askStopProgram)
    {
        var notes = InstallRestorer.Run(document, steps, askStopProgram);
        foreach (var action in registry)
            notes.Add(RunRegistryAction(action));
        return notes;
    }

    public static string RunRegistryAction(UndoAction action)
    {
        try
        {
            switch (action.Kind)
            {
                case UndoKind.RemoveRunValue:
                    RegistryGuard.DeleteRunValue(action.PathOrKey);
                    break;
                case UndoKind.RemoveService:
                    if (action.ValueName is not null && InstallUndoPlanner.IsSafeServiceName(action.ValueName))
                    {
                        WindowsCommand.Run("sc.exe", new[] { "stop", action.ValueName });
                        WindowsCommand.Run("sc.exe", new[] { "delete", action.ValueName });
                    }

                    break;
                case UndoKind.RemoveScheduledTask:
                    WindowsCommand.Run("schtasks.exe", new[] { "/Delete", "/F", "/TN", action.PathOrKey });
                    break;
                case UndoKind.RemoveUninstallKey:
                    using (var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", writable: true))
                        key?.DeleteSubKeyTree(action.ValueName ?? action.PathOrKey, throwOnMissingSubKey: false);
                    break;
            }

            return "Removed " + action.Kind + " " + action.PathOrKey;
        }
        catch (Exception ex)
        {
            return "Failed " + action.PathOrKey + ": " + ex.Message;
        }
    }
}
