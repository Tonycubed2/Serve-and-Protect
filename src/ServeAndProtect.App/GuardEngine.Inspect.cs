using System.Diagnostics;
using System.Text;
using ServeAndProtect.Core;

namespace ServeAndProtect;

internal sealed partial class GuardEngine
{
    /// <summary>Everything the Examination ("Surgery Room") window shows about one item, read live.</summary>
    public InspectionReport Inspect(InspectRequest request)
    {
        var list = QuarantineList();
        var entries = list.Entries;
        var target = request.EntryId is not null
            ? new NoticeTarget(request.EntryId, request.Title ?? "", request.Body ?? "", request.Path, request.JournalId)
            : NoticeRouter.Resolve(request.Title ?? "", request.Body ?? "", entries, request.JournalId);
        var entry = target.EntryId is null ? null : entries.FirstOrDefault(item => item.Id.Equals(target.EntryId, StringComparison.OrdinalIgnoreCase));

        var report = new InspectionReport
        {
            Entry = entry,
            Title = entry?.What ?? (string.IsNullOrWhiteSpace(request.Title) ? "Notice" : request.Title!),
            NoticeBody = request.Body ?? "",
            Note = list.Note,
        };
        if (entry is null && request.EntryId is not null)
            report.Note = "That item is no longer in the Quarantine list. The notice is shown as it was.";

        var path = FilePathOf(entry) ?? target.Path ?? NoticeRouter.PathsIn(request.Body).FirstOrDefault();
        if (path is not null)
            report.File = ReadFacts(path);

        if (entry is not null)
        {
            report.Related = NoticeRouter.Related(entry, entries);
            report.AiDecision = AiDecisionFor(entry);
            if (entry.Source == QuarantineSource.WaitingInstall)
                report.InstallDetails = InstallDetails(entry.Id["undo:".Length..]);
            if (entry.Source == QuarantineSource.DefenderThreat)
                report.DefenderDetails = DefenderDetails(entry);
            if (entry.Source is QuarantineSource.StartupEntry or QuarantineSource.Service or QuarantineSource.Certificate or QuarantineSource.Setting)
                report.InstallDetails.AddRange(RecordDetails(entry));
        }

        var deletable = report.File is { Exists: true, IsFolder: false }
            && QuarantineRules.SafeToDelete(report.File.Path, Environment.GetFolderPath(Environment.SpecialFolder.Windows), AppContext.BaseDirectory);
        report.Actions = InspectionPresenter.ActionsFor(entry, report.File is { Exists: true }, deletable, request.Title ?? report.Title, request.Body ?? report.NoticeBody);
        report.Raw = RawText(report, request);
        return report;
    }

    /// <summary>The file an item is about, when it names one.</summary>
    private static string? FilePathOf(QuarantineEntry? entry)
    {
        if (entry is null)
            return null;
        if (entry.DeletePath is { Length: > 0 } delete && File.Exists(delete))
            return delete;
        var path = entry.Path;
        if (path.Length > 3 && path[1] == ':' && path[2] == '\\')
            return path;
        if (entry.Source is QuarantineSource.StartupEntry or QuarantineSource.Service)
        {
            var exe = QuarantineRules.ExecutableOf(path);
            if (exe is not null)
                return exe;
        }

        return entry.DeletePath;
    }

    private static FileFacts ReadFacts(string path)
    {
        var facts = new FileFacts { Path = path };
        try
        {
            if (Directory.Exists(path))
            {
                facts.Exists = true;
                facts.IsFolder = true;
                return facts;
            }

            if (!File.Exists(path))
                return facts;
            facts.Exists = true;
            var info = new FileInfo(path);
            facts.Size = info.Length;
            facts.Created = info.CreationTime;
            facts.Modified = info.LastWriteTime;
            facts.Sha256 = ProcessInspector.HashFile(path);
            try
            {
                var signature = ProcessInspector.ReadSignature(path);
                facts.SignatureValid = signature.Valid;
                facts.Publisher = signature.Publisher;
            }
            catch (Exception ex)
            {
                facts.Note = "The signature could not be read: " + ex.Message;
            }

            try
            {
                var version = FileVersionInfo.GetVersionInfo(path);
                facts.Company = version.CompanyName;
                facts.Description = version.FileDescription;
                facts.FileVersion = version.FileVersion;
            }
            catch
            {
                // Not every file has version information.
            }
        }
        catch (Exception ex)
        {
            facts.Note = "The file could not be read: " + ex.Message;
        }

        return facts;
    }

    private string? AiDecisionFor(QuarantineEntry entry)
    {
        try
        {
            var decisions = AiVetter.Load();
            var path = FilePathOf(entry);
            var found = decisions.LastOrDefault(item =>
                (path is not null && item.Path is not null && item.Path.Equals(path, StringComparison.OrdinalIgnoreCase))
                || (entry.Path.Length > 3 && item.ItemKey is not null && entry.Path.Contains(item.ItemKey, StringComparison.OrdinalIgnoreCase))
                || (entry.Id.StartsWith("q:", StringComparison.Ordinal) && item.ItemKey is not null && QuarantineStore.All().Any(r => "q:" + r.Id == entry.Id && r.Kind.ToString() == item.GuardKind && string.Equals(r.Key, item.ItemKey, StringComparison.OrdinalIgnoreCase))));
            if (found is null)
                return null;
            return found.Time.ToString("yyyy-MM-dd HH:mm") + " " + found.Provider + (found.Model is null ? "" : " (" + found.Model + ")") + ": " + found.Summary
                + " (" + found.Verdict + ", confidence " + found.Confidence.ToString("0.00") + "). " + found.Reason
                + (found.Error is null ? "" : " Error: " + found.Error) + (found.Overridden is null ? "" : " Later changed: " + found.Overridden);
        }
        catch (Exception ex)
        {
            return "The AI decisions could not be read: " + ex.Message;
        }
    }

    private static List<string> InstallDetails(string journalId)
    {
        var lines = new List<string>();
        var journal = InstallUndoRunner.FindJournal(journalId);
        if (journal is null)
        {
            lines.Add("The install record " + journalId + " is no longer kept.");
            return lines;
        }

        lines.Add("Install record: " + journal.Id);
        lines.Add("Program: " + journal.ProcessPath + (journal.Publisher is null ? "" : " (publisher " + journal.Publisher + ")"));
        lines.Add("Started: " + journal.StartedAt.ToString("yyyy-MM-dd HH:mm:ss") + (journal.EndedAt is { } end ? ", ended " + end.ToString("HH:mm:ss") : ", still open"));
        if (journal.Trigger is not null)
            lines.Add("Why it was watched: " + journal.Trigger);
        if (journal.OtherPrograms.Count > 0)
            lines.Add("Other programs in this install: " + string.Join(", ", journal.OtherPrograms.Take(10)));
        lines.Add("Snapshots: " + journal.Snapshots.Count);
        var groups = journal.Files.GroupBy(item => item.Kind).Select(group => group.Key + " " + group.Count());
        lines.Add("File changes recorded: " + journal.Files.Count + (journal.Files.Count > 0 ? " (" + string.Join(", ", groups) + ")" : ""));
        foreach (var folder in journal.Files.GroupBy(item => Path.GetDirectoryName(item.Path) ?? "").OrderByDescending(group => group.Count()).Take(8))
            lines.Add("  " + folder.Count() + " in " + folder.Key);
        if (journal.RunEntriesAdded.Count > 0)
            lines.Add("Startup entries added: " + journal.RunEntriesAdded.Count);
        if (journal.ServicesAdded.Count > 0)
            lines.Add("Services added: " + journal.ServicesAdded.Count);
        if (journal.TasksAdded.Count > 0)
            lines.Add("Scheduled tasks added: " + journal.TasksAdded.Count);
        return lines;
    }

    private static List<string> DefenderDetails(QuarantineEntry entry)
    {
        var lines = new List<string> { "Defender threat: " + (entry.ThreatName ?? "unknown"), "Defender detection id: " + entry.Id["def:".Length..], "Status: " + entry.Status };
        if (entry.Count > 1)
            lines.Add("Detected " + entry.Count + " times for this file.");
        return lines;
    }

    private static List<string> RecordDetails(QuarantineEntry entry)
    {
        var lines = new List<string>();
        var id = entry.Id.StartsWith("q:", StringComparison.Ordinal) ? entry.Id[2..] : entry.Id;
        var record = QuarantineStore.All().FirstOrDefault(item => item.Id == id);
        if (record is null)
            return lines;
        lines.Add("Recorded item: " + record.Kind + " " + record.Key);
        if (!string.IsNullOrWhiteSpace(record.Data))
            lines.Add("Value: " + record.Data);
        if (!string.IsNullOrWhiteSpace(record.Extra))
            lines.Add("Extra: " + record.Extra);
        if (record.DecidedAt is { } at)
            lines.Add("Decided: " + at.ToString("yyyy-MM-dd HH:mm") + " by " + (record.DecidedBy ?? "you"));
        return lines;
    }

    private static string RawText(InspectionReport report, InspectRequest request)
    {
        var text = new StringBuilder();
        if (!string.IsNullOrWhiteSpace(request.Title))
            text.AppendLine("Notice title: " + request.Title);
        if (!string.IsNullOrWhiteSpace(request.Body))
            text.AppendLine("Notice text:\r\n" + request.Body);
        if (report.Entry is { } entry)
        {
            text.AppendLine("Quarantine id: " + entry.Id);
            text.AppendLine("Source: " + entry.Source);
            text.AppendLine("What: " + entry.What);
            text.AppendLine("Where: " + entry.Path);
            text.AppendLine("Why: " + entry.Reason);
            text.AppendLine("Status: " + entry.Status + "; decided by: " + entry.DecidedBy);
            text.AppendLine("When: " + entry.When.ToString("yyyy-MM-dd HH:mm:ss"));
        }

        foreach (var line in report.InstallDetails.Concat(report.DefenderDetails))
            text.AppendLine(line);
        return text.ToString().TrimEnd();
    }

    /// <summary>Asks Windows for a System Restore point. The service is LocalSystem, so the tray does not need a UAC prompt.</summary>
    public RestorePointReply CreateRestorePoint()
    {
        var reply = RestorePointMaker.Create();
        GuardJournal.Write(GuardKind.Backups, "You asked for a restore point. " + reply.Message);
        return reply;
    }

    /// <summary>Deletes the item's file without banning it. Windows and Serve and Protect files are never deleted.</summary>
    public QuarantineActReply InspectDelete(string entryId)
    {
        var entry = QuarantineList().Entries.FirstOrDefault(item => item.Id.Equals(entryId, StringComparison.OrdinalIgnoreCase));
        var path = entry is null ? null : FilePathOf(entry) ?? entry.DeletePath;
        if (entry is null)
            return Reply(entryId, false, "That item is no longer in the list.");
        if (path is null || !File.Exists(path))
            return Reply(entryId, false, "There is no file to delete; it is not there now.");
        if (!QuarantineRules.SafeToDelete(path, Environment.GetFolderPath(Environment.SpecialFolder.Windows), AppContext.BaseDirectory))
            return Reply(entryId, false, WinPath.FileName(path) + " is part of Windows or Serve and Protect, so it was not deleted.");
        try
        {
            File.SetAttributes(path, FileAttributes.Normal);
            File.Delete(path);
            Log.Info("Deleted from the Examination window, without banning: " + path);
            return Reply(entryId, true, WinPath.FileName(path) + " was deleted. It is not banned, so it can come back.");
        }
        catch (Exception ex)
        {
            return Reply(entryId, false, "Windows would not delete " + WinPath.FileName(path) + ": " + ex.Message);
        }
    }
}
