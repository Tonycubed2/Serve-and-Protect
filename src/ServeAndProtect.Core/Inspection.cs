namespace ServeAndProtect.Core;

/// <summary>What a notice or a Quarantine row points at, so a click opens the right item in the Examination window.</summary>
public sealed record NoticeTarget(string? EntryId, string Title, string Body, string? Path, string? JournalId)
{
    public bool HasItem => EntryId is not null;
}

/// <summary>Finds the Quarantine item a notice is about.</summary>
public static class NoticeRouter
{
    /// <summary>Every file path named in a notice body ("Path: file:_C:\..." lines, or a bare Windows path).</summary>
    public static List<string> PathsIn(string? text)
    {
        var found = new List<string>();
        if (string.IsNullOrWhiteSpace(text))
            return found;
        foreach (var raw in text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith("Path:", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var part in line["Path:".Length..].Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    var file = QuarantineRules.FileOfResource(part);
                    if (!string.IsNullOrWhiteSpace(file))
                        Add(found, file);
                }

                continue;
            }

            // A bare path anywhere in the line, such as a startup entry's command or "Process: C:\...".
            var match = System.Text.RegularExpressions.Regex.Match(line, @"[A-Za-z]:\\[^\r\n""<>|?*]+");
            if (match.Success)
                Add(found, match.Value.Trim().TrimEnd('.', ',', ')'));
        }

        return found;
    }

    private static void Add(List<string> list, string path)
    {
        var clean = path.Replace(@"\\", @"\", StringComparison.Ordinal).Trim();
        if (clean.Length > 3 && !list.Contains(clean, StringComparer.OrdinalIgnoreCase))
            list.Add(clean);
    }

    /// <summary>
    /// The item the notice is about: the newest Quarantine row whose path is named in the notice, or whose name appears in it.
    /// An "Undo this install?" notice points at the install question for that program.
    /// </summary>
    public static NoticeTarget Resolve(string title, string body, IReadOnlyList<QuarantineEntry> entries, string? journalId = null)
    {
        var paths = PathsIn(body);
        if (journalId is not null)
        {
            var undo = entries.FirstOrDefault(item => item.Id.Equals("undo:" + journalId, StringComparison.OrdinalIgnoreCase));
            return new NoticeTarget(undo?.Id ?? "undo:" + journalId, title, body, undo?.Path ?? paths.FirstOrDefault(), journalId);
        }

        QuarantineEntry? best = null;
        foreach (var path in paths)
        {
            var matches = entries.Where(item => SamePath(item.Path, path) || (item.DeletePath is not null && SamePath(item.DeletePath, path))
                || item.Path.Contains(path, StringComparison.OrdinalIgnoreCase)).ToList();
            var pick = matches.OrderByDescending(item => item.When).FirstOrDefault();
            if (pick is not null && (best is null || pick.When > best.When))
                best = pick;
        }

        if (best is null)
        {
            // No path matched: a startup entry or service named in the notice ("Startup entry quarantined\r\n<id>").
            var text = title + "\n" + body;
            best = entries
                .Where(item => item.Path.Length > 3 && text.Contains(item.Path, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(item => item.When)
                .FirstOrDefault();
        }

        if (best is null && title.StartsWith("Undo this install?", StringComparison.OrdinalIgnoreCase))
            best = entries.Where(item => item.Source == QuarantineSource.WaitingInstall).OrderByDescending(item => item.When).FirstOrDefault();

        return new NoticeTarget(best?.Id, title, body, best?.Path ?? paths.FirstOrDefault(), best?.Source == QuarantineSource.WaitingInstall ? best.Id["undo:".Length..] : null);
    }

    private static bool SamePath(string? a, string? b) =>
        !string.IsNullOrWhiteSpace(a) && !string.IsNullOrWhiteSpace(b)
        && WinPath.Normalize(a).TrimEnd('\\') == WinPath.Normalize(b).TrimEnd('\\');

    /// <summary>Other rows about the same file or item, newest first, so a notice that merged repeats can show them all.</summary>
    public static List<QuarantineEntry> Related(QuarantineEntry entry, IReadOnlyList<QuarantineEntry> entries) =>
        entries.Where(item => !item.Id.Equals(entry.Id, StringComparison.OrdinalIgnoreCase)
                && ((entry.Path.Length > 3 && SamePath(item.Path, entry.Path)) || (entry.ThreatName is not null && item.ThreatName == entry.ThreatName && SamePath(item.Path, entry.Path))))
            .OrderByDescending(item => item.When)
            .ToList();
}

/// <summary>The actions the Examination ("Surgery Room") window can offer.</summary>
public static class InspectAction
{
    public const string UndoInstall = QuarantineActions.UndoInstall;
    public const string KeepInstall = QuarantineActions.KeepInstall;
    public const string Allow = QuarantineActions.Allow;
    public const string AllowOnce = QuarantineActions.AllowOnce;
    public const string Ban = QuarantineActions.Ban;
    public const string DeleteFile = "delete-file";
    public const string CreateRestorePoint = "create-restore-point";
    public const string LeaveAlone = "leave-alone";

    public static string Label(string action, QuarantineSource source) => action switch
    {
        UndoInstall => "Clean: undo the install",
        KeepInstall => "Keep it",
        Allow => source == QuarantineSource.DefenderThreat ? "Restore from Defender" : "Allow and remember",
        AllowOnce => source == QuarantineSource.DefenderThreat ? "Restore from Defender (this time)" : "Allow this one time",
        Ban => "Ban and delete",
        DeleteFile => "Delete file",
        CreateRestorePoint => RestorePointCreation.ButtonText,
        _ => "Leave alone",
    };

    public static bool IsDestructive(string action) => action is Ban or DeleteFile or UndoInstall;
}

/// <summary>Facts about the file an item is about, read live.</summary>
public sealed class FileFacts
{
    public string Path { get; set; } = "";
    public bool Exists { get; set; }
    public bool IsFolder { get; set; }
    public long? Size { get; set; }
    public DateTimeOffset? Created { get; set; }
    public DateTimeOffset? Modified { get; set; }
    public string? Sha256 { get; set; }
    public bool? SignatureValid { get; set; }
    public string? Publisher { get; set; }
    public string? Company { get; set; }
    public string? Description { get; set; }
    public string? FileVersion { get; set; }
    public string? Note { get; set; }
}

/// <summary>Everything the Examination window shows about one item.</summary>
public sealed class InspectionReport
{
    public QuarantineEntry? Entry { get; set; }
    public string Title { get; set; } = "";
    public string NoticeBody { get; set; } = "";
    public FileFacts? File { get; set; }
    public string? AiDecision { get; set; }
    public List<string> InstallDetails { get; set; } = new();
    public List<string> DefenderDetails { get; set; } = new();
    public List<QuarantineEntry> Related { get; set; } = new();
    public List<string> Actions { get; set; } = new();
    public string Raw { get; set; } = "";
    public string? Note { get; set; }
}

public sealed record InspectRequest(string? EntryId, string? Title, string? Body, string? Path, string? JournalId);
public sealed record InspectDeleteBody(string EntryId);

/// <summary>Severity, headings and text for the Examination window, kept free of UI so it is tested.</summary>
public static class InspectionPresenter
{
    public enum Severity { Info, Warning, Danger }

    public static Severity SeverityOf(QuarantineEntry? entry, string title)
    {
        if (entry is not null)
        {
            if (entry.IsThreat)
                return Severity.Danger;
            if (entry.Status == QuarantineStatus.Waiting)
                return Severity.Warning;
            return Severity.Info;
        }

        return ToastPolicy.IsDanger(title) ? Severity.Warning : Severity.Info;
    }

    public static string SeverityText(Severity severity) => severity switch
    {
        Severity.Danger => "THREAT",
        Severity.Warning => "NEEDS A LOOK",
        _ => "INFORMATION",
    };

    public static string SourceName(QuarantineSource source) => source switch
    {
        QuarantineSource.StartupEntry => "Startup entry",
        QuarantineSource.Service => "Windows service",
        QuarantineSource.Certificate => "Root certificate",
        QuarantineSource.Setting => "System setting",
        QuarantineSource.NetworkBlock => "Program blocked from the network",
        QuarantineSource.DefenderThreat => "Windows Defender detection",
        QuarantineSource.WaitingInstall => "Install question",
        QuarantineSource.Banned => "Banned file",
        _ => source.ToString(),
    };

    /// <summary>The actions for an item: what Quarantine offers, plus "Delete file" when there is a file that may be deleted, and always "Leave alone". A backup reminder also offers creating a restore point.</summary>
    public static List<string> ActionsFor(QuarantineEntry? entry, bool fileExists, bool fileDeletable, string? noticeTitle = null, string? noticeBody = null)
    {
        var actions = new List<string>();
        if (BackupReminder.IsNotice(noticeTitle, noticeBody))
            actions.Add(InspectAction.CreateRestorePoint);
        if (entry is not null)
            actions.AddRange(entry.Actions);
        if (entry is not null && fileExists && fileDeletable && entry.Source != QuarantineSource.WaitingInstall && !actions.Contains(InspectAction.DeleteFile))
            actions.Add(InspectAction.DeleteFile);
        actions.Add(InspectAction.LeaveAlone);
        return actions;
    }

    public static string SizeText(long bytes) => bytes switch
    {
        < 1024 => bytes + " bytes",
        < 1024 * 1024 => (bytes / 1024.0).ToString("0.#") + " KB",
        _ => (bytes / 1024.0 / 1024.0).ToString("0.##") + " MB",
    };

    public static string FileText(FileFacts? file)
    {
        if (file is null || file.Path.Length == 0)
            return "No file is named for this item.";
        var lines = new List<string> { "Path: " + file.Path };
        if (!file.Exists)
        {
            lines.Add("On disk: no. The file is not there now" + (file.Note is null ? " (it may have been removed, quarantined or moved)." : ". " + file.Note));
            return string.Join("\r\n", lines);
        }

        lines.Add("On disk: yes" + (file.IsFolder ? " (a folder)" : ""));
        if (file.Size is { } size)
            lines.Add("Size: " + SizeText(size));
        if (file.Created is { } created)
            lines.Add("Created: " + created.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"));
        if (file.Modified is { } modified)
            lines.Add("Modified: " + modified.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"));
        lines.Add("SHA-256: " + (file.Sha256 ?? "not available"));
        lines.Add("Signature: " + (file.SignatureValid switch
        {
            true => "valid, signed by " + (file.Publisher ?? "an unnamed publisher"),
            false => "not signed by a verified publisher" + (file.Publisher is null ? "" : " (" + file.Publisher + ")"),
            _ => "not checked",
        }));
        if (!string.IsNullOrWhiteSpace(file.Company) || !string.IsNullOrWhiteSpace(file.Description))
            lines.Add("Program info: " + string.Join(" - ", new[] { file.Company, file.Description, file.FileVersion }.Where(item => !string.IsNullOrWhiteSpace(item))));
        if (file.Note is not null)
            lines.Add(file.Note);
        return string.Join("\r\n", lines);
    }

    public static string? VirusTotalUrl(string? sha256) =>
        sha256 is { Length: 64 } && sha256.All(Uri.IsHexDigit) ? "https://www.virustotal.com/gui/file/" + sha256.ToLowerInvariant() : null;
}

/// <summary>The question sent to the AI from the Examination window, and how its answer is shown.</summary>
public static class InspectionAi
{
    public const string System =
        "You are a careful Windows security analyst helping the owner of this PC. Use only the facts given. "
        + "Answer in plain English, short lines, in this order:\r\n"
        + "Risk: Low, Medium or High\r\n"
        + "What it likely is: one or two sentences\r\n"
        + "Recommended action: one of Allow and remember, Allow this one time, Ban and delete, Delete file, Undo the install, Leave alone, or Investigate further, with a short reason.\r\n"
        + "Say plainly when the facts are not enough. Never claim a file is safe just because it is signed.";

    public static string Prompt(InspectionReport report)
    {
        var text = new System.Text.StringBuilder();
        text.AppendLine("Please analyze this security item from Serve and Protect.");
        if (report.Entry is { } entry)
        {
            text.AppendLine("Item: " + entry.What);
            text.AppendLine("Kind: " + InspectionPresenter.SourceName(entry.Source));
            text.AppendLine("Status: " + entry.Status + "; decided by: " + entry.DecidedBy);
            text.AppendLine("When: " + (entry.When == default ? "unknown" : entry.When.ToString("yyyy-MM-dd HH:mm")));
            text.AppendLine("Why: " + entry.Reason);
            if (entry.ThreatName is not null)
                text.AppendLine("Defender threat name: " + entry.ThreatName);
            if (entry.Count > 1)
                text.AppendLine("Recorded " + entry.Count + " times.");
        }

        if (report.Title.Length > 0)
            text.AppendLine("Notice: " + report.Title + (report.NoticeBody.Length > 0 ? "\r\n" + Shorten(report.NoticeBody, 1500) : ""));
        text.AppendLine("File:\r\n" + InspectionPresenter.FileText(report.File));
        if (report.AiDecision is not null)
            text.AppendLine("Earlier AI decision: " + report.AiDecision);
        foreach (var line in report.DefenderDetails)
            text.AppendLine(line);
        foreach (var line in report.InstallDetails.Take(25))
            text.AppendLine(line);
        return Shorten(text.ToString(), 9000);
    }

    private static string Shorten(string text, int max) => text.Length <= max ? text : text[..max] + "\r\n…";

    /// <summary>The risk level the answer states, if it states one.</summary>
    public static string? RiskOf(string? answer)
    {
        if (string.IsNullOrWhiteSpace(answer))
            return null;
        var at = answer.IndexOf("Risk", StringComparison.OrdinalIgnoreCase);
        if (at < 0)
            return null;
        var rest = answer[(at + 4)..].TrimStart(' ', ':', '-', '*', '\t');
        var word = new string(rest.TakeWhile(char.IsLetter).ToArray()).ToLowerInvariant();
        return word switch
        {
            "low" => "Low",
            "medium" or "moderate" => "Medium",
            "high" or "critical" => "High",
            _ => null,
        };
    }
}
